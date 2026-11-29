//! Offline recovery on the persisted change-set state file.
//!
//! An `Indeterminate` operation (a request was submitted and its outcome never
//! observed) refuses every later apply on the tenant, and no tool here clears
//! it: `discard_sdc_operation` refuses `Indeterminate` by design. This command
//! records the operator's assertion of what is actually true in SDC (#313).
//! It is offline on purpose: the shared resolver refuses to run while a server
//! owns the state file.

use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use mecmcp_changeset::{OperationLimits, RecoveryDisposition, resolve_persisted_operation};
use std::path::PathBuf;

/// Command line for `rustsdcmcp state ...`.
///
/// The shared server `Cli` owns the only subcommand slot (`token`), so `main`
/// hands `state` off to this parser before the shared one runs.
#[derive(Debug, Parser)]
#[command(
    name = "rustsdcmcp state",
    about = "Offline repair of the change-set state file"
)]
pub struct StateCli {
    /// State action.
    #[command(subcommand)]
    pub action: StateAction,
}

/// Offline state action.
#[derive(Debug, Subcommand)]
pub enum StateAction {
    /// Resolve one stuck non-terminal operation after checking SDC by hand.
    ///
    /// Stop the server first. Establish what happened before choosing:
    /// `get_sdc_deploy_status`, the per-device result, or the SDC objects.
    Resolve {
        /// Absolute path to the change-set state file.
        #[arg(long)]
        state_file: PathBuf,
        /// Operation id (64 lowercase hex characters).
        #[arg(long)]
        operation_id: String,
        /// What the operator established is true in SDC.
        #[arg(long, value_enum)]
        disposition: StateDisposition,
        /// Exact text `RESOLVED <operation-id> AS COMMITTED|DISCARDED`.
        #[arg(long)]
        confirmation: String,
    },
}

/// Outcome the operator asserts for the operation.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum StateDisposition {
    /// SDC applied the change.
    Committed,
    /// SDC did not apply the change.
    Discarded,
}

/// Run one `state` subcommand and print the resolved record as JSON.
///
/// # Errors
///
/// Returns an error if the state file cannot be read, a server owns it, the
/// operation is unknown or already terminal, or the confirmation string does
/// not match exactly.
pub fn run(action: StateAction) -> Result<()> {
    let StateAction::Resolve {
        state_file,
        operation_id,
        disposition,
        confirmation,
    } = action;
    let disposition = match disposition {
        StateDisposition::Committed => RecoveryDisposition::Committed,
        StateDisposition::Discarded => RecoveryDisposition::Discarded,
    };
    let output = resolve_persisted_operation(
        &state_file,
        &operation_id,
        disposition,
        &confirmation,
        OperationLimits::default(),
    )
    .map_err(|error| anyhow!("{error}"))?;
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mecmcp_changeset::{ChangesetCoordinator, LifecycleState, OperationRecord};
    use serde_json::json;
    use std::path::Path;
    use std::time::Duration;

    const OPERATION: &str = "99c21bcdbc0ad34940cfdb6ed561dbdb971589534c14cad6a77c66b954b524cb";
    const OTHER_OPERATION: &str =
        "11c21bcdbc0ad34940cfdb6ed561dbdb971589534c14cad6a77c66b954b524cb";
    const TENANT: &str = "tenant-1";
    const OWNER: &str = "alice";

    fn operation(id: &str, state: LifecycleState) -> OperationRecord {
        OperationRecord {
            id: id.to_owned(),
            owner: OWNER.to_owned(),
            device: TENANT.to_owned(),
            endpoint: "https://sdc.invalid".to_owned(),
            action: json!("policy_deploy"),
            xpath: None,
            actions: vec![json!({"operation": "policy_deploy"})],
            change_set_id: None,
            current: format!("sha256:{}", "a".repeat(64)),
            state,
            job_id: None,
            details: None,
            config_lock_held: true,
            policy_signature: String::new(),
            attribution: None,
            rollback_deadline_unix: None,
            config_authority: None,
        }
    }

    fn coordinator(path: &Path) -> ChangesetCoordinator {
        ChangesetCoordinator::load(
            Some(path),
            OperationLimits::default(),
            Duration::from_secs(900),
            false,
        )
        .expect("coordinator")
    }

    /// A state file holding one operation in `state`; the coordinator that
    /// wrote it is dropped, so no server owns the file.
    async fn state_file(state: LifecycleState) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("changeset-state.json");
        coordinator(&path)
            .insert(operation(OPERATION, state))
            .await
            .expect("insert");
        (directory, path)
    }

    fn resolve(path: &Path, id: &str, confirmation: &str) -> Result<()> {
        run(StateAction::Resolve {
            state_file: path.to_owned(),
            operation_id: id.to_owned(),
            disposition: StateDisposition::Committed,
            confirmation: confirmation.to_owned(),
        })
    }

    #[tokio::test]
    async fn resolved_indeterminate_operation_no_longer_blocks_the_next_apply() {
        let (_directory, path) = state_file(LifecycleState::Indeterminate).await;
        // Same tenant, same refusal text an apply hits.
        coordinator(&path)
            .insert(operation(OTHER_OPERATION, LifecycleState::Staged))
            .await
            .expect_err("an indeterminate operation blocks the tenant");

        resolve(
            &path,
            OPERATION,
            &format!("RESOLVED {OPERATION} AS COMMITTED"),
        )
        .expect("resolve");

        let reloaded = coordinator(&path);
        let record = reloaded
            .record(OPERATION, OWNER, TENANT)
            .await
            .expect("record");
        assert_eq!(record.state, LifecycleState::Committed);
        reloaded
            .insert(operation(OTHER_OPERATION, LifecycleState::Staged))
            .await
            .expect("the tenant accepts the next operation");
    }

    #[tokio::test]
    async fn a_wrong_confirmation_refuses_and_changes_nothing() {
        let (_directory, path) = state_file(LifecycleState::Indeterminate).await;
        let error = resolve(
            &path,
            OPERATION,
            &format!("RESOLVED {OPERATION} AS DISCARDED"),
        )
        .expect_err("a mismatched confirmation is refused");
        assert!(error.to_string().contains("confirmation"), "{error}");
        let record = coordinator(&path)
            .record(OPERATION, OWNER, TENANT)
            .await
            .expect("record");
        assert_eq!(record.state, LifecycleState::Indeterminate);
    }

    #[tokio::test]
    async fn an_unknown_operation_id_is_refused() {
        let (_directory, path) = state_file(LifecycleState::Indeterminate).await;
        let error = resolve(
            &path,
            OTHER_OPERATION,
            &format!("RESOLVED {OTHER_OPERATION} AS COMMITTED"),
        )
        .expect_err("an unknown id is refused");
        assert!(error.to_string().contains("unknown"), "{error}");
    }

    #[tokio::test]
    async fn an_already_terminal_record_is_refused() {
        let (_directory, path) = state_file(LifecycleState::Discarded).await;
        let error = resolve(
            &path,
            OPERATION,
            &format!("RESOLVED {OPERATION} AS COMMITTED"),
        )
        .expect_err("a terminal record cannot be resolved");
        assert!(error.to_string().contains("terminal"), "{error}");
    }
}
