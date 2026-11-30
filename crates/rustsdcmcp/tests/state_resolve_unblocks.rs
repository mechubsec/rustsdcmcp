//! Resolving an `Indeterminate` operation unblocks the tenant's next apply.

use mecmcp_changeset::{ChangesetCoordinator, LifecycleState, OperationLimits, OperationRecord};
use mecmcp_runtime::cli::{StateAction, StateDisposition};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const OPERATION: &str = "99c21bcdbc0ad34940cfdb6ed561dbdb971589534c14cad6a77c66b954b524cb";
const OTHER_OPERATION: &str = "11c21bcdbc0ad34940cfdb6ed561dbdb971589534c14cad6a77c66b954b524cb";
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

#[tokio::test]
async fn resolved_indeterminate_operation_no_longer_blocks_the_next_apply() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("changeset-state.json");
    coordinator(&path)
        .insert(operation(OPERATION, LifecycleState::Indeterminate))
        .await
        .expect("insert");
    // Same tenant, same refusal text an apply hits.
    coordinator(&path)
        .insert(operation(OTHER_OPERATION, LifecycleState::Staged))
        .await
        .expect_err("an indeterminate operation blocks the tenant");

    mecmcp_runtime::state_cmd::run(
        StateAction::Resolve {
            state_file: path.clone(),
            operation_id: OPERATION.to_owned(),
            disposition: StateDisposition::Committed,
            confirmation: format!("RESOLVED {OPERATION} AS COMMITTED"),
            approval_digest_key_file: None,
        },
        OperationLimits::default(),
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
