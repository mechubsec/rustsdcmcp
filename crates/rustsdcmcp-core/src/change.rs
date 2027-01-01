//! SDC adapter for the shared preview-bound, two-person change lifecycle.

use crate::{
    DeployRequest, IpsApplyResult, IpsBatchPrepareResult, IpsPrepareResult, IpsRuleBatchWrite,
    IpsWriteAction, IpsWriteFamily, JobStatus, NatValidationReport, NatWriteOperation,
    ObjectValidationReport, ObjectWriteAction, PolicyOperation, PreviewRequest, SdcClient,
    SdcError, SdcIpsTransaction, SdcNatTransaction, SdcObjectTransaction, SdcPreparedChange,
    SdcPreparedIpsWrite, SdcPreparedNatWrite, SdcPreparedObjectWrite, WritableResource,
};
use async_trait::async_trait;
use mecmcp_audit::Attribution;
use mecmcp_changeset::{
    ApprovalDigestKey, ChangeSetOutput, ChangesetCoordinator, CommitOptions, CommitOutcome,
    CoordinatorError, DeviceTransaction, LifecycleState, OperationLimits, OperationRecord,
    RollbackOutcome, RollbackRef, StagedRecovery, UnlockOutcome, mutation_policy_signature,
    require_operation_fingerprint,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// Classifies change-control surfaces. Out-of-band kinds never take the
/// lab-mode waiver and always require an independent human approval, even
/// when the server runs with `--lab-mode`. A single lab operator cannot
/// resolve out-of-band drift from this server; the SD Cloud portal is the
/// path for that. That is a fail-closed outcome, not a gap to close later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// Object create/update/delete write.
    ObjectWrite,
    /// IPS signature or profile create/update write.
    IpsWrite,
    /// Firewall policy write.
    FirewallWrite,
    /// Firewall policy rule write.
    FirewallRuleWrite,
    /// License/certificate write.
    LicenseWrite,
    /// NAT policy write.
    NatWrite,
    /// Device inventory sync.
    DeviceSync,
    /// Firewall policy deploy (preview/commit).
    PolicyDeploy,
    /// Out-of-band change accept (P3, vendor-blocked; no caller exists yet).
    OobAccept,
    /// Out-of-band change reject (P4, vendor-blocked; no caller exists yet).
    OobReject,
}

impl ChangeKind {
    /// Whether this kind may take the single-operator lab-mode waiver.
    ///
    /// Only the OOB kinds refuse. Everything else keeps today's behavior.
    #[must_use]
    pub const fn allows_lab_mode_waiver(self) -> bool {
        !matches!(self, Self::OobAccept | Self::OobReject)
    }
}

/// Independently refuse an OOB apply unless it carries a genuine,
/// non-waived, second-principal approval.
///
/// This check does not trust the coordinator's `Approved` state or
/// `ChangeKind` routing at all: it re-derives the same verdict from the
/// change set's own fields, so a future `apply_sdc_oob_accept` or
/// `apply_sdc_oob_reject` that calls this is protected even if an upstream
/// refactor regresses the coordinator's own checks.
///
/// # Errors
///
/// Returns an error when `approval_waiver` is set, `approver` is `None`, or
/// `approver` equals `owner`.
pub fn require_human_approval_for_oob(change_set: &ChangeSetOutput) -> Result<(), SdcError> {
    let self_approved = change_set
        .approver
        .as_deref()
        .is_none_or(|approver| approver == change_set.owner);
    if change_set.approval_waiver.is_some() || self_approved {
        return Err(SdcError::ChangeControl(
            "out-of-band change resolution requires a genuine second-principal \
             approval; lab-mode waivers, unapproved change sets, and \
             self-approval are refused. Resolve this drift in the SD Cloud \
             portal instead."
                .to_owned(),
        ));
    }
    Ok(())
}

/// Output of the SDC prepare/plan phase.
#[derive(Debug, Clone, Serialize)]
pub struct PrepareResult {
    /// Shared two-person change-set record.
    pub change_set: ChangeSetOutput,
    /// Exact request and complete preview bound by the plan digest.
    pub prepared_change: SdcPreparedChange,
}

/// Result of applying, validating, and resolving an approved SDC deployment.
#[derive(Debug, Clone, Serialize)]
pub struct ApplyResult {
    /// Shared operation identifier.
    pub operation_id: String,
    /// Preview artifact used as the management-plane diff.
    pub preview: Value,
    /// Prepared-change validation result.
    pub validation: ValidationReport,
    /// Known, detached, or indeterminate commit disposition.
    pub outcome: CommitOutcome,
}

/// Validation result for a prepared SDC change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Whether the preview completed successfully and the envelope is intact.
    pub valid: bool,
    /// Preview job identifier.
    pub preview_job_id: Option<String>,
    /// Exact terminal preview status.
    pub status: crate::DeploymentStatus,
}

/// The request apply will send, refused unless it is exact.
///
/// It must be the previewed request and must name its targets. A change set
/// stored by an older version holds a request without targets, which the batch
/// endpoint it was written for would deploy to every assigned device.
fn checked_deploy_request(prepared: &SdcPreparedChange) -> Result<DeployRequest, SdcError> {
    let request: DeployRequest = serde_json::from_value(prepared.request().clone())
        .map_err(|_| SdcError::PreparedChange("deploy request is invalid".to_owned()))?;
    request.validate()?;
    let previewed: PreviewRequest = serde_json::from_value(
        prepared
            .preview()
            .get("preview_request")
            .cloned()
            .unwrap_or(Value::Null),
    )
    .map_err(|_| SdcError::PreparedChange("preview artifact has no request".to_owned()))?;
    if request != DeployRequest::from(&previewed) {
        return Err(SdcError::PreparedChange(
            "deploy request does not match the previewed request".to_owned(),
        ));
    }
    Ok(request)
}

/// The parts of a preview artifact that two previews of unchanged state share.
///
/// Compared at apply to detect edits made after approval. Kept: the request
/// (policies and targets), the overall status, each device's `device_id` and
/// `status`, and each device result's `device_id`, `status`, `format` and
/// `config_diff`. Dropped because they differ on every run: the preview job ID,
/// `device_name`, every `message`, entry order, and the layout and field
/// order of XML diffs.
fn stable_preview(preview: &Value) -> Value {
    fn entries(list: Option<&Value>, fields: &[&str]) -> Value {
        let mut picked: Vec<Value> = list
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        Value::Object(
                            fields
                                .iter()
                                .map(|field| {
                                    (
                                        (*field).to_owned(),
                                        item.get(*field).cloned().unwrap_or(Value::Null),
                                    )
                                })
                                .collect(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        for item in &mut picked {
            if item["format"] == "XML"
                && let Some(diff) = item["config_diff"].as_str()
            {
                item["config_diff"] = comparable_xml(diff);
            }
        }
        picked.sort_by_key(Value::to_string);
        Value::Array(picked)
    }
    serde_json::json!({
        "request": preview.get("preview_request"),
        "status": preview.pointer("/status/status"),
        "devices": entries(
            preview.pointer("/status/device_deployment_status"),
            &["device_id", "status"],
        ),
        "device_results": entries(
            preview.get("device_results"),
            &["device_id", "status", "format", "config_diff"],
        ),
    })
}

/// Reduce an XML diff to what two previews of unchanged state share.
///
/// SDC lists differently named siblings in any order, so the projection keeps
/// the order of same-named siblings only: rule order is significant, the order
/// of a rule's fields is not. The projection trims text and drops the root name,
/// so the sorted markup is compared too, which keeps every character. XML that
/// does not parse is compared as it is.
fn comparable_xml(diff: &str) -> Value {
    let compact = without_xml_layout(diff);
    let Ok(projection) = mecmcp_server::xml_to_json(&compact) else {
        return compact.into();
    };
    let mut markup: Vec<&str> = compact.split('<').collect();
    markup.sort_unstable();
    serde_json::json!({"projection": projection, "markup": markup})
}

/// Drop whitespace that stands alone between two XML tags.
///
/// SDC indents the same diff in one preview and not in the next. An element's
/// own text keeps every space, even when it is only spaces. A diff with CDATA
/// or comments is left alone, since a `>` in those does not close a tag.
fn without_xml_layout(xml: &str) -> String {
    if xml.contains("<!") {
        return xml.to_owned();
    }
    let mut compact = String::with_capacity(xml.len());
    // The tag that the last `>` closed, or `None` if that `>` was text.
    let mut closed_tag: Option<&str> = None;
    for piece in xml.trim_ascii_end().split_inclusive('>') {
        let trimmed = piece.trim_ascii_start();
        let is_layout = closed_tag.is_some_and(|tag| {
            let opens_element = !tag.starts_with(['/', '?']) && !tag.ends_with("/>");
            trimmed.starts_with('<') && !(opens_element && trimmed.starts_with("</"))
        });
        compact.push_str(if is_layout { trimmed } else { piece });
        closed_tag = piece.rsplit_once('<').map(|(_, tag)| tag);
    }
    compact
}

/// Classify a finished deploy job against the devices that were approved.
///
/// Success needs an overall `COMPLETED` and a `COMPLETED` result for every
/// approved device and for no other. A job where every device failed is a known
/// failure. Anything in between may have changed some devices, so it is
/// indeterminate rather than discardable.
fn deploy_outcome(request: &DeployRequest, deploy_id: &str, status: &JobStatus) -> CommitOutcome {
    let problems = status.device_problems(&crate::models::target_device_ids(&request.policies));
    if status.status.succeeded() && problems.is_empty() {
        return CommitOutcome::Reconciled {
            succeeded: true,
            job_id: Some(deploy_id.to_owned()),
            details: Some(format!("SDC deployment {deploy_id} completed")),
        };
    }
    let problems = crate::client::summarize(&problems);
    let failed =
        |device: &crate::DeviceStatusEntry| device.status == crate::DeviceDeploymentStatus::Failed;
    let every_device_failed = status.status == crate::DeploymentStatus::Failed
        && status.device_deployment_status.iter().all(failed)
        && crate::models::target_device_ids(&request.policies)
            .iter()
            .all(|named| {
                status
                    .device_deployment_status
                    .iter()
                    .any(|device| device.device_id == *named)
            });
    if every_device_failed {
        return CommitOutcome::Reconciled {
            succeeded: false,
            job_id: Some(deploy_id.to_owned()),
            details: Some(format!("SDC deployment {deploy_id} failed: {problems}")),
        };
    }
    CommitOutcome::Indeterminate {
        reason: format!(
            "SDC deployment {deploy_id} ended {} but not every approved device completed \
             ({problems}); some devices may hold the new policy, so check each in SDC",
            status.status.as_wire()
        ),
    }
}

/// SDC implementation of the shared transaction contract.
#[derive(Clone)]
pub struct SdcTransaction {
    client: SdcClient,
    expected_preview_digest: String,
    cancellation: CancellationToken,
    refused_before_write: Arc<AtomicBool>,
}

impl SdcTransaction {
    /// Bind a transaction to one exact preview digest.
    #[must_use]
    pub fn new(
        client: SdcClient,
        expected_preview_digest: impl Into<String>,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            client,
            expected_preview_digest: expected_preview_digest.into(),
            cancellation,
            refused_before_write: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Whether the last commit was refused with nothing deployed, so its
    /// operation may be discarded without an operator.
    #[must_use]
    pub fn refused_before_write(&self) -> bool {
        self.refused_before_write.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DeviceTransaction for SdcTransaction {
    type Action = SdcPreparedChange;
    type Staged = SdcPreparedChange;
    type Diff = Value;
    type Validation = ValidationReport;
    type Error = SdcError;

    async fn fingerprint(&self) -> Result<String, Self::Error> {
        Ok(self.expected_preview_digest.clone())
    }

    /// Sole validation point for the envelope.
    ///
    /// `stage` is the trust boundary: it is where a persisted or caller-supplied
    /// action enters, and the coordinator always runs it before `diff`,
    /// `validate`, or `commit` receive the staged value. Revalidating in each of
    /// those recomputes a SHA-256 over the canonicalized preview and reserializes
    /// the whole envelope -- up to `MAX_ARTIFACT_BYTES` (8 MiB) -- four times per
    /// apply, which scales with estate size for no additional guarantee.
    async fn stage(&self, actions: &[Self::Action]) -> Result<Self::Staged, Self::Error> {
        let [prepared] = actions else {
            return Err(SdcError::InvalidInput(
                "an SDC transaction requires exactly one prepared change",
            ));
        };
        prepared
            .validate()
            .map_err(|error| SdcError::PreparedChange(error.to_string()))?;
        if prepared.operation() != "policy_deploy"
            || prepared.preview_digest() != self.expected_preview_digest
        {
            return Err(SdcError::PreparedChange(
                "expected_preview_digest does not match the prepared change".to_owned(),
            ));
        }
        checked_deploy_request(prepared)?;
        Ok(prepared.clone())
    }

    async fn diff(&self, staged: &Self::Staged) -> Result<Self::Diff, Self::Error> {
        // Validated in `stage`; see the note there.
        Ok(staged.preview().clone())
    }

    async fn validate(&self, staged: &Self::Staged) -> Result<Self::Validation, Self::Error> {
        // Validated in `stage`; see the note there.
        let status: JobStatus =
            serde_json::from_value(staged.preview().get("status").cloned().ok_or(
                SdcError::PreparedChange("preview artifact is missing terminal status".to_owned()),
            )?)
            .map_err(|_| {
                SdcError::PreparedChange("preview artifact has invalid terminal status".to_owned())
            })?;
        if !status.status.succeeded() {
            return Err(SdcError::JobFailed {
                status: status.status,
            });
        }
        Ok(ValidationReport {
            valid: true,
            preview_job_id: Some(staged.preview_job_id().to_owned()),
            status: status.status,
        })
    }

    async fn commit(
        &self,
        staged: &Self::Staged,
        _attribution: &Attribution,
        options: &CommitOptions,
    ) -> Result<CommitOutcome, Self::Error> {
        // Until the deploy is submitted, every error is a refusal with nothing sent.
        self.refused_before_write.store(true, Ordering::SeqCst);
        if options.confirm_timeout.is_some() {
            return Err(SdcError::InvalidInput(
                "SDC does not support confirmed deployment",
            ));
        }
        // Validated in `stage`; see the note there.
        let request = checked_deploy_request(staged)?;
        // Preview again, immediately before anything is sent, and refuse if the
        // result differs from what was approved. If the preview cannot be read
        // the deploy is refused too: nothing has been sent yet, so it is safe
        // to retry or discard.
        let (_, fresh) = self
            .client
            .preview_policies(
                &PreviewRequest {
                    policies: request.policies.clone(),
                },
                &self.cancellation,
            )
            .await
            .map_err(|error| {
                SdcError::PreparedChange(format!(
                    "could not preview again before deploying, so nothing was sent: {error}"
                ))
            })?;
        let (approved, current) = (stable_preview(staged.preview()), stable_preview(&fresh));
        if approved != current {
            let changed: Vec<&str> = ["request", "status", "devices", "device_results"]
                .into_iter()
                .filter(|part| approved[*part] != current[*part])
                .collect();
            return Err(SdcError::PreparedChange(format!(
                "the policy preview changed after approval ({}); nothing was sent. \
                 Prepare the deployment again and have the new preview approved",
                changed.join(", ")
            )));
        }
        // From here the request may take effect, so only a definitive rejection
        // may fail the operation. Anything else leaves it indeterminate, with the
        // deploy ID where there is one, so it cannot be discarded and redeployed.
        self.refused_before_write.store(false, Ordering::SeqCst);
        let deploy_id = match self
            .client
            .submit_deploy(&request, &self.cancellation)
            .await
        {
            Ok(deploy_id) => deploy_id,
            Err(error) if !error.write_may_have_landed() => {
                self.refused_before_write
                    .store(error.releases_automatically(), Ordering::SeqCst);
                return Err(error);
            }
            Err(error) => {
                return Ok(CommitOutcome::Indeterminate {
                    reason: format!(
                        "the SDC deploy request was sent but no deploy ID was received \
                         ({error}); check SDC before deploying again"
                    ),
                });
            }
        };
        match self
            .client
            .await_deploy(&deploy_id, &self.cancellation)
            .await
        {
            Ok(status) => Ok(deploy_outcome(&request, &deploy_id, &status)),
            Err(error) => Ok(CommitOutcome::Indeterminate {
                reason: format!(
                    "SDC accepted deploy {deploy_id} but its outcome was not observed \
                     ({error}); check its status in SDC before deploying again"
                ),
            }),
        }
    }

    /// Report that there is nothing left to revert.
    ///
    /// `mecmcp-changeset::discard_operation` is the only caller. It refuses to
    /// discard an operation in `Validating`, `Committing`, `Committed`,
    /// `Discarded`, or `Indeterminate`, so anything reaching here either never
    /// reached the device or is `Failed` — and SDC reverts the device itself on
    /// a failed deploy, observed as `sduser` issuing `commit confirmed` and then
    /// `discard-changes` with a rollback.
    ///
    /// Returning `Err` here is worse than useless: `discard_operation` turns it
    /// into a `Failed` or `Indeterminate` record, and `Indeterminate` cannot be
    /// discarded again, so the operation would be permanently unrecoverable —
    /// the opposite of what a discard is for.
    ///
    /// This is not a claim that SDC supports arbitrary rollback. Archive and
    /// Custom variants are refused as the sibling transactions refuse them.
    async fn rollback(&self, to: RollbackRef) -> Result<RollbackOutcome, Self::Error> {
        match to {
            RollbackRef::CandidateRevert => Ok(RollbackOutcome {
                succeeded: true,
                details: Some(
                    "SDC reverts the device itself when a deploy fails, so a discarded \
                     operation has nothing left to revert locally"
                        .to_owned(),
                ),
            }),
            RollbackRef::Archive(_) | RollbackRef::Custom(_) => Err(SdcError::RollbackUnsupported),
        }
    }

    async fn unlock(&self) -> Result<UnlockOutcome, Self::Error> {
        Ok(UnlockOutcome::Released)
    }

    async fn confirm_commit(
        &self,
        _operation_id: &str,
        _attribution: &Attribution,
    ) -> Result<CommitOutcome, Self::Error> {
        Err(SdcError::InvalidInput(
            "SDC does not support confirmed deployment",
        ))
    }
}

/// A stored write as the approver sees it: as staged, plus its warnings.
fn with_warnings<T: serde::de::DeserializeOwned>(
    action: &Value,
    warnings: impl FnOnce(&T) -> Vec<String>,
) -> Result<Value, SdcError> {
    let prepared: T = serde_json::from_value(action.clone()).map_err(|error| {
        SdcError::ChangeControl(format!("failed to deserialize prepared write: {error}"))
    })?;
    let mut view = action.clone();
    view["warnings"] = Value::from(warnings(&prepared));
    Ok(view)
}

/// Output of the SDC object-write plan phase.
#[derive(Debug, Clone, Serialize)]
pub struct ObjectPrepareResult {
    /// Shared two-person change-set record.
    pub change_set: ChangeSetOutput,
    /// Exact object write bound by the plan digest.
    pub prepared_change: SdcPreparedObjectWrite,
    /// Advisory warnings to show the approver.
    pub warnings: Vec<String>,
}

/// Result of applying one approved SDC object write.
#[derive(Debug, Clone, Serialize)]
pub struct ObjectApplyResult {
    /// Shared operation identifier.
    pub operation_id: String,
    /// Before/after plan used as the management-plane diff.
    pub plan: Value,
    /// Drift and envelope validation result.
    pub validation: ObjectValidationReport,
    /// Known, detached, or indeterminate commit disposition.
    pub outcome: CommitOutcome,
}

/// Output of the SDC NAT-write plan phase.
#[derive(Debug, Clone, Serialize)]
pub struct NatPrepareResult {
    /// Shared two-person change-set record.
    pub change_set: ChangeSetOutput,
    /// Exact NAT write bound by the plan digest.
    pub prepared_change: SdcPreparedNatWrite,
    /// Advisory warnings to show the approver.
    pub warnings: Vec<String>,
}

/// Result of applying one approved SDC NAT write.
#[derive(Debug, Clone, Serialize)]
pub struct NatApplyResult {
    /// Shared operation identifier.
    pub operation_id: String,
    /// Before/after plan used as the management-plane diff.
    pub plan: Value,
    /// Drift and envelope validation result.
    pub validation: NatValidationReport,
    /// Known, detached, or indeterminate commit disposition.
    pub outcome: CommitOutcome,
}

/// Product adapter around the shared change-set coordinator.
pub struct ChangeManager {
    coordinator: Arc<ChangesetCoordinator>,
    client: SdcClient,
    tenant: String,
    endpoint: String,
    policy_signature: String,
    object_signature: String,
    ips_signature: String,
    nat_signature: String,
    firewall_rule_signature: String,
    license_signature: String,
    firewall_policy_signature: String,
    device_sync_signature: String,
}

impl ChangeManager {
    /// Load durable change-control state for one configured tenant.
    ///
    /// # Errors
    ///
    /// Returns an error when an absolute state path cannot be loaded safely.
    /// `lab_mode` waives the second principal for single-operator use. It is
    /// off in every deployment that does not ask for it, and the waiver is
    /// recorded rather than faked: `mecmcp-changeset` stores `approver: null`
    /// with `approval_waiver: "lab-mode"` and a waiver digest binding
    /// `(change_set_id, plan_digest, owner, approved_at)`, so a waived change
    /// set can never be mistaken for a genuine two-person approval.
    ///
    /// `approval_digest_key`, when set, both verifies any on-disk v6 (keyed)
    /// approval digest at load time and is carried forward to sign every
    /// approval this instance records afterwards. `None` keeps approvals on
    /// the unkeyed v5 digest.
    #[allow(clippy::too_many_arguments)]
    pub fn load(
        client: SdcClient,
        tenant: impl Into<String>,
        endpoint: impl Into<String>,
        state_path: Option<&Path>,
        approval_ttl: Duration,
        lab_mode: bool,
        evidence: Option<Arc<mecmcp_audit::recorder::EvidenceRecorder>>,
        approval_digest_key: Option<ApprovalDigestKey>,
    ) -> Result<Self, SdcError> {
        let tenant = tenant.into();
        let endpoint = endpoint.into();
        // The alias is a local name; the Organization ID is the tenant itself.
        let binding = format!("{tenant}:{}:{endpoint}", client.tenant_id());
        let policy_signature = mutation_policy_signature(format!("sdc-policy-deploy-v2:{binding}"));
        let object_signature = mutation_policy_signature(format!("sdc-object-write-v2:{binding}"));
        let ips_signature = mutation_policy_signature(format!("sdc-ips-write-v2:{binding}"));
        let nat_signature = mutation_policy_signature(format!("sdc-nat-write-v2:{binding}"));
        let firewall_policy_signature =
            mutation_policy_signature(format!("sdc-firewall-policy-write-v2:{binding}"));
        let firewall_rule_signature =
            mutation_policy_signature(format!("sdc-firewall-rule-write-v2:{binding}"));
        let license_signature =
            mutation_policy_signature(format!("sdc-license-write-v2:{binding}"));
        let device_sync_signature =
            mutation_policy_signature(format!("sdc-device-sync-v2:{binding}"));
        let mut coordinator = ChangesetCoordinator::load_with_recovery_and_key(
            state_path,
            OperationLimits::default(),
            approval_ttl,
            lab_mode,
            StagedRecovery::Discard,
            approval_digest_key,
        )
        .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        if let Some(recorder) = evidence {
            coordinator = coordinator.with_evidence(recorder);
        }
        Ok(Self {
            coordinator: Arc::new(coordinator),
            client,
            tenant,
            endpoint,
            policy_signature,
            object_signature,
            ips_signature,
            nat_signature,
            firewall_rule_signature,
            license_signature,
            firewall_policy_signature,
            device_sync_signature,
        })
    }

    /// Resolve an object's current state and create its digest-bound plan.
    ///
    /// Create carries no prior state; update and delete read the live object
    /// so the plan records exactly what the write would replace or remove.
    ///
    /// # Errors
    ///
    /// Returns an error when the target cannot be read, the envelope is
    /// invalid, or change-control state cannot be written.
    pub async fn prepare_object_write(
        &self,
        owner: String,
        action: ObjectWriteAction,
        resource: WritableResource,
        uuid: Option<String>,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<ObjectPrepareResult, SdcError> {
        let before = match (action, uuid.as_deref()) {
            (ObjectWriteAction::Create, _) => Value::Null,
            (_, Some(identifier)) => {
                self.client
                    .get_resource(resource.into(), identifier, cancellation)
                    .await?
            }
            (ObjectWriteAction::Update | ObjectWriteAction::Delete, None) => {
                return Err(SdcError::InvalidInput(
                    "update and delete require the target object UUID",
                ));
            }
        };
        let prepared = SdcPreparedObjectWrite::new(action, resource, uuid, request, before)?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.object_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::ObjectWrite)
            .await?;
        Ok(ObjectPrepareResult {
            change_set,
            warnings: prepared.warnings(),
            prepared_change: prepared,
        })
    }

    /// Discard an object write that failed before anything was sent to SDC.
    ///
    /// Returns a caller-facing description rather than an error: the original
    /// failure is what the operator needs, and this only says whether the
    /// blocked record was cleared.
    async fn release_unwritten(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &SdcObjectTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Apply, diff, drift-check, and commit one exact approved object write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match, the object drifted since
    /// prepare, or the SDC write fails.
    pub async fn apply_object_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<ObjectApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = SdcObjectTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "object_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // A refused validation records the operation `Failed`, which is
                // not terminal: it keeps blocking this principal with no
                // operator route out. Staging and validation only read, so
                // nothing was written and discarding is truthful.
                let detail = self
                    .release_unwritten(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.object_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Only a refusal that happened before anything was sent is safe
                // to discard. If the write may have landed, leaving the record
                // for reconciliation is the honest outcome even though it
                // blocks this principal.
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(ObjectApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Resolve an IPS signature's, profile's or rule's current state and
    /// create its digest-bound plan.
    ///
    /// Create carries no prior state; update and delete read the live object
    /// so the plan records exactly what the write would replace or remove, and
    /// so the predefined-signature guard sees the target's real origin. A rule
    /// also needs its parent `profile_uuid`, and both that profile and every
    /// signature the rule references must exist now, so a wrong UUID fails
    /// here rather than after an approval. Deleting a profile or signature
    /// that is still referenced is refused (see
    /// [`crate::ensure_unreferenced`]).
    ///
    /// # Errors
    ///
    /// Returns an error when the target, parent profile or a referenced
    /// signature cannot be read, the envelope or an IPS guard refuses it, a
    /// delete target is still referenced or its reference check cannot
    /// complete, or change-control state cannot be written.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_ips_write(
        &self,
        owner: String,
        action: IpsWriteAction,
        family: IpsWriteFamily,
        profile_uuid: Option<String>,
        uuid: Option<String>,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<IpsPrepareResult, SdcError> {
        let prepared = self
            .plan_ips_write(action, family, profile_uuid, uuid, request, cancellation)
            .await?;
        if let Some(profile) = prepared.profile_uuid() {
            // Existence checks only; nothing read here is bound into the plan.
            self.client
                .get_ips_object(IpsWriteFamily::Profile, None, profile, cancellation)
                .await?;
            for signature in crate::rule_signature_uuids(prepared.request()) {
                self.client
                    .get_ips_object(IpsWriteFamily::Signature, None, &signature, cancellation)
                    .await?;
            }
        }
        if let (IpsWriteAction::Delete, Some(target)) = (prepared.action(), prepared.uuid()) {
            // Runs after the envelope guards, so a predefined signature is
            // refused without a tenant-wide scan. Not repeated at apply: a
            // reference added in between is left to SDC's own `409`.
            crate::ensure_unreferenced(&self.client, prepared.family(), target, cancellation)
                .await?;
        }
        let change_set = self
            .create_ips_change_set(&owner, std::slice::from_ref(&prepared))
            .await?;
        Ok(IpsPrepareResult {
            change_set,
            prepared_change: prepared,
        })
    }

    /// Plan several IPS rule and exempt-rule writes inside one profile as a
    /// single change set: one plan digest over every write, in order, and one
    /// approval.
    ///
    /// Each write is planned exactly as [`Self::prepare_ips_write`] plans it:
    /// update and delete read the live rule, and every guard applies. The
    /// profile is read once and each referenced signature once, however many
    /// writes name it. Rules are leaves, so no reference scan runs.
    ///
    /// # Errors
    ///
    /// Returns an error when the change set is empty or carries more than
    /// [`crate::MAX_IPS_BATCH_WRITES`] writes, when any write fails to plan
    /// (named by its index), when two writes target the same rule, when the
    /// profile or a referenced signature cannot be read, or when
    /// change-control state cannot be written.
    pub async fn prepare_ips_rule_batch(
        &self,
        owner: String,
        profile_uuid: String,
        writes: Vec<IpsRuleBatchWrite>,
        cancellation: &CancellationToken,
    ) -> Result<IpsBatchPrepareResult, SdcError> {
        if writes.is_empty() || writes.len() > crate::MAX_IPS_BATCH_WRITES {
            return Err(SdcError::InvalidInput(
                "an IPS rule batch carries 1-32 writes",
            ));
        }
        // Bound the signature existence reads below before issuing any read.
        crate::ensure_batch_signature_budget(
            writes.iter().filter_map(|write| write.body.as_ref()),
        )?;
        // Existence check first, so a wrong profile fails before any rule read.
        self.client
            .get_ips_object(IpsWriteFamily::Profile, None, &profile_uuid, cancellation)
            .await?;
        let mut prepared = Vec::with_capacity(writes.len());
        for (index, write) in writes.into_iter().enumerate() {
            let planned = self
                .plan_ips_write(
                    write.action,
                    write.family.into(),
                    Some(profile_uuid.clone()),
                    write.uuid,
                    write.body.unwrap_or(Value::Null),
                    cancellation,
                )
                .await
                .map_err(|error| match error {
                    SdcError::Cancelled => SdcError::Cancelled,
                    error => SdcError::PreparedChange(format!("write {index}: {error}")),
                })?;
            prepared.push(planned);
        }
        crate::validate_ips_change_set(&prepared)?;
        // Existence checks only; nothing read here is bound into the plan.
        let signatures = prepared
            .iter()
            .flat_map(|write| crate::rule_signature_uuids(write.request()))
            .collect::<std::collections::BTreeSet<_>>();
        for signature in &signatures {
            self.client
                .get_ips_object(IpsWriteFamily::Signature, None, signature, cancellation)
                .await?;
        }
        let change_set = self.create_ips_change_set(&owner, &prepared).await?;
        Ok(IpsBatchPrepareResult {
            change_set,
            plan_digest: crate::ips_change_set_digest(&prepared)?,
            plan: crate::ips_change_set_plan(&prepared),
            prepared_changes: prepared,
        })
    }

    /// Record an IPS change set under its whole-set plan digest.
    async fn create_ips_change_set(
        &self,
        owner: &str,
        writes: &[SdcPreparedIpsWrite],
    ) -> Result<ChangeSetOutput, SdcError> {
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                writes.to_vec(),
                owner.to_owned(),
                crate::ips_change_set_digest(writes)?,
                self.ips_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        self.waive_if_lab_mode(change_set, owner, ChangeKind::IpsWrite)
            .await
    }

    /// Read one IPS write's before-state and build its digest-bound envelope.
    async fn plan_ips_write(
        &self,
        action: IpsWriteAction,
        family: IpsWriteFamily,
        profile_uuid: Option<String>,
        uuid: Option<String>,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<SdcPreparedIpsWrite, SdcError> {
        if family.requires_profile() != profile_uuid.is_some() {
            return Err(SdcError::InvalidInput(
                "families `rule` and `exempt_rule` require profile_uuid; `signature` and `profile` take none",
            ));
        }
        let before = match (action, uuid.as_deref()) {
            (IpsWriteAction::Create, None) => Value::Null,
            (IpsWriteAction::Create, Some(_)) => {
                return Err(SdcError::InvalidInput(
                    "create must not name a target UUID; SDC allocates it",
                ));
            }
            (IpsWriteAction::Update | IpsWriteAction::Delete, Some(identifier)) => {
                self.client
                    .get_ips_object(family, profile_uuid.as_deref(), identifier, cancellation)
                    .await?
            }
            (IpsWriteAction::Update | IpsWriteAction::Delete, None) => {
                return Err(SdcError::InvalidInput(
                    "update and delete require the target UUID",
                ));
            }
        };
        if action == IpsWriteAction::Delete && !request.is_null() {
            return Err(SdcError::InvalidInput("delete takes no body"));
        }
        match profile_uuid {
            Some(profile) if family == IpsWriteFamily::ExemptRule => {
                SdcPreparedIpsWrite::new_exempt_rule(action, profile, uuid, request, before)
            }
            Some(profile) => SdcPreparedIpsWrite::new_rule(action, profile, uuid, request, before),
            None => SdcPreparedIpsWrite::new(action, family, uuid, request, before),
        }
    }

    /// Discard an IPS write that failed before anything was sent to SDC.
    async fn release_unwritten_ips(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &SdcIpsTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Apply, diff, drift-check, and commit one exact approved IPS write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match, the target drifted since
    /// prepare, an IPS guard refuses the persisted plan, or the SDC write fails.
    pub async fn apply_ips_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<IpsApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = SdcIpsTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "ips_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // Staging and validation only read, so nothing was written and
                // discarding the non-terminal `Failed` record is truthful.
                let detail = self
                    .release_unwritten_ips(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.ips_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Only a refusal before anything was sent is safe to discard.
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_ips(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(IpsApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
            created_uuid: transaction.created_uuid(),
            writes: transaction.write_outcomes(),
        })
    }

    /// Resolve a firewall policy's current state and create its digest-bound plan.
    ///
    /// Create carries no prior state; update and delete read the live policy
    /// so the plan records exactly what the write would replace or remove.
    ///
    /// # Errors
    ///
    /// Returns an error when the target cannot be read, the envelope is
    /// invalid, or change-control state cannot be written.
    pub async fn prepare_firewall_write(
        &self,
        owner: String,
        action: crate::FirewallWriteOperation,
        uuid: Option<String>,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<crate::FirewallPrepareResult, SdcError> {
        let before = match (action, uuid.as_deref()) {
            (crate::FirewallWriteOperation::CreatePolicy, _) => Value::Null,
            (_, Some(identifier)) => {
                self.client
                    .get_firewall_policy(identifier, cancellation)
                    .await?
            }
            (
                crate::FirewallWriteOperation::UpdatePolicy
                | crate::FirewallWriteOperation::DeletePolicy,
                None,
            ) => {
                return Err(SdcError::InvalidInput(
                    "update and delete require the target policy UUID",
                ));
            }
        };
        let prepared = crate::SdcPreparedFirewallWrite::new(action, uuid, request, before)?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.firewall_policy_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::FirewallWrite)
            .await?;
        Ok(crate::FirewallPrepareResult {
            change_set,
            prepared_change: prepared,
        })
    }

    /// Apply, diff, drift-check, and commit one exact approved firewall policy write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match, the policy drifted since
    /// prepare, or the SDC write fails.
    pub async fn apply_firewall_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<crate::FirewallApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = crate::SdcFirewallTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "firewall_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // A refused validation records the operation `Failed`, which is
                // not terminal: it keeps blocking this principal with no
                // operator route out. Staging and validation only read, so
                // nothing was written and discarding is truthful.
                let detail = self
                    .release_unwritten_firewall(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.firewall_policy_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Only a refusal that happened before anything was sent is safe
                // to discard. If the write may have landed, leaving the record
                // for reconciliation is the honest outcome even though it
                // blocks this principal.
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_firewall(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(crate::FirewallApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Discard a firewall write that failed before anything was sent to SDC.
    ///
    /// Returns a caller-facing description rather than an error: the original
    /// failure is what the operator needs, and this only says whether the
    /// blocked record was cleared.
    async fn release_unwritten_firewall(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &crate::SdcFirewallTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned firewall write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned firewall write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Prepare a license or certificate write.
    ///
    /// Reads the current state of licenses or certificates on the device so
    /// the plan records exactly what the write would change. Apply refuses if
    /// that state has since moved.
    ///
    /// # Errors
    ///
    /// Returns an error when the target cannot be read, the envelope is
    /// invalid, or change-control state cannot be written.
    pub async fn prepare_license_write(
        &self,
        owner: String,
        action: crate::LicenseWriteOperation,
        device_uuid: String,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<crate::LicensePrepareResult, SdcError> {
        // Read the device's current license or certificate state so the digest
        // binds to observed reality and apply can detect drift.
        let before =
            crate::license_write::observe_state(&self.client, action, &device_uuid, cancellation)
                .await?;
        if action == crate::LicenseWriteOperation::DeleteCertificate {
            crate::license_write::check_delete_target(&request, &before)?;
        }
        let prepared = crate::SdcPreparedLicenseWrite::new(action, device_uuid, request, before)?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.license_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::LicenseWrite)
            .await?;
        Ok(crate::LicensePrepareResult {
            change_set,
            prepared_change: prepared,
        })
    }

    /// Apply, diff, and commit one exact approved license/certificate write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match or the SDC write fails.
    pub async fn apply_license_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<crate::LicenseApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = crate::SdcLicenseTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "license_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                let detail = self
                    .release_unwritten_license(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.license_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_license(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(crate::LicenseApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Read each device's current inventory state and create a digest-bound plan.
    ///
    /// `BulkSyncDevices` **imports**, and reconciles **inventory only** — it
    /// leaves `device_config_state` untouched, so it is not a remedy for
    /// out-of-band configuration drift (`docs/sdc-api/README.md` §5). It is
    /// gated because it changes what SDC believes about a device, and later
    /// previews and deploys are computed against those beliefs.
    ///
    /// # Errors
    ///
    /// Returns an error if a device cannot be read or the plan cannot be built.
    pub async fn prepare_device_sync(
        &self,
        owner: String,
        device_uuids: Vec<String>,
        cancellation: &CancellationToken,
    ) -> Result<crate::DeviceSyncPrepareResult, SdcError> {
        // Validate and canonicalise *before* any read. Doing it afterwards made
        // the 64-device bound bound nothing outbound: a call naming a thousand
        // devices, or one bad identifier in last place, still issued a GET per
        // preceding entry against the tenant's rate limit before being refused.
        let device_uuids = crate::SdcPreparedDeviceSync::canonical_device_list(device_uuids)?;

        // Read each device so the digest binds to observed reality — the
        // inventory pair this sync moves, not `device_config_state`, which it
        // leaves untouched.
        let mut before = serde_json::Map::new();
        for uuid in &device_uuids {
            let device = self.client.get_device(uuid, cancellation).await?;
            before.insert(uuid.clone(), device);
        }
        let prepared = crate::SdcPreparedDeviceSync::new(device_uuids, Value::Object(before))?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.device_sync_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::DeviceSync)
            .await?;
        Ok(crate::DeviceSyncPrepareResult {
            change_set,
            prepared_change: prepared,
        })
    }

    /// Run one exact approved device inventory sync.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match or the sync fails.
    pub async fn apply_device_sync(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<crate::DeviceSyncApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = crate::SdcDeviceSyncTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "device_sync",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                let detail = self
                    .release_unwritten_device_sync(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.device_sync_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_device_sync(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(crate::DeviceSyncApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Discard a planned sync that refused before anything reached SDC.
    ///
    /// Same contract as the licence equivalent: the transaction's
    /// `refused_before_write` flag is the only way the caller can tell "nothing
    /// was sent" from "the request may have landed", because the coordinator
    /// flattens the error into a string.
    async fn release_unwritten_device_sync(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &crate::SdcDeviceSyncTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned device sync was discarded".to_owned(),
            Err(error) => format!("the planned device sync could not be discarded: {error}"),
        }
    }

    /// Discard a license write that failed before anything was sent to SDC.
    ///
    /// Returns a caller-facing description rather than an error: the original
    /// failure is what the operator needs, and this only says whether the
    /// blocked record was cleared.
    async fn release_unwritten_license(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &crate::SdcLicenseTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned license write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned license write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Resolve a firewall rule's current state and create its digest-bound plan.
    ///
    /// Create carries no prior state; update and delete read the live rule so
    /// the plan records exactly what the write would replace or remove.
    /// `position` is only meaningful on create (0 = top) and is merged into the
    /// request body so the digest covers where the rule lands.
    ///
    /// # Errors
    ///
    /// Returns an error when the arguments do not fit the action, the target
    /// cannot be read, the envelope is invalid, or change-control state cannot
    /// be written.
    pub async fn prepare_firewall_rule_write(
        &self,
        owner: String,
        action: crate::FirewallRuleWriteOperation,
        location: crate::FirewallRuleLocation,
        position: Option<u32>,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<crate::FirewallRulePrepareResult, SdcError> {
        use crate::FirewallRuleWriteOperation::{Create, Delete, Update};

        let mut request = request;
        match action {
            Create => {
                let Some(fields) = request.as_object_mut() else {
                    return Err(SdcError::InvalidInput(
                        "body must be a JSON object for create",
                    ));
                };
                if let Some(position) = position {
                    if fields.contains_key("position") {
                        return Err(SdcError::InvalidInput(
                            "give position either as the argument or in the body, not both",
                        ));
                    }
                    fields.insert("position".to_owned(), Value::from(position));
                }
            }
            Update | Delete => {
                if position.is_some() {
                    return Err(SdcError::InvalidInput("position is only valid on create"));
                }
                if action == Delete && !request.is_null() {
                    return Err(SdcError::InvalidInput("body must be absent for delete"));
                }
            }
        }
        let before = match (action, location.rule_uuid.as_deref()) {
            (Create, None) if crate::rule_write::is_positioned(&request) => {
                self.client
                    .get_firewall_layout(
                        &location.policy_uuid,
                        location.scope.as_str(),
                        cancellation,
                    )
                    .await?
            }
            (Create, None) => Value::Null,
            (Create, Some(_)) => {
                return Err(SdcError::InvalidInput(
                    "rule_uuid must be absent for create",
                ));
            }
            (Update | Delete, None) => {
                return Err(SdcError::InvalidInput(
                    "rule_uuid is required for update and delete",
                ));
            }
            (Update | Delete, Some(rule_uuid)) => {
                self.client
                    .get_firewall_rule_at(
                        &location.policy_uuid,
                        location.scope.as_str(),
                        location.group_uuid.as_deref(),
                        rule_uuid,
                        cancellation,
                    )
                    .await?
            }
        };
        let prepared = crate::SdcPreparedFirewallRuleWrite::new(action, location, request, before)?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.firewall_rule_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::FirewallRuleWrite)
            .await?;
        Ok(crate::FirewallRulePrepareResult {
            change_set,
            warnings: prepared.warnings(),
            prepared_change: prepared,
        })
    }

    /// Discard a rule write that failed before anything was sent to SDC.
    async fn release_unwritten_firewall_rule(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &crate::SdcFirewallRuleTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned firewall rule write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned firewall rule write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Apply, diff, drift-check, and commit one exact approved rule write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match, the rule drifted since
    /// prepare, or the SDC write fails.
    pub async fn apply_firewall_rule_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<crate::FirewallRuleApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = crate::SdcFirewallRuleTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "firewall_rule_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // Staging and validation only read, so nothing was written and
                // discarding the blocked record is truthful.
                let detail = self
                    .release_unwritten_firewall_rule(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.firewall_rule_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Only a refusal before anything was sent is safe to discard.
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_firewall_rule(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(crate::FirewallRuleApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Observe a firewall scope's ordering and create a digest-bound plan for
    /// moving rules or creating a rule group.
    ///
    /// The plan records the scope's current rule and group ordering, so apply
    /// refuses if that ordering changed in the meantime.
    ///
    /// # Errors
    ///
    /// Returns an error when the arguments do not fit the action, the scope
    /// cannot be read, the envelope is invalid, or change-control state cannot
    /// be written.
    pub async fn prepare_firewall_layout_write(
        &self,
        owner: String,
        request: crate::FirewallLayoutRequest,
        cancellation: &CancellationToken,
    ) -> Result<crate::FirewallRuleLayoutPrepareResult, SdcError> {
        let before = self
            .client
            .get_firewall_layout(&request.policy_uuid, request.scope.as_str(), cancellation)
            .await?;
        let crate::FirewallLayoutRequest {
            policy_uuid,
            scope,
            change,
        } = request;
        let prepared = match change {
            crate::FirewallLayoutChange::MoveRules {
                rule_uuids,
                target_group_uuid,
                position,
            } => crate::SdcPreparedFirewallRuleLayout::move_rules(
                policy_uuid,
                scope,
                rule_uuids,
                target_group_uuid,
                position,
                before,
            )?,
            crate::FirewallLayoutChange::CreateGroup {
                name,
                description,
                position,
            } => crate::SdcPreparedFirewallRuleLayout::create_group(
                policy_uuid,
                scope,
                name,
                description,
                position,
                before,
            )?,
        };
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.firewall_rule_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::FirewallRuleWrite)
            .await?;
        Ok(crate::FirewallRuleLayoutPrepareResult {
            change_set,
            prepared_change: prepared,
        })
    }

    /// Discard a layout write that failed before anything was sent to SDC.
    async fn release_unwritten_firewall_layout(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &crate::SdcFirewallRuleLayoutTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned firewall rule layout write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned firewall rule layout write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Apply, diff, drift-check, and commit one exact approved rule layout write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match, the scope ordering changed since
    /// prepare, or the SDC write fails.
    pub async fn apply_firewall_layout_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<crate::FirewallRuleLayoutApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = crate::SdcFirewallRuleLayoutTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "firewall_rule_layout_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // Staging and validation only read, so nothing was written and
                // discarding the blocked record is truthful.
                let detail = self
                    .release_unwritten_firewall_layout(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.firewall_rule_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Only a refusal before anything was sent is safe to discard.
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_firewall_layout(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(crate::FirewallRuleLayoutApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Resolve a NAT object's current state and create its digest-bound plan.
    ///
    /// Create carries no prior state; update and delete read the live object
    /// so the plan records exactly what the write would replace or remove.
    ///
    /// # Errors
    ///
    /// Returns an error when the target cannot be read, the envelope is
    /// invalid, or change-control state cannot be written.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_nat_write(
        &self,
        owner: String,
        action: NatWriteOperation,
        policy_id: Option<String>,
        rule_id: Option<String>,
        group_id: Option<String>,
        request: Value,
        cancellation: &CancellationToken,
    ) -> Result<NatPrepareResult, SdcError> {
        use NatWriteOperation::*;

        let before = match action {
            CreateRule | CreateRuleGroup if crate::rule_write::is_positioned(&request) => {
                let Some(ref pid) = policy_id else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for rule operations",
                    ));
                };
                self.client.get_nat_layout(pid, cancellation).await?
            }
            CreatePolicy | CreateRule | CreateRuleGroup => Value::Null,
            UpdatePolicy | DeletePolicy => {
                let Some(ref pid) = policy_id else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for policy operations",
                    ));
                };
                self.client.get_nat_policy(pid, cancellation).await?
            }
            UpdateRule | DeleteRule => {
                let Some(ref pid) = policy_id else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for rule operations",
                    ));
                };
                let Some(ref rid) = rule_id else {
                    return Err(SdcError::InvalidInput(
                        "rule_id required for rule operations",
                    ));
                };
                self.client.get_nat_rule(pid, rid, cancellation).await?
            }
            UpdateRuleGroup => {
                let Some(ref pid) = policy_id else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for rule group operations",
                    ));
                };
                let Some(ref gid) = group_id else {
                    return Err(SdcError::InvalidInput(
                        "group_id required for rule group operations",
                    ));
                };
                self.client
                    .get_nat_rule_group(pid, gid, cancellation)
                    .await?
            }
        };

        let prepared =
            SdcPreparedNatWrite::new(action, policy_id, rule_id, group_id, request, before)?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.plan_digest().to_owned(),
                self.nat_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::NatWrite)
            .await?;
        Ok(NatPrepareResult {
            change_set,
            warnings: prepared.warnings(),
            prepared_change: prepared,
        })
    }

    /// Discard a NAT write that failed before anything was sent to SDC.
    ///
    /// Returns a caller-facing description rather than an error: the original
    /// failure is what the operator needs, and this only says whether the
    /// blocked record was cleared.
    async fn release_unwritten_nat(
        &self,
        operation_id: &str,
        owner: &str,
        expected_plan_digest: &str,
        transaction: &SdcNatTransaction,
        cancellation: &CancellationToken,
    ) -> String {
        match self
            .coordinator
            .discard_operation(
                operation_id,
                &self.tenant,
                owner,
                expected_plan_digest,
                transaction,
                cancellation,
            )
            .await
        {
            Ok(_) => "the planned NAT write was discarded".to_owned(),
            Err(discard_error) => format!(
                "the planned NAT write also could not be discarded and needs manual resolution: {discard_error}"
            ),
        }
    }

    /// Apply, diff, drift-check, and commit one exact approved NAT write.
    ///
    /// # Errors
    ///
    /// Returns an error when approval does not match, the object drifted since
    /// prepare, or the SDC write fails.
    pub async fn apply_nat_write(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_plan_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<NatApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let transaction = SdcNatTransaction::new(
            self.client.clone(),
            expected_plan_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_plan_digest.clone(),
                &transaction,
                "nat_write",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let plan = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = match self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
        {
            Ok(report) => report,
            Err(error) => {
                // A refused validation records the operation `Failed`, which is
                // not terminal: it keeps blocking this principal with no
                // operator route out. Staging and validation only read, so
                // nothing was written and discarding is truthful.
                let detail = self
                    .release_unwritten_nat(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_plan_digest,
                &self.nat_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // Only a refusal that happened before anything was sent is safe
                // to discard. If the write may have landed, leaving the record
                // for reconciliation is the honest outcome even though it
                // blocks this principal.
                if !transaction.refused_before_write() {
                    return Err(SdcError::ChangeControl(error.to_string()));
                }
                let detail = self
                    .release_unwritten_nat(
                        &operation_id,
                        &owner,
                        &expected_plan_digest,
                        &transaction,
                        cancellation,
                    )
                    .await;
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(NatApplyResult {
            operation_id,
            plan,
            validation,
            outcome,
        })
    }

    /// Resolve a preview and create its digest-bound two-person plan.
    pub async fn prepare(
        &self,
        owner: String,
        policies: Vec<PolicyOperation>,
        cancellation: &CancellationToken,
    ) -> Result<PrepareResult, SdcError> {
        for operation in &policies {
            crate::models::validate_deploy_targets(&operation.deploy_targets)?;
            crate::models::validate_deploy_targets(&operation.undeploy_targets)?;
        }
        let prepared = self
            .client
            .prepare_policy_deploy(policies, cancellation)
            .await?;
        let change_set = self
            .coordinator
            .create_change_set(
                self.tenant.clone(),
                vec![prepared.clone()],
                owner.clone(),
                prepared.preview_digest().to_owned(),
                self.policy_signature.clone(),
                None,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let change_set = self
            .waive_if_lab_mode(change_set, &owner, ChangeKind::PolicyDeploy)
            .await?;
        Ok(PrepareResult {
            change_set,
            prepared_change: prepared,
        })
    }

    /// Waive approval at creation when the server runs in lab mode.
    ///
    /// `mecmcp/docs/PACKAGING.md` requires the waiver be applied automatically
    /// at creation rather than through a separate tool: starting the service
    /// with `--lab-mode` is already the deliberate decision to run without a
    /// second reviewer, and the operator's flow stays plan-then-apply exactly
    /// as in production.
    ///
    /// Setting the coordinator's `lab_mode` flag alone is **not** enough —
    /// nothing waives, and a single operator still cannot move a plan past
    /// `Planned`. mecmcp#94 recorded exactly that defect on a sibling server,
    /// where the flag was wired but no caller invoked the waiver. A test pins
    /// this so the flag cannot become inert again.
    ///
    /// Upstream refuses the waiver unless lab mode is on and the caller owns
    /// the change set, and records it as `approver: null` with
    /// `approval_waiver: "lab-mode"` plus its own digest.
    async fn waive_if_lab_mode(
        &self,
        change_set: ChangeSetOutput,
        owner: &str,
        kind: ChangeKind,
    ) -> Result<ChangeSetOutput, SdcError> {
        // OOB kinds never take the waiver, regardless of `--lab-mode`.
        // Checked before the lab-mode flag itself so the kind is the single
        // thing a caller must get right.
        if !kind.allows_lab_mode_waiver() {
            return Ok(change_set);
        }
        if !self.coordinator.lab_mode() {
            return Ok(change_set);
        }
        self.coordinator
            .waive_approval(
                change_set.change_set_id.clone(),
                self.tenant.clone(),
                owner.to_owned(),
                change_set.digest.clone(),
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))
    }

    /// Refuse a stored change set prepared for a different tenant, tenant ID or
    /// endpoint, before it is approved or an operation is recorded for it.
    async fn require_current_binding(&self, change_set_id: &str) -> Result<(), SdcError> {
        let stored = self
            .coordinator
            .change_set(change_set_id, &self.tenant)
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let current = [
            &self.policy_signature,
            &self.object_signature,
            &self.ips_signature,
            &self.nat_signature,
            &self.firewall_rule_signature,
            &self.license_signature,
            &self.device_sync_signature,
            &self.firewall_policy_signature,
        ];
        if current.contains(&&stored.policy_signature) {
            return Ok(());
        }
        Err(SdcError::ChangeControl(
            "change set was prepared for a different tenant configuration or an earlier \
             version; cancel it and prepare again"
                .to_owned(),
        ))
    }

    /// Record an independent human principal's approval of one exact plan digest.
    ///
    /// This server does not yet bind approvers to a verified IdP assertion
    /// (no `Mecmcp-Approver-Assertion` support), so the approver identity is
    /// always the token-asserted variant: a principal name plus its token's
    /// declared actor type.
    pub async fn approve(
        &self,
        change_set_id: String,
        approver: String,
        expected_digest: String,
        approver_actor_type: mecmcp_audit::ActorType,
    ) -> Result<ChangeSetOutput, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        let approver = mecmcp_changeset::ApproverIdentity::TokenAsserted {
            principal: approver,
            actor_type: approver_actor_type,
        };
        self.coordinator
            .approve_change_set(
                change_set_id,
                self.tenant.clone(),
                &approver,
                expected_digest,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))
    }

    /// Withdraw a change set that has not been applied.
    ///
    /// # Errors
    ///
    /// Returns [`SdcError::ChangeControl`] when the change set is unknown, is
    /// applying or applied, or `principal` is neither its owner nor approver.
    pub async fn cancel(
        &self,
        change_set_id: String,
        principal: String,
    ) -> Result<ChangeSetOutput, SdcError> {
        self.coordinator
            .cancel_change_set(change_set_id, self.tenant.clone(), principal)
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))
    }

    /// Discard a terminal-but-unreconciled operation so applies are unblocked.
    ///
    /// A failed deploy leaves an operation that refuses every later apply on the
    /// tenant with "the device already has an active or unreconciled operation".
    /// Without this, the only remedy is editing the change-set state file on a
    /// running deployment, which is the file the whole design exists to keep
    /// hands out of.
    ///
    /// The caller must supply the operation's expected fingerprint, so a stale
    /// client cannot clear an operation it has not read. Upstream additionally
    /// refuses any operation that is `Validating`, `Committing`, `Committed`,
    /// `Discarded`, or `Indeterminate`, and refuses a caller who does not own it.
    ///
    /// # Errors
    ///
    /// Returns [`SdcError::ChangeControl`] when the operation is unknown, not
    /// owned by `owner`, in a state that cannot be discarded, or when the
    /// fingerprint does not match.
    pub async fn discard(
        &self,
        operation_id: String,
        owner: String,
        expected_fingerprint: String,
        cancellation: &CancellationToken,
    ) -> Result<String, SdcError> {
        if let Some(fingerprint) = self
            .clear_failed_ips_write(&operation_id, &owner, &expected_fingerprint, cancellation)
            .await?
        {
            return Ok(fingerprint);
        }
        let transaction = SdcTransaction::new(
            self.client.clone(),
            expected_fingerprint.clone(),
            cancellation.clone(),
        );
        self.coordinator
            .discard_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_fingerprint,
                &transaction,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))
    }

    /// Clear a `Failed` IPS write operation without the generic discard's
    /// revert, keeping its failure details.
    ///
    /// SDC applies IPS writes directly, so there is nothing to revert: after a
    /// partially applied batch the earlier writes stay in SDC. The generic
    /// discard would record "candidate reverted" over the details that name
    /// them. Returns `None` for every other operation, which takes the generic
    /// path and its errors.
    ///
    /// # Errors
    ///
    /// Returns [`SdcError::ChangeControl`] when the fingerprint does not match,
    /// the operation was settled while this waited for the tenant guard, or the
    /// state cannot be persisted.
    async fn clear_failed_ips_write(
        &self,
        operation_id: &str,
        owner: &str,
        expected_fingerprint: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>, SdcError> {
        let is_failed_ips_write = |record: &OperationRecord| {
            record.state == LifecycleState::Failed
                && record
                    .actions
                    .first()
                    .and_then(|action| action.get("operation"))
                    .and_then(Value::as_str)
                    == Some("ips_write")
        };
        match self
            .coordinator
            .record(operation_id, owner, &self.tenant)
            .await
        {
            Ok(record) if is_failed_ips_write(&record) => {}
            _ => return Ok(None),
        }
        let _guard = self
            .coordinator
            .device_guard(&self.tenant, cancellation)
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        // The guard can win a tie with cancellation; a cancelled caller must not
        // unblock the tenant behind its back.
        if cancellation.is_cancelled() {
            return Err(SdcError::ChangeControl(
                CoordinatorError::new("device", "operation cancelled").to_string(),
            ));
        }
        // Re-read under the guard, as the generic discard does: another discard
        // may have settled the operation while this one waited.
        let mut record = self
            .coordinator
            .record(operation_id, owner, &self.tenant)
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        if !is_failed_ips_write(&record) {
            return Err(SdcError::ChangeControl(
                CoordinatorError::new(
                    "operation_id",
                    "operation cannot be discarded in its current state",
                )
                .to_string(),
            ));
        }
        // SDC has no candidate to read, so the expected fingerprint stands in
        // for the actual one, as in `SdcTransaction::fingerprint`; this checks
        // it against the operation's own.
        require_operation_fingerprint(&record, expected_fingerprint, expected_fingerprint)
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let failure = record.details.take().unwrap_or_default();
        record.details = Some(format!(
            "cleared by {owner} without a revert; any write recorded as applied remains in \
             SDC. {failure}"
        ));
        record.state = LifecycleState::Discarded;
        record.config_lock_held = false;
        self.coordinator
            .update(record.clone())
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        Ok(Some(record.current))
    }

    /// Return current shared change-set state.
    pub async fn status(&self, change_set_id: String) -> Result<ChangeSetOutput, SdcError> {
        self.coordinator
            .change_set_status(change_set_id, self.tenant.clone())
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))
    }

    /// Retrieve the prepared change from a change set, including preview_digest.
    ///
    /// This method accesses the stored change-set actions and deserializes the first
    /// action as `SdcPreparedChange`, returning it if valid. Use this to recover the
    /// preview digest after `prepare_sdc_policy_deploy` when the original `PrepareResult`
    /// was not persisted by the caller.
    ///
    /// # Errors
    ///
    /// Returns an error if the change set does not exist, the actions cannot be
    /// deserialized as `SdcPreparedChange`, or the change set has no actions.
    pub async fn prepared_change(&self, change_set_id: String) -> Result<Value, SdcError> {
        // Keyed by tenant, because that is what every `create_change_set` in
        // this file stores. It read `self.endpoint` before, so the lookup
        // mismatched for every change set this server had ever created and the
        // tool answered "change set belongs to another device" every time
        // (#81).
        let record = self
            .coordinator
            .change_set(&change_set_id, &self.tenant)
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;

        let action = record
            .actions
            .first()
            .ok_or_else(|| SdcError::ChangeControl("change set has no actions".to_owned()))?;

        // Dispatch on the prepared kind. Deserializing straight into
        // `SdcPreparedChange` would reject four of the five: it is the
        // policy-deploy type, and every prepared type denies unknown fields.
        match action.get("operation").and_then(Value::as_str) {
            // A licence or certificate write carries device state read from the
            // same endpoints the read tools project, so it goes back projected
            // (#55). The stored action is untouched — the digest and drift
            // detection depend on it staying raw.
            Some("license_write") => {
                let prepared: crate::SdcPreparedLicenseWrite =
                    serde_json::from_value(action.clone()).map_err(|error| {
                        SdcError::ChangeControl(format!(
                            "failed to deserialize prepared license write: {error}"
                        ))
                    })?;
                prepared.caller_view()
            }
            // An IPS change set of several writes is approved as a whole, so
            // the approver sees every write, in the order apply sends them.
            // `plan_digest` is the whole-set digest apply takes as
            // `expected_plan_digest`; each write's own digest would be refused.
            // It is recomputed from the stored writes, so a caller that lost
            // the prepare response can still apply.
            Some("ips_write") if record.actions.len() > 1 => {
                let writes: Vec<SdcPreparedIpsWrite> = serde_json::from_value(Value::Array(
                    record.actions.clone(),
                ))
                .map_err(|error| {
                    SdcError::ChangeControl(format!(
                        "failed to deserialize prepared IPS writes: {error}"
                    ))
                })?;
                Ok(serde_json::json!({
                    "operation": "ips_write_batch",
                    "plan_digest": crate::ips_change_set_digest(&writes)?,
                    "write_count": writes.len(),
                    "writes": record.actions,
                }))
            }
            Some("object_write") => {
                with_warnings::<crate::SdcPreparedObjectWrite>(action, |write| write.warnings())
            }
            Some("firewall_rule_write") => {
                with_warnings::<crate::SdcPreparedFirewallRuleWrite>(action, |write| {
                    write.warnings()
                })
            }
            Some("nat_write") => {
                with_warnings::<crate::SdcPreparedNatWrite>(action, |write| write.warnings())
            }
            // Every other kind is returned as staged. Their before-state comes
            // from endpoints with no read-path allowlist, so there is nothing
            // to project and inventing one here would diverge from the reads.
            Some(_) => Ok(action.clone()),
            None => Err(SdcError::ChangeControl(
                "staged change does not name an operation".to_owned(),
            )),
        }
    }

    /// Apply, diff, validate, and deploy one exact approved plan.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply(
        &self,
        change_set_id: String,
        owner: String,
        expected_digest: String,
        expected_preview_digest: String,
        attribution: &Attribution,
        cancellation: &CancellationToken,
    ) -> Result<ApplyResult, SdcError> {
        self.require_current_binding(&change_set_id).await?;
        // Refuse a pre-upgrade change set before the coordinator records an
        // operation for it: nothing was started, so nothing needs resolving.
        let stored = self
            .coordinator
            .change_set(&change_set_id, &self.tenant)
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        if let Some(prepared) = stored
            .actions
            .first()
            .and_then(|action| serde_json::from_value::<SdcPreparedChange>(action.clone()).ok())
        {
            checked_deploy_request(&prepared)?;
        }
        let transaction = SdcTransaction::new(
            self.client.clone(),
            expected_preview_digest.clone(),
            cancellation.clone(),
        );
        let applied = self
            .coordinator
            .apply_change_set(
                change_set_id,
                self.tenant.clone(),
                self.endpoint.clone(),
                owner.clone(),
                expected_digest,
                expected_preview_digest.clone(),
                &transaction,
                "policy_deploy",
                None,
                None,
                attribution,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let operation_id = applied.operation_id;
        let staged = applied.staged;
        let preview = self
            .coordinator
            .diff_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_preview_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let validation = self
            .coordinator
            .validate_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_preview_digest,
                &transaction,
                &staged,
                cancellation,
            )
            .await
            .map_err(|error| SdcError::ChangeControl(error.to_string()))?;
        let outcome = match self
            .coordinator
            .commit_operation(
                &operation_id,
                &self.tenant,
                &owner,
                &expected_preview_digest,
                &self.policy_signature,
                &transaction,
                &staged,
                attribution,
                &CommitOptions::default(),
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) if !transaction.refused_before_write() => {
                return Err(SdcError::ChangeControl(error.to_string()));
            }
            Err(error) => {
                let detail = match self
                    .coordinator
                    .discard_operation(
                        &operation_id,
                        &self.tenant,
                        &owner,
                        &expected_preview_digest,
                        &transaction,
                        cancellation,
                    )
                    .await
                {
                    Ok(_) => "the planned deploy was discarded".to_owned(),
                    Err(discard_error) => format!(
                        "the planned deploy also could not be discarded and needs manual resolution: {discard_error}"
                    ),
                };
                return Err(SdcError::ChangeControl(format!("{error}; {detail}")));
            }
        };
        Ok(ApplyResult {
            operation_id,
            preview,
            validation,
            outcome,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PolicyType, Target, TargetType};
    use axum::{
        Json, Router,
        extract::State,
        routing::{get, post},
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use url::Url;

    #[derive(Default)]
    struct Calls {
        previews: AtomicUsize,
        deploys: AtomicUsize,
        /// Hits on the batch `/policies/deploy` endpoint, which deploys to every
        /// device assigned to a policy and must never be used.
        batch_deploys: AtomicUsize,
        deploy_bodies: std::sync::Mutex<Vec<Value>>,
        /// What the platform currently renders for 00000000-0000-4000-8000-000000000001.
        config_diff: std::sync::Mutex<String>,
        /// Make the preview POST fail, as when SDC is unreachable.
        preview_fails: std::sync::atomic::AtomicBool,
        /// Devices named by the last request, which the platform reports on.
        devices: std::sync::Mutex<Vec<String>>,
        /// Replaces the selective-deploy job status when set.
        deploy_status: std::sync::Mutex<Option<Value>>,
        /// Replaces the selective-deploy submission reply when set.
        deploy_reply: std::sync::Mutex<Option<(u16, String)>>,
        /// Make polling the deploy job fail, as when SDC drops the connection.
        poll_fails: std::sync::atomic::AtomicBool,
        /// Make the preview report no per-device results.
        hide_devices: std::sync::atomic::AtomicBool,
    }

    fn named_devices(body: &Value) -> Vec<String> {
        let mut devices: Vec<String> = body["policies"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|policy| {
                ["deploy_targets", "undeploy_targets"]
                    .into_iter()
                    .flat_map(|list| policy[list].as_array().into_iter().flatten())
            })
            .filter_map(|target| target["target_id"].as_str().map(str::to_owned))
            .collect();
        devices.sort();
        devices.dedup();
        devices
    }

    async fn deploy(
        State(calls): State<Arc<Calls>>,
        Json(body): Json<Value>,
    ) -> (axum::http::StatusCode, String) {
        calls.deploys.fetch_add(1, Ordering::SeqCst);
        *calls.devices.lock().expect("devices") = named_devices(&body);
        calls.deploy_bodies.lock().expect("bodies").push(body);
        if let Some((status, reply)) = calls.deploy_reply.lock().expect("reply").clone() {
            return (
                axum::http::StatusCode::from_u16(status).expect("status"),
                reply,
            );
        }
        (
            axum::http::StatusCode::OK,
            json!({"selective_deploy_id": "deploy-1"}).to_string(),
        )
    }

    async fn deploy_job(
        State(calls): State<Arc<Calls>>,
    ) -> Result<Json<Value>, axum::http::StatusCode> {
        if calls.poll_fails.load(Ordering::SeqCst) {
            return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        }
        if let Some(status) = calls.deploy_status.lock().expect("status").clone() {
            return Ok(Json(status));
        }
        let devices: Vec<Value> = calls
            .devices
            .lock()
            .expect("devices")
            .iter()
            .map(|device| json!({"device_id": device, "status": "DEVICE_STATUS_COMPLETED"}))
            .collect();
        Ok(Json(json!({
            "status": "COMPLETED",
            "device_deployment_status": devices,
            "message": ""
        })))
    }

    async fn batch_deploy(State(calls): State<Arc<Calls>>) -> Json<Value> {
        calls.batch_deploys.fetch_add(1, Ordering::SeqCst);
        Json(json!({"deploy_id": "batch-1"}))
    }

    async fn serve(app: Router) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("test listener address");
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve test application");
        });
        (
            Url::parse(&format!("http://{address}/")).expect("test URL"),
            task,
        )
    }

    /// The one request the fixtures preview, approve and deploy.
    fn approved_request() -> Value {
        json!({"policies": [{
            "policy_id": "policy-1",
            "policy_type": "FIREWALL",
            "deploy_targets": [{"target_id": "00000000-0000-4000-8000-000000000001", "target_type": "DEVICE"}],
            "undeploy_targets": []
        }]})
    }

    fn prepared_fixture() -> SdcPreparedChange {
        SdcPreparedChange::new(
            vec![
                crate::SdcPreparedTarget::new("device", "00000000-0000-4000-8000-000000000001")
                    .expect("target"),
            ],
            approved_request(),
            json!({
                "preview_request": approved_request(),
                "status": {"status": "COMPLETED", "device_deployment_status": [], "message": ""}
            }),
            "preview-1".to_owned(),
        )
        .expect("prepared change")
    }

    #[tokio::test]
    async fn stage_still_rejects_a_tampered_envelope() {
        // `diff`, `validate`, and `commit` no longer revalidate, so `stage` is
        // the only place a persisted envelope is checked against its digest.
        // If that check ever weakens, a mutated preview reaches deployment.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let prepared = prepared_fixture();
        let transaction = SdcTransaction::new(
            client,
            prepared.preview_digest().to_owned(),
            CancellationToken::new(),
        );

        // The untouched envelope stages, so the rejection below is not vacuous.
        transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("an intact envelope stages");

        let mut raw = serde_json::to_value(&prepared).expect("serializes");
        raw["preview"]["status"]["message"] = json!("tampered after approval");
        let tampered: SdcPreparedChange =
            serde_json::from_value(raw).expect("tampered envelope still deserializes");

        let error = transaction
            .stage(&[tampered])
            .await
            .expect_err("a preview that no longer matches its digest must be refused");
        assert!(matches!(error, SdcError::PreparedChange(_)), "{error:?}");
    }

    #[tokio::test]
    async fn wrong_expected_preview_digest_names_the_right_field() {
        // Issue #52: when expected_preview_digest is wrong, the error must name
        // that field, not expected_digest.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let prepared = prepared_fixture();
        let wrong_digest =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let transaction =
            SdcTransaction::new(client, wrong_digest.to_owned(), CancellationToken::new());

        let error = transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect_err("wrong expected_preview_digest must be refused");
        match error {
            SdcError::PreparedChange(msg) => {
                assert!(
                    msg.contains("expected_preview_digest"),
                    "error message must name expected_preview_digest, not expected_digest; got: {msg}"
                );
            }
            _ => panic!("expected PreparedChange error, got {error:?}"),
        }
    }

    /// Lab mode is the single-operator path, and it must stay auditable.
    ///
    /// `mecmcp/docs/PACKAGING.md`: the waiver is applied automatically at
    /// creation rather than through a separate tool, so the operator's flow
    /// stays plan-then-apply exactly as in production.
    #[tokio::test]
    async fn lab_mode_lets_one_operator_apply_and_records_the_waiver() {
        let calls = Arc::new(Calls::default());
        let app = deploy_app(calls.clone());
        let (base_url, server) = serve(app).await;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            true,
            None,
            None,
        )
        .expect("change manager");
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                &cancellation,
            )
            .await
            .expect("prepare");

        // No approver is ever fabricated: the waiver leaves the field null
        // rather than writing the owner into it (mecmcp#54).
        let planned = serde_json::to_value(&prepared.change_set)
            .expect("serialize change set")
            .to_string();
        assert!(
            !planned.contains("\"approver\":\"alice\""),
            "lab mode must not fabricate an approver; got {planned}"
        );
        assert!(
            planned.contains("lab-mode"),
            "the waiver must be recorded at creation so a waived change set is \
             never mistaken for a genuine two-person approval; got {planned}"
        );

        let change_set_id = prepared.change_set.change_set_id.clone();

        // No second principal, and no separate waive call: the operator's flow
        // stays plan-then-apply, exactly as in production.
        let result = manager
            .apply(
                change_set_id.clone(),
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.preview_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("a single operator applies in lab mode");
        assert!(matches!(result.outcome, CommitOutcome::Reconciled { .. }));
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 1);

        let applied = serde_json::to_value(
            manager
                .status(change_set_id)
                .await
                .expect("status after apply"),
        )
        .expect("serialize status")
        .to_string();
        assert!(
            !applied.contains("\"approver\":\"alice\""),
            "an applied waived change set must still show no approver; got {applied}"
        );
        assert!(
            applied.contains("lab-mode"),
            "the waiver must survive into the applied record; got {applied}"
        );

        server.abort();
    }

    /// OOB kinds never take the lab-mode waiver, even when the server runs
    /// `--lab-mode` and the caller owns the change set. No
    /// `prepare_sdc_oob_*` tool exists yet, so this drives the private
    /// helper directly the way a future prepare implementation must.
    #[tokio::test]
    async fn oob_kinds_stay_planned_under_lab_mode_and_apply_refuses_them() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            "https://example.invalid/".to_owned(),
            None,
            Duration::from_secs(60),
            true,
            None,
            None,
        )
        .expect("change manager");

        let prepared = prepared_fixture();
        let change_set = manager
            .coordinator
            .create_change_set(
                manager.tenant.clone(),
                vec![prepared.clone()],
                "alice".to_owned(),
                prepared.preview_digest().to_owned(),
                manager.policy_signature.clone(),
                None,
            )
            .await
            .expect("create change set");

        let change_set = manager
            .waive_if_lab_mode(change_set, "alice", ChangeKind::OobAccept)
            .await
            .expect("oob kinds must not fail, only skip waiving");

        assert_eq!(
            change_set.state,
            mecmcp_changeset::ChangeSetState::Planned,
            "an OOB change set must still be Planned, not waived, under lab mode"
        );
        assert!(
            change_set.approver.is_none(),
            "no approver must be fabricated"
        );
        assert!(
            change_set.approval_waiver.is_none(),
            "an OOB change set must never carry a lab-mode waiver"
        );

        let cancellation = CancellationToken::new();
        let error = manager
            .apply(
                change_set.change_set_id.clone(),
                "alice".to_owned(),
                change_set.digest.clone(),
                prepared.preview_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("apply must refuse a Planned, non-waived OOB change set");
        assert!(matches!(error, SdcError::ChangeControl(_)), "{error:?}");
    }

    /// The independent apply-side guard refuses on `approval_waiver`, a
    /// missing `approver`, or a self-approved `approver` alone, without
    /// consulting `state` or any coordinator decision. This is the half of
    /// the guard a future `apply_sdc_oob_*` must call on the change set it
    /// is about to act on.
    #[test]
    fn require_human_approval_for_oob_rejects_every_non_human_shape() {
        fn synthetic(approver: Option<&str>, approval_waiver: Option<&str>) -> ChangeSetOutput {
            ChangeSetOutput {
                change_set_id: "cs-1".to_owned(),
                owner: "alice".to_owned(),
                device: "tenant-a".to_owned(),
                digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .to_owned(),
                state: mecmcp_changeset::ChangeSetState::Approved,
                approver: approver.map(str::to_owned),
                expires_at_unix: 0,
                action_count: 1,
                approval_waiver: approval_waiver.map(str::to_owned),
                actions: None,
            }
        }

        require_human_approval_for_oob(&synthetic(Some("bob"), None))
            .expect("a genuine named approver with no waiver must be accepted");

        let unapproved = synthetic(None, None);
        require_human_approval_for_oob(&unapproved)
            .expect_err("approver: null must be refused regardless of state");

        let waived = synthetic(None, Some("lab-mode"));
        require_human_approval_for_oob(&waived)
            .expect_err("a lab-mode waiver must be refused regardless of state");

        // Belt and braces: even if a future bug stamped an approver onto a
        // waived record, the waiver alone still refuses it.
        let waived_with_approver = synthetic(Some("bob"), Some("lab-mode"));
        require_human_approval_for_oob(&waived_with_approver)
            .expect_err("a waiver must refuse even alongside a non-null approver");

        // Independent of any coordinator decision: an approver that matches
        // the owner is a self-approval and must be refused on its own.
        let self_approved = synthetic(Some("alice"), None);
        require_human_approval_for_oob(&self_approved)
            .expect_err("owner == approver must be refused regardless of state");
    }

    /// Pins the table so a future PR cannot silently relax it by flipping
    /// an OOB variant's bool, the way a routine refactor could.
    #[test]
    fn only_oob_kinds_refuse_the_lab_mode_waiver() {
        assert!(ChangeKind::ObjectWrite.allows_lab_mode_waiver());
        assert!(ChangeKind::IpsWrite.allows_lab_mode_waiver());
        assert!(ChangeKind::FirewallWrite.allows_lab_mode_waiver());
        assert!(ChangeKind::LicenseWrite.allows_lab_mode_waiver());
        assert!(ChangeKind::NatWrite.allows_lab_mode_waiver());
        assert!(ChangeKind::FirewallRuleWrite.allows_lab_mode_waiver());
        assert!(ChangeKind::DeviceSync.allows_lab_mode_waiver());
        assert!(ChangeKind::PolicyDeploy.allows_lab_mode_waiver());
        assert!(!ChangeKind::OobAccept.allows_lab_mode_waiver());
        assert!(!ChangeKind::OobReject.allows_lab_mode_waiver());
    }

    #[tokio::test]
    async fn deployment_requires_preview_and_independent_approval() {
        let calls = Arc::new(Calls::default());
        let app = deploy_app(calls.clone());
        let (base_url, server) = serve(app).await;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        let cancellation = CancellationToken::new();
        let prepared = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(calls.previews.load(Ordering::SeqCst), 1);
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 0);

        let self_approval = manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "alice".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await;
        assert!(self_approval.is_err());
        let non_human_approval = manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Agent,
            )
            .await;
        assert!(
            non_human_approval.is_err(),
            "an agent actor type must not be able to stand in as the second approver"
        );
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("independent human approval");

        let result = manager
            .apply(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.preview_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply approved plan");
        assert!(matches!(
            result.outcome,
            CommitOutcome::Reconciled {
                succeeded: true,
                ..
            }
        ));
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 1);
        server.abort();
    }

    fn lab_manager(base_url: &Url) -> ChangeManager {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            true,
            None,
            None,
        )
        .expect("change manager")
    }

    async fn drifting_preview(
        State(calls): State<Arc<Calls>>,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, axum::http::StatusCode> {
        if calls.preview_fails.load(Ordering::SeqCst) {
            return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        }
        if !calls.hide_devices.load(Ordering::SeqCst) {
            *calls.devices.lock().expect("devices") = named_devices(&body);
        }
        let number = calls.previews.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Json(json!({"preview_id": format!("preview-{number}")})))
    }

    /// A router whose preview reports 00000000-0000-4000-8000-000000000001 with the diff in `calls`, and
    /// whose ids and messages differ on every run.
    fn deploy_app(calls: Arc<Calls>) -> Router {
        Router::new()
            .route("/api/v1/policies/preview", post(drifting_preview))
            .route(
                "/api/v1/policies/preview/{id}",
                get(
                    |State(calls): State<Arc<Calls>>,
                     axum::extract::Path(id): axum::extract::Path<String>| async move {
                        let devices: Vec<Value> = calls
                            .devices
                            .lock()
                            .expect("devices")
                            .iter()
                            .map(|device| {
                                json!({
                                    "device_id": device,
                                    "device_name": format!("fw-{id}"),
                                    "status": "DEVICE_STATUS_COMPLETED",
                                    "message": format!("rendered for {id}")
                                })
                            })
                            .collect();
                        Json(json!({
                            "preview_id": id,
                            "status": "COMPLETED",
                            "device_deployment_status": devices,
                            "message": format!("done {id}")
                        }))
                    },
                ),
            )
            .route(
                "/api/v1/policies/preview/{id}/devices/{device}",
                get(
                    |State(calls): State<Arc<Calls>>,
                     axum::extract::Path((id, device)): axum::extract::Path<(String, String)>| async move {
                        Json(json!({
                            "device_id": device,
                            "device_name": format!("fw-{id}"),
                            "status": "DEVICE_STATUS_COMPLETED",
                            "format": "XML",
                            "config_diff": calls.config_diff.lock().expect("diff").clone(),
                            "message": format!("generated for {id}")
                        }))
                    },
                ),
            )
            .route("/api/v1/policies/deploy", post(batch_deploy))
            .route(
                "/api/v1/policies/deploy/{id}",
                get(|| async {
                    Json(json!({"status": "COMPLETED", "device_deployment_status": []}))
                }),
            )
            .route("/api/v1/policies/selective_deploy", post(deploy))
            .route("/api/v1/policies/selective_deploy/{id}", get(deploy_job))
            .with_state(calls)
    }

    /// Prepare one deploy to 00000000-0000-4000-8000-000000000001 on `app` and return what apply needs.
    async fn prepare_one(
        manager: &ChangeManager,
        cancellation: &CancellationToken,
    ) -> PrepareResult {
        manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                cancellation,
            )
            .await
            .expect("prepare")
    }

    async fn apply_prepared(
        manager: &ChangeManager,
        prepared: PrepareResult,
        cancellation: &CancellationToken,
    ) -> Result<ApplyResult, SdcError> {
        manager
            .apply(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.preview_digest().to_owned(),
                &Attribution::stdio(),
                cancellation,
            )
            .await
    }

    /// A policy assigned to many devices is deployed to the one device that was
    /// previewed and approved. The pinned spec has the batch endpoint deploy to
    /// every assigned device, so that endpoint must not be used at all.
    #[tokio::test]
    async fn a_cancelled_change_set_cannot_be_applied_or_approved() {
        let calls = seeded_calls();
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = prepare_one(&manager, &cancellation).await;
        let id = prepared.change_set.change_set_id.clone();
        let digest = prepared.change_set.digest.clone();

        manager
            .cancel(id.clone(), "mallory".to_owned())
            .await
            .expect_err("only the owner or approver may cancel");
        manager
            .cancel(id.clone(), "alice".to_owned())
            .await
            .expect("owner cancels an approved change set");

        apply_prepared(&manager, prepared, &cancellation)
            .await
            .expect_err("a cancelled change set is not applied");
        manager
            .approve(id, "bob".to_owned(), digest, mecmcp_audit::ActorType::Human)
            .await
            .expect_err("a cancelled change set cannot be approved again");
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 0);
        server.abort();
    }

    /// Same alias, endpoint and state file, but the configured Organization ID
    /// decides which stored change sets are still usable.
    #[tokio::test]
    async fn a_change_set_stored_for_another_tenant_id_is_refused() {
        let calls = seeded_calls();
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let directory = tempfile::tempdir().expect("tempdir");
        let load = |file: &str, tenant_id: &str, lab_mode: bool| {
            let client = SdcClient::from_test_parts(
                base_url.as_str(),
                "test-secret".to_owned(),
                64 * 1024,
                100,
            )
            .with_test_tenant_id(tenant_id);
            ChangeManager::load(
                client,
                "tenant-a",
                base_url.to_string(),
                Some(&directory.path().join(file)),
                Duration::from_secs(60),
                lab_mode,
                None,
                None,
            )
            .expect("change manager")
        };
        let cancellation = CancellationToken::new();

        // One pending change set per owner, so each state gets its own file.
        let planned = prepare_one(&load("planned.json", "org-a", false), &cancellation).await;
        let approved = prepare_one(&load("approved.json", "org-a", true), &cancellation).await;

        let manager = load("planned.json", "org-b", false);
        let planned_id = planned.change_set.change_set_id;
        let refused = manager
            .approve(
                planned_id.clone(),
                "bob".to_owned(),
                planned.change_set.digest,
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect_err("approval for another tenant id");
        assert!(refused.to_string().contains("prepare again"), "{refused}");
        // The owner can still withdraw it, which frees them to prepare again.
        manager
            .cancel(planned_id, "alice".to_owned())
            .await
            .expect("cancel a stale change set");
        prepare_one(&manager, &cancellation).await;

        let manager = load("approved.json", "org-b", true);
        let approved_id = approved.change_set.change_set_id.clone();
        let refused = apply_prepared(&manager, approved, &cancellation)
            .await
            .expect_err("apply for another tenant id");
        assert!(refused.to_string().contains("prepare again"), "{refused}");
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 0);

        // The refusal recorded no operation: once withdrawn, new work applies.
        manager
            .cancel(approved_id, "alice".to_owned())
            .await
            .expect("cancel a stale approved change set");
        let fresh = prepare_one(&manager, &cancellation).await;
        apply_prepared(&manager, fresh, &cancellation)
            .await
            .expect("a change set prepared for this tenant id applies");
        server.abort();
    }

    #[tokio::test]
    async fn a_firewall_policy_write_is_bound_to_the_tenant_and_still_applies() {
        let (base_url, server, seen) =
            rule_server(Arc::new(std::sync::Mutex::new(Value::Null))).await;
        let (manager, _client) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = manager
            .prepare_firewall_write(
                "alice".to_owned(),
                crate::FirewallWriteOperation::CreatePolicy,
                None,
                json!({"name": "policy-a", "order": 1}),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(
            manager
                .coordinator
                .change_set(&prepared.change_set.change_set_id, "tenant-a")
                .await
                .expect("stored")
                .policy_signature,
            manager.firewall_policy_signature
        );
        manager
            .apply_firewall_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");
        assert_eq!(writes(&seen).len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn deploy_sends_exactly_the_approved_targets_to_selective_deploy() {
        let calls = Arc::new(Calls::default());
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        // Assume policy-1 is also assigned to 00000000-0000-4000-8000-000000000002 and device-3 in SDC: the
        // request below must still name only 00000000-0000-4000-8000-000000000001.
        let prepared = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                &cancellation,
            )
            .await
            .expect("prepare");
        manager
            .apply(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.preview_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");

        assert_eq!(calls.batch_deploys.load(Ordering::SeqCst), 0);
        assert_eq!(
            *calls.deploy_bodies.lock().expect("bodies"),
            vec![approved_request()],
            "the body must be the previewed request, nothing wider"
        );
        server.abort();
    }

    #[tokio::test]
    async fn undeploy_targets_are_sent_and_unassign_is_never_requested() {
        let calls = Arc::new(Calls::default());
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000007")],
                }],
                &cancellation,
            )
            .await
            .expect("prepare");
        manager
            .apply(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.preview_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");

        assert_eq!(
            *calls.deploy_bodies.lock().expect("bodies"),
            vec![json!({"policies": [{
                "policy_id": "policy-1",
                "policy_type": "FIREWALL",
                "deploy_targets": [{"target_id": "00000000-0000-4000-8000-000000000001", "target_type": "DEVICE"}],
                "undeploy_targets": [{"target_id": "00000000-0000-4000-8000-000000000007", "target_type": "DEVICE"}]
            }]})]
        );
        server.abort();
    }

    /// A change set approved before the upgrade holds a request that names only
    /// the policy. It is refused, not deployed to every assigned device.
    #[tokio::test]
    async fn a_change_set_in_the_old_request_format_is_refused_and_sends_nothing() {
        let calls = Arc::new(Calls::default());
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let old = SdcPreparedChange::new(
            vec![
                crate::SdcPreparedTarget::new("device", "00000000-0000-4000-8000-000000000001")
                    .expect("target"),
            ],
            json!({"policies": [{"policy_id": "policy-1", "policy_type": "FIREWALL"}]}),
            json!({
                "preview_request": approved_request(),
                "status": {"status": "COMPLETED", "device_deployment_status": [], "message": ""}
            }),
            "preview-1".to_owned(),
        )
        .expect("old-format prepared change");
        let change_set = manager
            .coordinator
            .create_change_set(
                "tenant-a".to_owned(),
                vec![old.clone()],
                "alice".to_owned(),
                old.preview_digest().to_owned(),
                manager.policy_signature.clone(),
                None,
            )
            .await
            .expect("stored change set");
        let change_set = manager
            .waive_if_lab_mode(change_set, "alice", ChangeKind::PolicyDeploy)
            .await
            .expect("approved");

        let error = manager
            .apply(
                change_set.change_set_id,
                "alice".to_owned(),
                change_set.digest,
                old.preview_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("an old-format change set must be refused");

        assert!(
            error.to_string().contains("Prepare the deployment again"),
            "{error}"
        );
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 0);
        assert_eq!(calls.batch_deploys.load(Ordering::SeqCst), 0);
        server.abort();
    }

    fn seeded_calls() -> Arc<Calls> {
        let calls = Arc::new(Calls::default());
        *calls.config_diff.lock().expect("diff") = "set security policies from-zone a".to_owned();
        calls
    }

    /// Someone edits the policy after approval: apply previews again, sees a
    /// different diff, and sends nothing.
    #[tokio::test]
    async fn a_preview_that_changed_after_approval_is_refused_and_nothing_is_sent() {
        let calls = seeded_calls();
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = prepare_one(&manager, &cancellation).await;

        *calls.config_diff.lock().expect("diff") =
            "set security policies from-zone a policy any-any permit".to_owned();
        let error = apply_prepared(&manager, prepared, &cancellation)
            .await
            .expect_err("a changed preview must be refused");

        let rendered = error.to_string();
        assert!(
            rendered.contains("preview changed after approval"),
            "{rendered}"
        );
        assert!(rendered.contains("device_results"), "{rendered}");
        assert!(
            !rendered.contains("any-any"),
            "the diff text must not leak: {rendered}"
        );
        assert_eq!(calls.previews.load(Ordering::SeqCst), 2, "prepare + apply");
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 0);
        assert_eq!(calls.batch_deploys.load(Ordering::SeqCst), 0);
        server.abort();
    }

    /// SDC renders the same XML diff with or without indentation from one
    /// preview to the next (seen live). Layout is not drift; content is.
    #[test]
    fn xml_layout_is_not_drift_but_xml_content_is() {
        let artifact = |format: &str, diff: &str| {
            stable_preview(&json!({"device_results": [{
                "device_id": "00000000-0000-4000-8000-000000000001", "status": "DEVICE_STATUS_COMPLETED",
                "format": format, "config_diff": diff,
            }]}))
        };
        let compact = r#"<configuration><policy operation="delete"><name>p 1</name></policy></configuration>"#;
        let indented = "<configuration>   <policy operation=\"delete\">\r\n\t<name>p 1</name>  </policy></configuration>\n";
        assert_eq!(artifact("XML", compact), artifact("XML", indented));

        for changed in [
            compact.replace("p 1", "p 2"),
            compact.replace("p 1", "p  1"),
            compact.replace("p 1", " p 1"),
            compact.replace("delete", "create"),
            compact.replace("<name>p 1</name>", ""),
        ] {
            assert_ne!(
                artifact("XML", compact),
                artifact("XML", &changed),
                "{changed}"
            );
        }
        // Whitespace that is an element's own text is content, not layout.
        for (one, other) in [
            ("<d>allow > </d>", "<d>allow ></d>"),
            ("<d>  >x</d>", "<d>>x</d>"),
            ("<d> </d>", "<d></d>"),
            ("<d><![CDATA[x]]> </d>", "<d><![CDATA[x]]></d>"),
        ] {
            assert_ne!(artifact("XML", one), artifact("XML", other), "{one}");
        }
        assert_ne!(artifact("CLI", "a> <b"), artifact("CLI", "a><b"));
    }

    /// Two live previews of one unchanged deploy listed a rule's match fields in
    /// a different order. That is not drift. Rule order decides which rule wins,
    /// so it is.
    #[test]
    fn xml_field_order_is_not_drift_but_rule_order_is() {
        let artifact = |diff: String| {
            stable_preview(&json!({"device_results": [{
                "device_id": "00000000-0000-4000-8000-000000000001", "status": "DEVICE_STATUS_COMPLETED",
                "format": "XML", "config_diff": diff,
            }]}))
        };
        let rule = |name: &str, fields: &str| {
            format!(
                r#"<policy operation="create"><name>{name}</name><match>{fields}</match></policy>"#
            )
        };
        let global = |rules: &[String]| {
            artifact(format!(
                "<configuration><global>{}</global></configuration>",
                rules.concat()
            ))
        };
        let zones_first = "<from-zone>any</from-zone><source-address>web</source-address>";
        let zones_last = "<source-address>web</source-address><from-zone>any</from-zone>";
        let swapped = "<source-address>any</source-address><from-zone>web</from-zone>";

        assert_eq!(
            global(&[rule("one", zones_first)]),
            global(&[rule("one", zones_last)])
        );
        assert_ne!(
            global(&[rule("one", zones_first)]),
            global(&[rule("one", swapped)]),
            "values that trade places are a change"
        );
        assert_ne!(
            global(&[rule("one", zones_first), rule("two", zones_first)]),
            global(&[rule("two", zones_first), rule("one", zones_first)]),
            "rule order is a change"
        );
        assert_ne!(
            global(&[rule("one", zones_first), rule("two", swapped)]),
            global(&[rule("one", swapped), rule("two", zones_first)]),
            "matches that trade rules are a change"
        );
    }

    /// Job IDs, device names and messages differ on every preview. They must
    /// not make an unchanged policy look drifted.
    #[tokio::test]
    async fn ids_and_messages_that_differ_between_previews_are_not_drift() {
        let calls = seeded_calls();
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = prepare_one(&manager, &cancellation).await;

        apply_prepared(&manager, prepared, &cancellation)
            .await
            .expect("an unchanged policy applies");

        assert_eq!(calls.previews.load(Ordering::SeqCst), 2);
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 1);
        server.abort();
    }

    /// If the second preview cannot be read, the deploy is refused outright.
    #[tokio::test]
    async fn a_failed_second_preview_refuses_the_deploy_before_anything_is_sent() {
        let calls = seeded_calls();
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = prepare_one(&manager, &cancellation).await;

        calls.preview_fails.store(true, Ordering::SeqCst);
        let error = apply_prepared(&manager, prepared, &cancellation)
            .await
            .expect_err("an unreadable second preview must refuse the deploy");

        assert!(error.to_string().contains("nothing was sent"), "{error}");
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 0);
        assert_eq!(calls.batch_deploys.load(Ordering::SeqCst), 0);
        server.abort();
    }

    /// A refusal that sent nothing must not block the tenant: the next approved
    /// deploy goes through with no manual discard.
    #[tokio::test]
    async fn a_deploy_refused_before_sending_does_not_block_the_next_one() {
        let calls = seeded_calls();
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();

        let drifted = prepare_one(&manager, &cancellation).await;
        *calls.config_diff.lock().expect("diff") = "set security policies changed".to_owned();
        apply_prepared(&manager, drifted, &cancellation)
            .await
            .expect_err("drift");

        let unreadable = prepare_one(&manager, &cancellation).await;
        calls.preview_fails.store(true, Ordering::SeqCst);
        let error = apply_prepared(&manager, unreadable, &cancellation)
            .await
            .expect_err("unreadable second preview");
        assert!(error.to_string().contains("was discarded"), "{error}");
        calls.preview_fails.store(false, Ordering::SeqCst);

        *calls.deploy_reply.lock().expect("reply") = Some((400, "{}".to_owned()));
        let rejected = prepare_one(&manager, &cancellation).await;
        apply_prepared(&manager, rejected, &cancellation)
            .await
            .expect_err("SDC rejects the request");
        *calls.deploy_reply.lock().expect("reply") = None;

        let valid = prepare_one(&manager, &cancellation).await;
        apply_prepared(&manager, valid, &cancellation)
            .await
            .expect("the earlier refusals left nothing behind");
        server.abort();
    }

    /// Apply one deploy against a mock set up by `arrange`, returning the
    /// outcome and what a discard of the operation does afterwards.
    async fn apply_arranged(
        arrange: impl FnOnce(&Calls),
    ) -> (
        Result<ApplyResult, SdcError>,
        Arc<Calls>,
        ChangeManager,
        String,
    ) {
        let calls = seeded_calls();
        let (base_url, _server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = prepare_one(&manager, &cancellation).await;
        arrange(&calls);
        let digest = prepared.prepared_change.preview_digest().to_owned();
        let applied = apply_prepared(&manager, prepared, &cancellation).await;
        (applied, calls, manager, digest)
    }

    fn indeterminate_reason(applied: Result<ApplyResult, SdcError>) -> ApplyResult {
        let applied = applied.expect("an accepted deploy is reported, not errored");
        assert!(
            matches!(applied.outcome, CommitOutcome::Indeterminate { .. }),
            "expected an indeterminate outcome, got {:?}",
            applied.outcome
        );
        applied
    }

    /// Discard with the right fingerprint, so a refusal is about the state of the
    /// operation and not about a stale client.
    async fn discard(
        manager: &ChangeManager,
        applied: &ApplyResult,
        digest: &str,
    ) -> Result<String, SdcError> {
        manager
            .discard(
                applied.operation_id.clone(),
                "alice".to_owned(),
                digest.to_owned(),
                &CancellationToken::new(),
            )
            .await
    }

    async fn assert_not_discardable(manager: &ChangeManager, applied: &ApplyResult, digest: &str) {
        let refused = discard(manager, applied, digest).await;
        assert!(
            refused.as_ref().is_err_and(|error| error
                .to_string()
                .contains("cannot be discarded in its current state")),
            "an indeterminate deploy must be refused as not discardable: {refused:?}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_reply_to_the_deploy_request_is_indeterminate() {
        let (applied, calls, manager, digest) = apply_arranged(|calls| {
            *calls.deploy_reply.lock().expect("reply") = Some((200, "<html>not json".to_owned()));
        })
        .await;
        let applied = indeterminate_reason(applied);
        assert_eq!(calls.deploys.load(Ordering::SeqCst), 1, "never resent");
        assert_not_discardable(&manager, &applied, &digest).await;
    }

    #[tokio::test]
    async fn a_server_error_reply_to_the_deploy_request_is_indeterminate() {
        let (applied, _, manager, digest) = apply_arranged(|calls| {
            *calls.deploy_reply.lock().expect("reply") = Some((500, "{}".to_owned()));
        })
        .await;
        let applied = indeterminate_reason(applied);
        assert_not_discardable(&manager, &applied, &digest).await;
    }

    #[tokio::test]
    async fn a_reply_without_a_deploy_id_is_indeterminate() {
        let (applied, _, _, _) = apply_arranged(|calls| {
            *calls.deploy_reply.lock().expect("reply") = Some((200, "{}".to_owned()));
        })
        .await;
        indeterminate_reason(applied);
    }

    /// Only a refusal that proves nothing was started fails the operation.
    #[tokio::test]
    async fn a_definitive_rejection_of_the_deploy_request_is_a_plain_failure() {
        for status in [400, 401, 403, 404, 409, 422] {
            let (applied, calls, _, _) = apply_arranged(|calls| {
                *calls.deploy_reply.lock().expect("reply") =
                    Some((status, json!({"message": "bad target"}).to_string()));
            })
            .await;
            assert!(applied.is_err(), "{status}: {applied:?}");
            assert_eq!(calls.deploys.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_poll_failure_after_acceptance_is_indeterminate_and_keeps_the_deploy_id() {
        let (applied, _, manager, digest) = apply_arranged(|calls| {
            calls.poll_fails.store(true, Ordering::SeqCst);
        })
        .await;
        let applied = indeterminate_reason(applied);
        let CommitOutcome::Indeterminate { reason } = &applied.outcome else {
            unreachable!("checked above");
        };
        assert!(reason.contains("deploy-1"), "{reason}");
        assert_not_discardable(&manager, &applied, &digest).await;
    }

    /// A job-level success does not hide a device that failed, was skipped, or
    /// is missing, and a device nobody approved is not success either.
    #[tokio::test]
    async fn a_deploy_is_a_success_only_when_every_approved_device_completed() {
        let device = |id: &str, status: &str| json!({"device_id": id, "status": status});
        let cases = [
            (
                "no per-device results",
                json!({"status": "COMPLETED", "device_deployment_status": []}),
            ),
            (
                "a failed device under COMPLETED",
                json!({"status": "COMPLETED", "device_deployment_status": [device("00000000-0000-4000-8000-000000000001", "DEVICE_STATUS_FAILED")]}),
            ),
            (
                "a skipped device",
                json!({"status": "COMPLETED", "device_deployment_status": [device("00000000-0000-4000-8000-000000000001", "DEVICE_STATUS_SKIPPED")]}),
            ),
            (
                "an extra, unapproved device",
                json!({"status": "COMPLETED", "device_deployment_status": [
                    device("00000000-0000-4000-8000-000000000001", "DEVICE_STATUS_COMPLETED"),
                    device("00000000-0000-4000-8000-000000000009", "DEVICE_STATUS_COMPLETED")]}),
            ),
            (
                "a device reported both failed and completed",
                json!({"status": "COMPLETED", "device_deployment_status": [
                    device("00000000-0000-4000-8000-000000000001", "DEVICE_STATUS_FAILED"),
                    device("00000000-0000-4000-8000-000000000001", "DEVICE_STATUS_COMPLETED")]}),
            ),
            (
                "partial success",
                json!({"status": "PARTIAL_SUCCESS", "device_deployment_status": [device("00000000-0000-4000-8000-000000000001", "DEVICE_STATUS_COMPLETED")]}),
            ),
        ];
        for (label, job) in cases {
            let (applied, _, _, _) = apply_arranged(|calls| {
                *calls.deploy_status.lock().expect("status") = Some(job);
            })
            .await;
            let outcome = applied.expect("applied").outcome;
            assert!(
                !matches!(
                    outcome,
                    CommitOutcome::Reconciled {
                        succeeded: true,
                        ..
                    }
                ),
                "{label} was reported as success: {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_deploy_where_every_device_failed_is_a_known_failure_with_its_job_id() {
        let (applied, _, manager, digest) = apply_arranged(|calls| {
            *calls.deploy_status.lock().expect("status") = Some(json!({
                "status": "FAILED",
                "device_deployment_status": [{"device_id": "00000000-0000-4000-8000-000000000001", "status": "DEVICE_STATUS_FAILED"}]
            }));
        })
        .await;
        let applied = applied.expect("applied");
        match &applied.outcome {
            CommitOutcome::Reconciled {
                succeeded: false,
                job_id,
                details,
            } => {
                assert_eq!(job_id.as_deref(), Some("deploy-1"));
                assert!(
                    details
                        .as_deref()
                        .unwrap_or_default()
                        .contains("00000000-0000-4000-8000-000000000001")
                );
            }
            other => panic!("expected a reconciled failure, got {other:?}"),
        }
        // Control: the same discard call that the indeterminate cases are refused.
        discard(&manager, &applied, &digest)
            .await
            .expect("a known total failure stays discardable");
    }

    /// A failed job proves nothing about an approved device it does not list.
    #[tokio::test]
    async fn a_failed_deploy_that_omits_an_approved_device_is_indeterminate() {
        let (applied, _, manager, digest) = apply_arranged(|calls| {
            *calls.deploy_status.lock().expect("status") =
                Some(json!({"status": "FAILED", "device_deployment_status": []}));
        })
        .await;
        let applied = indeterminate_reason(applied);
        assert_not_discardable(&manager, &applied, &digest).await;
    }

    /// The IDs this server hands out are selective-deploy IDs, so the read tools
    /// must look them up there.
    #[tokio::test]
    async fn deploy_reads_use_the_selective_deploy_endpoints() {
        let app = Router::new()
            .route(
                "/api/v1/policies/selective_deploy/{id}",
                get(|| async {
                    Json(json!({"status": "COMPLETED", "device_deployment_status": []}))
                }),
            )
            .route(
                "/api/v1/policies/selective_deploy/{id}/devices/{device}",
                get(|| async {
                    Json(json!({"device_id": "00000000-0000-4000-8000-000000000001"}))
                }),
            );
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let cancellation = CancellationToken::new();
        client
            .deploy_status("deploy-1", &cancellation)
            .await
            .expect("status read from the selective endpoint");
        client
            .deploy_device_result(
                "deploy-1",
                "00000000-0000-4000-8000-000000000001",
                &cancellation,
            )
            .await
            .expect("device result read from the selective endpoint");
        server.abort();
    }

    /// A preview that lists no device cannot be approved, whatever its status.
    #[tokio::test]
    async fn a_preview_with_no_result_for_a_named_device_cannot_be_prepared() {
        let calls = seeded_calls();
        calls.hide_devices.store(true, Ordering::SeqCst);
        let (base_url, server) = serve(deploy_app(calls.clone())).await;
        let manager = lab_manager(&base_url);

        let error = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                &CancellationToken::new(),
            )
            .await
            .expect_err("an empty preview must not become an approvable change set");

        assert!(
            error
                .to_string()
                .contains("00000000-0000-4000-8000-000000000001: no result"),
            "{error}"
        );
        server.abort();
    }

    /// A coordinator built with `approval_digest_key` set must produce the
    /// keyed v7 approval digest, not the unkeyed v5 one.
    #[tokio::test]
    async fn an_approval_digest_key_produces_a_v7_digest() {
        let calls = Arc::new(Calls::default());
        let app = deploy_app(calls.clone());
        let (base_url, server) = serve(app).await;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);

        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("changeset-state.json");
        let key = b"a-sufficiently-long-test-key".as_slice();

        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            Some(state_path.as_path()),
            Duration::from_secs(60),
            false,
            None,
            Some(mecmcp_changeset::ApprovalDigestKey::new(key)),
        )
        .expect("change manager with a configured key");
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                &cancellation,
            )
            .await
            .expect("prepare");

        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("independent human approval");

        let state = mecmcp_changeset::persistence::read_state_with_key(
            &state_path,
            OperationLimits::default().max_state_bytes,
            Some(key),
        )
        .expect("read back with the same key");
        let approval = state.change_sets[&prepared.change_set.change_set_id]
            .approval
            .as_ref()
            .expect("approval");
        assert_eq!(
            approval.digest_version, 7,
            "a key passed through ChangeManager::load must produce a v7 (keyed) digest, \
             not the unkeyed v5 one"
        );

        let unkeyed_read = mecmcp_changeset::persistence::read_state_with_key(
            &state_path,
            OperationLimits::default().max_state_bytes,
            None,
        );
        assert!(
            unkeyed_read.is_err(),
            "a v7 digest produced through ChangeManager::load must not verify without the key"
        );

        server.abort();
    }

    fn object_fixture(before: Value) -> SdcPreparedObjectWrite {
        SdcPreparedObjectWrite::new(
            ObjectWriteAction::Update,
            WritableResource::Addresses,
            Some("addr-1".to_owned()),
            json!({"name": "lab-net", "address_type": "IPV4"}),
            before,
        )
        .expect("prepared object write")
    }

    #[test]
    fn a_prepared_object_write_must_match_the_shape_of_its_action() {
        // Create carries no UUID and no prior state; update and delete require
        // both. A mismatch means the envelope was built or persisted wrong.
        assert!(
            SdcPreparedObjectWrite::new(
                ObjectWriteAction::Create,
                WritableResource::Addresses,
                Some("addr-1".to_owned()),
                json!({"name": "x"}),
                Value::Null,
            )
            .is_err(),
            "create must not carry a target UUID"
        );
        assert!(
            SdcPreparedObjectWrite::new(
                ObjectWriteAction::Delete,
                WritableResource::Addresses,
                Some("addr-1".to_owned()),
                json!({"name": "x"}),
                json!({"uuid": "addr-1"}),
            )
            .is_err(),
            "delete must not carry a request body"
        );
        assert!(
            SdcPreparedObjectWrite::new(
                ObjectWriteAction::Update,
                WritableResource::Addresses,
                None,
                json!({"name": "x"}),
                json!({"uuid": "addr-1"}),
            )
            .is_err(),
            "update must carry a target UUID"
        );
    }

    #[test]
    fn a_prepared_object_write_rejects_an_oversized_body() {
        let result = SdcPreparedObjectWrite::new(
            ObjectWriteAction::Create,
            WritableResource::Addresses,
            None,
            json!({"name": "x".repeat(1 << 20)}),
            Value::Null,
        );
        assert!(
            matches!(result, Err(SdcError::InvalidInput(_))),
            "{result:?}"
        );
    }

    #[test]
    fn a_prepared_object_write_rejects_a_body_the_client_would_refuse() {
        // An empty object is refused by create_resource/update_resource. If the
        // envelope accepted it, a plan could be independently approved and only
        // then fail, burning the change set for no reason.
        for action in [ObjectWriteAction::Create, ObjectWriteAction::Update] {
            let uuid = matches!(action, ObjectWriteAction::Update).then(|| "addr-1".to_owned());
            let before = if uuid.is_some() {
                json!({"uuid": "addr-1"})
            } else {
                Value::Null
            };
            assert!(
                SdcPreparedObjectWrite::new(
                    action,
                    WritableResource::Addresses,
                    uuid,
                    json!({}),
                    before,
                )
                .is_err(),
                "{action:?} must refuse an empty body at prepare time"
            );
        }
    }

    #[tokio::test]
    async fn a_planned_object_write_can_be_released_because_nothing_was_written() {
        // `Failed` is not terminal in the coordinator, so a refused write must
        // be able to reach `Discarded`. Discard runs rollback first, and it is
        // only reachable pre-commit, so reporting success is accurate.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let transaction =
            SdcObjectTransaction::new(client, "sha256:unused".to_owned(), CancellationToken::new());

        let outcome = transaction
            .rollback(mecmcp_changeset::RollbackRef::CandidateRevert)
            .await
            .expect("releasing an uncommitted object write must succeed");
        assert!(outcome.succeeded);

        transaction
            .rollback(mecmcp_changeset::RollbackRef::Archive(1))
            .await
            .expect_err("SDC has no rollback archive to load");
    }

    #[tokio::test]
    async fn object_write_stage_rejects_a_tampered_envelope() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let prepared = object_fixture(json!({"uuid": "addr-1", "name": "as-prepared"}));
        let transaction = SdcObjectTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );

        transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("an intact envelope stages");

        let mut raw = serde_json::to_value(&prepared).expect("serializes");
        raw["request"]["name"] = json!("swapped after approval");
        let tampered: SdcPreparedObjectWrite =
            serde_json::from_value(raw).expect("tampered envelope still deserializes");

        transaction
            .stage(std::slice::from_ref(&tampered))
            .await
            .expect_err("a mutated request must not reach commit");
    }

    #[tokio::test]
    async fn object_write_refuses_a_target_that_drifted_since_prepare() {
        // An object write has no SDC preview to bind, so this drift check is
        // what makes the approved digest meaningful at apply time.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let app = Router::new().route(
            "/api/v1/addresses/addr-1",
            get(|| async { Json(json!({"uuid": "addr-1", "name": "changed-by-someone-else"})) }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let prepared = object_fixture(json!({"uuid": "addr-1", "name": "as-prepared"}));
        let transaction = SdcObjectTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("stages");
        let error = transaction
            .validate(&staged)
            .await
            .expect_err("a drifted target must refuse");
        assert!(
            matches!(&error, SdcError::TargetDrifted),
            "unexpected error: {error:?}"
        );
        assert!(
            !transaction.refused_before_write(),
            "a validation refusal is not a commit-boundary refusal"
        );

        // The same drift must also stop the write itself, since the coordinator
        // drops and reacquires its guard between validate and commit.
        let error = transaction
            .commit(
                &staged,
                &Attribution::stdio(),
                &mecmcp_changeset::CommitOptions::default(),
            )
            .await
            .expect_err("a drifted target must not be written");
        assert!(
            matches!(&error, SdcError::TargetDrifted),
            "unexpected error: {error:?}"
        );
        assert!(
            transaction.refused_before_write(),
            "a commit-boundary refusal must be discardable"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_validation_rejection_from_sdc_leaves_the_write_discardable() {
        // SDC answering 400 means nothing landed; the failed record must be
        // discardable so it cannot block later change sets.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let app = Router::new().route(
            "/api/v1/policies/firewall",
            post(|| async {
                (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(
                        json!({"code": "invalid", "message": "position must be greater than zero"}),
                    ),
                )
            }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let prepared = crate::SdcPreparedFirewallWrite::new(
            crate::FirewallWriteOperation::CreatePolicy,
            None,
            json!({"name": "p", "order": 1}),
            Value::Null,
        )
        .expect("prepared");
        let transaction = crate::SdcFirewallTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        transaction
            .commit(
                &prepared,
                &Attribution::stdio(),
                &mecmcp_changeset::CommitOptions::default(),
            )
            .await
            .expect_err("a 400 must fail the commit");
        assert!(
            transaction.refused_before_write(),
            "a definitive rejection must be discardable"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_pre_write_recheck_is_still_discardable() {
        // The recheck read itself can fail -- another actor deletes the target,
        // or the read errors transiently. Nothing was sent, so that must remain
        // discardable rather than stranding the tenant on a Failed record.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let app = Router::new().route(
            "/api/v1/addresses/addr-1",
            get(|| async { (axum::http::StatusCode::NOT_FOUND, Json(json!({}))) }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let prepared = object_fixture(json!({"uuid": "addr-1", "name": "as-prepared"}));
        let transaction = SdcObjectTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        transaction
            .commit(
                &prepared,
                &Attribution::stdio(),
                &mecmcp_changeset::CommitOptions::default(),
            )
            .await
            .expect_err("a target that vanished must not be written");
        assert!(
            transaction.refused_before_write(),
            "a failed pre-write read must still be discardable"
        );
        server.abort();
    }

    #[tokio::test]
    async fn object_write_validates_when_the_target_is_unchanged() {
        // Guards against the drift check above passing vacuously.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let app = Router::new().route(
            "/api/v1/addresses/addr-1",
            get(|| async { Json(json!({"uuid": "addr-1", "name": "as-prepared"})) }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let prepared = object_fixture(json!({"uuid": "addr-1", "name": "as-prepared"}));
        let transaction = SdcObjectTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("stages");
        let report = transaction
            .validate(&staged)
            .await
            .expect("an unchanged target validates");
        assert!(report.valid && report.target_unchanged);
        server.abort();
    }

    /// `get_sdc_change_set_details` is how a reviewer inspects a staged change
    /// before approving it. Change sets are created keyed by tenant and were
    /// looked up by endpoint, so it failed for every change set this server
    /// ever created (#81) — and once found, a licence write must come back
    /// projected (#55).
    #[tokio::test]
    async fn change_set_details_returns_the_staged_change_with_before_projected() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let state = json!({
            "items": [{"uuid": "lic-1", "name": "initial", "upstream_addition": "leak"}],
            "count": 1
        });
        let app = Router::new().route(
            "/api/v1/devices/00000000-0000-4000-8000-000000001123/licenses",
            get(move || {
                let state = state.clone();
                async move { Json(state) }
            }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        let prepared = manager
            .prepare_license_write(
                "alice".to_owned(),
                crate::LicenseWriteOperation::InstallLicense,
                "00000000-0000-4000-8000-000000001123".to_owned(),
                json!({"license_file": "NEW-KEY"}),
                &CancellationToken::new(),
            )
            .await
            .expect("prepare");

        let details = manager
            .prepared_change(prepared.change_set.change_set_id.clone())
            .await
            .expect("a change set this server just created must be findable");

        let rendered = serde_json::to_string(&details).expect("serialize");
        assert!(
            rendered.contains("lic-1"),
            "details must show the staged change: {rendered}"
        );
        assert!(
            !rendered.contains("upstream_addition"),
            "staged licence before-state must be projected like the read path: {rendered}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn prepare_and_change_set_details_both_carry_write_warnings() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "http://127.0.0.1:9/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            "http://127.0.0.1:9/".to_owned(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        let prepared = manager
            .prepare_object_write(
                "alice".to_owned(),
                ObjectWriteAction::Create,
                WritableResource::Addresses,
                None,
                json!({"name": "a", "address_type": "IPADDRESS", "ipaddress": "x"}),
                &CancellationToken::new(),
            )
            .await
            .expect("an unknown field is warned about, not refused");
        let rendered = serde_json::to_value(&prepared).expect("serialize");
        assert!(
            rendered["warnings"].to_string().contains("ipaddress"),
            "{rendered}"
        );

        let details = manager
            .prepared_change(prepared.change_set.change_set_id.clone())
            .await
            .expect("details");
        assert_eq!(details["warnings"], rendered["warnings"], "{details}");
    }

    /// The read tools project SDC responses onto an allowlist; the write path
    /// reads the same endpoints for before-state and handed it back raw, so a
    /// field upstream adds would reach callers through the write tools even
    /// though the read tools drop it (#55).
    ///
    /// The projection must be caller-facing only: the digested and persisted
    /// state keeps the raw response, or drift on an unallowlisted field stops
    /// being detectable.
    #[tokio::test]
    async fn a_license_before_state_is_projected_to_the_caller_but_kept_raw_for_drift() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // `upstream_addition` stands for a field SDC starts returning that no
        // allowlist knows about yet.
        let state = json!({
            "items": [{
                "uuid": "lic-1",
                "name": "initial",
                "upstream_addition": "must not reach the caller"
            }],
            "count": 1
        });
        let app = Router::new().route(
            "/api/v1/devices/00000000-0000-4000-8000-000000001123/licenses",
            get(move || {
                let state = state.clone();
                async move { Json(state) }
            }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");

        let prepared = manager
            .prepare_license_write(
                "alice".to_owned(),
                crate::LicenseWriteOperation::InstallLicense,
                "00000000-0000-4000-8000-000000001123".to_owned(),
                json!({"license_file": "NEW-KEY"}),
                &CancellationToken::new(),
            )
            .await
            .expect("prepare");

        // What the caller sees.
        let view = serde_json::to_string(&prepared.caller_view().expect("caller view"))
            .expect("serialize view");
        assert!(
            !view.contains("upstream_addition"),
            "the write path must project before-state like the read path: {view}"
        );
        assert!(
            view.contains("lic-1"),
            "projection must keep the allowlisted fields: {view}"
        );

        // What the digest and the state file see.
        assert_eq!(
            prepared.prepared_change.before()["items"][0]["upstream_addition"],
            "must not reach the caller",
            "the digested state must stay raw, or drift on this field becomes undetectable"
        );

        server.abort();
    }

    #[tokio::test]
    async fn license_write_refuses_drift_through_full_prepare_path() {
        // This tests the PREPARE layer: that prepare_license_write reads the
        // current state and binds it into the digest, so apply can detect drift.
        // The license_write.rs tests verify the transaction machinery given a
        // populated before; this tests that prepare actually populates it.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Stub the license listing endpoint to return initial state at prepare time
        let initial_state = Arc::new(std::sync::Mutex::new(json!({
            "items": [{"uuid": "lic-1", "name": "initial"}],
            "count": 1
        })));
        let state_for_route = initial_state.clone();

        let app = Router::new().route(
            "/api/v1/devices/00000000-0000-4000-8000-000000001123/licenses",
            get(move || {
                let state = state_for_route.lock().expect("test mutex").clone();
                async move { Json(state) }
            }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client.clone(),
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        let cancellation = CancellationToken::new();

        // Call the real prepare_license_write - this must read and bind the initial state
        let prepared = manager
            .prepare_license_write(
                "alice".to_owned(),
                crate::LicenseWriteOperation::InstallLicense,
                "00000000-0000-4000-8000-000000001123".to_owned(),
                json!({"license_file": "NEW-KEY"}),
                &cancellation,
            )
            .await
            .expect("prepare");

        // The prepared change MUST have captured the observed license state,
        // not Value::Null. This is what binds into the plan digest.
        assert!(
            !prepared.prepared_change.before().is_null(),
            "prepare must read and bind the actual license state, not Null"
        );
        assert_eq!(
            prepared.prepared_change.before()["items"][0]["uuid"],
            "lic-1",
            "prepare must capture the exact observed state"
        );

        // Now drift the state - someone else added a license
        *initial_state.lock().expect("test mutex") = json!({
            "items": [
                {"uuid": "lic-1", "name": "initial"},
                {"uuid": "lic-2", "name": "added-by-someone-else"}
            ],
            "count": 2
        });

        // Try to validate - must refuse because the state drifted
        let transaction = crate::SdcLicenseTransaction::new(
            client,
            prepared.prepared_change.plan_digest().to_owned(),
            cancellation.clone(),
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared.prepared_change))
            .await
            .expect("stages");

        let error = transaction
            .validate(&staged)
            .await
            .expect_err("a drifted license state must refuse");
        assert!(
            matches!(&error, SdcError::TargetDrifted),
            "unexpected error: {error:?}"
        );

        server.abort();
    }

    /// A device holding `names` as CA certificates, served one page at a time.
    async fn paged_device(
        names: Arc<std::sync::Mutex<Vec<String>>>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/api/v1/devices/00000000-0000-4000-8000-000000001456/ca_certificates",
                get(
                    move |axum::extract::Query(query): axum::extract::Query<
                        std::collections::HashMap<String, String>,
                    >| {
                        let names = names.lock().expect("test mutex").clone();
                        let number = |key: &str| query[key].parse::<usize>().expect("number");
                        let items: Vec<Value> = names
                            .iter()
                            .skip(number("from"))
                            .take(number("size"))
                            .map(|name| json!({"name": name}))
                            .collect();
                        async move { Json(json!({"items": items, "count": names.len()})) }
                    },
                ),
            )
            .route(
                "/api/v1/devices/00000000-0000-4000-8000-000000001456/local_certificates",
                get(|| async { Json(json!({"items": [], "count": 0})) }),
            );
        serve(app).await
    }

    fn paged_manager(base_url: &str) -> (SdcClient, ChangeManager) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(base_url, "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client.clone(),
            "tenant-a",
            base_url.to_owned(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        (client, manager)
    }

    #[tokio::test]
    async fn certificate_state_covers_every_page() {
        let names = Arc::new(std::sync::Mutex::new(
            (0..150).map(|n| format!("ca-{n}")).collect::<Vec<_>>(),
        ));
        let (base_url, server) = paged_device(names.clone()).await;
        let (client, manager) = paged_manager(base_url.as_str());
        let cancellation = CancellationToken::new();
        let prepared = manager
            .prepare_license_write(
                "alice".to_owned(),
                crate::LicenseWriteOperation::DeleteCertificate,
                "00000000-0000-4000-8000-000000001456".to_owned(),
                json!({"name": "ca-140", "type": "CA"}),
                &cancellation,
            )
            .await
            .expect("prepare")
            .prepared_change;
        assert_eq!(
            prepared.before()["ca_certificates"]["items"]
                .as_array()
                .expect("items")
                .len(),
            150
        );

        names.lock().expect("test mutex")[140] = "someone-elses".to_owned();
        let transaction = crate::SdcLicenseTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            cancellation,
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("stages");
        let result = transaction.validate(&staged).await;
        assert!(matches!(result, Err(SdcError::TargetDrifted)), "{result:?}");
        server.abort();
    }

    #[tokio::test]
    async fn certificate_delete_must_name_exactly_one_certificate() {
        let names = Arc::new(std::sync::Mutex::new(vec![
            "one".to_owned(),
            "twice".to_owned(),
            "twice".to_owned(),
        ]));
        let (base_url, server) = paged_device(names).await;
        let (_, manager) = paged_manager(base_url.as_str());
        for request in [
            json!({"name": "absent", "type": "CA"}),
            json!({"name": "twice", "type": "CA"}),
            json!({"name": "one", "type": "LOCAL"}),
            json!({"name": "one"}),
        ] {
            let result = manager
                .prepare_license_write(
                    "alice".to_owned(),
                    crate::LicenseWriteOperation::DeleteCertificate,
                    "00000000-0000-4000-8000-000000001456".to_owned(),
                    request.clone(),
                    &CancellationToken::new(),
                )
                .await;
            assert!(
                matches!(result, Err(SdcError::InvalidInput(_))),
                "{request} was accepted"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn certificate_delete_refuses_drift_through_full_prepare_path() {
        // DeleteCertificate is the sharp case: drift means deleting the wrong cert.
        // This must go through the real prepare path to prove it reads both lists.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let ca_state = Arc::new(std::sync::Mutex::new(json!({
            "items": [{"uuid": "ca-1", "name": "original-ca"}],
            "count": 1
        })));
        let local_state = Arc::new(std::sync::Mutex::new(json!({
            "items": [{"uuid": "local-1", "name": "original-local"}],
            "count": 1
        })));

        let ca_for_route = ca_state.clone();
        let local_for_route = local_state.clone();

        let app = Router::new()
            .route(
                "/api/v1/devices/00000000-0000-4000-8000-000000001456/ca_certificates",
                get(move || {
                    let state = ca_for_route.lock().expect("test mutex").clone();
                    async move { Json(state) }
                }),
            )
            .route(
                "/api/v1/devices/00000000-0000-4000-8000-000000001456/local_certificates",
                get(move || {
                    let state = local_for_route.lock().expect("test mutex").clone();
                    async move { Json(state) }
                }),
            );

        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client.clone(),
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        let cancellation = CancellationToken::new();

        // Prepare a certificate deletion - reads both CA and local cert lists
        let prepared = manager
            .prepare_license_write(
                "alice".to_owned(),
                crate::LicenseWriteOperation::DeleteCertificate,
                "00000000-0000-4000-8000-000000001456".to_owned(),
                json!({"name": "original-ca", "type": "CA"}),
                &cancellation,
            )
            .await
            .expect("prepare");

        // The prepared change MUST have captured both certificate lists.
        // DeleteCertificate reads both CA and local certs since either could be deleted.
        assert!(
            !prepared.prepared_change.before().is_null(),
            "prepare must read certificate state, not Null"
        );
        assert!(
            prepared.prepared_change.before()["ca_certificates"].is_object(),
            "prepare must read CA certificates"
        );
        assert!(
            prepared.prepared_change.before()["local_certificates"].is_object(),
            "prepare must read local certificates"
        );

        // Drift: the CA cert was replaced between prepare and apply
        *ca_state.lock().expect("test mutex") = json!({
            "items": [{"uuid": "ca-2", "name": "replaced-by-someone-else"}],
            "count": 1
        });

        // Try to validate - must refuse to prevent deleting the replacement
        let transaction = crate::SdcLicenseTransaction::new(
            client,
            prepared.prepared_change.plan_digest().to_owned(),
            cancellation,
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared.prepared_change))
            .await
            .expect("stages");

        let error = transaction
            .validate(&staged)
            .await
            .expect_err("drifted certificate state must refuse deletion");
        assert!(
            matches!(&error, SdcError::TargetDrifted),
            "unexpected error: {error:?}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn a_device_group_target_is_refused_before_any_sdc_request() {
        let calls = Arc::new(Calls::default());
        let app = deploy_app(calls.clone());
        let (base_url, server) = serve(app).await;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");

        let error = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target {
                        target_id: "group-1".to_owned(),
                        target_type: TargetType::DeviceGroup,
                    }],
                    undeploy_targets: Vec::new(),
                }],
                &CancellationToken::new(),
            )
            .await
            .expect_err("a device-group target must be refused");

        assert!(error.to_string().contains("DEVICE_GROUP"));
        assert_eq!(
            calls.previews.load(Ordering::SeqCst),
            0,
            "refusal must happen before a preview job is spent on the management plane"
        );
        server.abort();
    }

    #[tokio::test]
    async fn rollback_reports_that_sdc_already_reverted_rather_than_erroring() {
        // discard_operation is rollback's only caller, and it turns an Err into a
        // Failed or Indeterminate record. Indeterminate cannot be discarded again,
        // so erroring here makes a wedged operation permanently unrecoverable.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://sdc.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let transaction = SdcTransaction::new(client, "sha256:whatever", CancellationToken::new());

        let outcome = transaction
            .rollback(RollbackRef::CandidateRevert)
            .await
            .expect("rollback must not error: SDC has already reverted the device");

        assert!(outcome.succeeded);
        let details = outcome.details.expect("the reason must be recorded");
        assert!(
            details.contains("SDC"),
            "details must say who reverted the device; got: {details}"
        );

        transaction
            .rollback(RollbackRef::Archive(1))
            .await
            .expect_err("SDC has no rollback archive to load");
    }

    #[tokio::test]
    async fn discarding_an_unknown_operation_is_refused() {
        // End-to-end unblocking needs a genuinely wedged operation, which this
        // harness cannot produce. This test verifies only the fingerprint guard.
        let calls = Arc::new(Calls::default());
        let app = deploy_app(calls.clone());
        let (base_url, server) = serve(app).await;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client,
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            true,
            None,
            None,
        )
        .expect("change manager");
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare(
                "alice".to_owned(),
                vec![PolicyOperation {
                    policy_id: "policy-1".to_owned(),
                    policy_type: PolicyType::Firewall,
                    deploy_targets: vec![Target::device("00000000-0000-4000-8000-000000000001")],
                    undeploy_targets: Vec::new(),
                }],
                &cancellation,
            )
            .await
            .expect("prepare");

        // A wrong fingerprint must be refused: a stale client must not be able to
        // clear an operation it has not actually read.
        let refused = manager
            .discard(
                "operation-that-does-not-exist".to_owned(),
                "alice".to_owned(),
                prepared.prepared_change.preview_digest().to_owned(),
                &cancellation,
            )
            .await;
        assert!(refused.is_err(), "an unknown operation id must be refused");

        server.abort();
    }

    #[tokio::test]
    async fn nat_rule_group_update_refuses_drift_through_full_prepare_path() {
        // Regression for the safety gap where UpdateRuleGroup's `before` state
        // was hardcoded to Null and drift was never checked, so an approved
        // rule-group update could silently overwrite a change made after
        // approval. This must go through the real prepare path so it proves
        // prepare reads the live rule group rather than assuming Null.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let group_state = Arc::new(std::sync::Mutex::new(json!({
            "uuid": "group-1",
            "name": "as-prepared"
        })));
        let state_for_route = group_state.clone();

        let app = Router::new().route(
            "/api/v1/policies/nat/policy-1/rule_groups/group-1",
            get(move || {
                let state = state_for_route.lock().expect("test mutex").clone();
                async move { Json(state) }
            }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client.clone(),
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_nat_write(
                "alice".to_owned(),
                NatWriteOperation::UpdateRuleGroup,
                Some("policy-1".to_owned()),
                None,
                Some("group-1".to_owned()),
                json!({"name": "updated-name"}),
                &cancellation,
            )
            .await
            .expect("prepare");

        // The prepared change MUST have captured the observed rule group
        // state, not Value::Null. This is what binds into the plan digest.
        assert!(
            !prepared.prepared_change.before().is_null(),
            "prepare must read and bind the actual rule group state, not Null"
        );
        assert_eq!(
            prepared.prepared_change.before()["uuid"],
            "group-1",
            "prepare must capture the exact observed state"
        );

        // Drift: someone else changed the rule group between prepare and apply.
        *group_state.lock().expect("test mutex") = json!({
            "uuid": "group-1",
            "name": "changed-by-someone-else"
        });

        let transaction = SdcNatTransaction::new(
            client,
            prepared.prepared_change.plan_digest().to_owned(),
            cancellation,
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared.prepared_change))
            .await
            .expect("stages");

        let error = transaction
            .validate(&staged)
            .await
            .expect_err("a drifted rule group must refuse");
        assert!(
            matches!(&error, SdcError::TargetDrifted),
            "unexpected error: {error:?}"
        );

        let error = transaction
            .commit(
                &staged,
                &Attribution::stdio(),
                &mecmcp_changeset::CommitOptions::default(),
            )
            .await
            .expect_err("apply must also refuse a drifted rule group");
        assert!(
            matches!(&error, SdcError::TargetDrifted),
            "unexpected error: {error:?}"
        );

        server.abort();
    }

    type Seen = Arc<std::sync::Mutex<Vec<(String, String, Value)>>>;

    /// A fake SDC that records every request and serves one mutable rule.
    async fn rule_server(
        rule: Arc<std::sync::Mutex<Value>>,
    ) -> (Url, tokio::task::JoinHandle<()>, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let app = Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri, body: axum::body::Bytes| {
                let rule = rule.clone();
                let log = log.clone();
                async move {
                    let parsed = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    log.lock().expect("log").push((
                        method.to_string(),
                        uri.path().to_owned(),
                        parsed,
                    ));
                    if method == axum::http::Method::GET {
                        Json(rule.lock().expect("rule").clone())
                    } else {
                        Json(json!({"uuid": "rule-new"}))
                    }
                }
            },
        );
        let (url, task) = serve(app).await;
        (url, task, seen)
    }

    fn rule_manager(base_url: &Url) -> (ChangeManager, SdcClient) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client.clone(),
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            true,
            None,
            None,
        )
        .expect("change manager");
        (manager, client)
    }

    fn rule_location(group: Option<&str>, rule: Option<&str>) -> crate::FirewallRuleLocation {
        crate::FirewallRuleLocation {
            policy_uuid: "policy-1".to_owned(),
            scope: crate::FirewallRuleScope::Zone,
            group_uuid: group.map(str::to_owned),
            rule_uuid: rule.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn firewall_rule_create_in_a_group_lands_at_the_bound_position() {
        let rule = Arc::new(std::sync::Mutex::new(ordering(&[])));
        let (base_url, server, seen) = rule_server(rule).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_firewall_rule_write(
                "alice".to_owned(),
                crate::FirewallRuleWriteOperation::Create,
                rule_location(Some("group-1"), None),
                Some(0),
                json!({"name": "allow-web"}),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(prepared.prepared_change.request()["position"], 0);
        seen.lock().expect("log").clear();

        let applied = manager
            .apply_firewall_rule_write(
                prepared.change_set.change_set_id.clone(),
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");
        assert!(matches!(applied.outcome, CommitOutcome::Reconciled { .. }));

        let mut log = seen.lock().expect("log").clone();
        log.retain(|(method, _, _)| method != "GET");
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].0, "POST");
        assert_eq!(
            log[0].1,
            "/api/v1/policies/firewall/policy-1/zone/rule_groups/group-1/rules"
        );
        assert_eq!(log[0].2, json!({"name": "allow-web", "position": 0}));
        server.abort();
    }

    fn ordering(names: &[&str]) -> Value {
        let items: Vec<Value> = names
            .iter()
            .enumerate()
            .map(|(position, name)| json!({"name": name, "position": position}))
            .collect();
        json!({"items": items, "count": names.len()})
    }

    #[tokio::test]
    async fn a_positioned_firewall_rule_create_refuses_a_moved_ordering() {
        let layout = Arc::new(std::sync::Mutex::new(ordering(&["deny-a", "deny-b"])));
        let (base_url, server, seen) = rule_server(layout.clone()).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_firewall_rule_write(
                "alice".to_owned(),
                crate::FirewallRuleWriteOperation::Create,
                rule_location(None, None),
                Some(1),
                json!({"name": "allow-web"}),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(
            prepared.prepared_change.plan()["before"],
            ordering(&["deny-a", "deny-b"])
        );

        *layout.lock().expect("layout") = ordering(&["inserted", "deny-a", "deny-b"]);
        let error = manager
            .apply_firewall_rule_write(
                prepared.change_set.change_set_id.clone(),
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("a moved ordering must be refused");
        assert!(error.to_string().contains("changed"), "{error}");
        assert!(
            seen.lock()
                .expect("log")
                .iter()
                .all(|(method, _, _)| method == "GET")
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_positioned_nat_create_refuses_a_moved_ordering() {
        for action in [
            NatWriteOperation::CreateRule,
            NatWriteOperation::CreateRuleGroup,
        ] {
            let layout = Arc::new(std::sync::Mutex::new(ordering(&["first", "second"])));
            let (base_url, server, seen) = rule_server(layout.clone()).await;
            let (manager, _) = rule_manager(&base_url);
            let cancellation = CancellationToken::new();

            let prepared = manager
                .prepare_nat_write(
                    "alice".to_owned(),
                    action,
                    Some("policy-1".to_owned()),
                    None,
                    None,
                    json!({"name": "new", "position": 1}),
                    &cancellation,
                )
                .await
                .expect("prepare");
            assert_eq!(
                prepared.prepared_change.plan()["before"],
                ordering(&["first", "second"])
            );

            *layout.lock().expect("layout") = ordering(&["inserted", "first", "second"]);
            let error = manager
                .apply_nat_write(
                    prepared.change_set.change_set_id.clone(),
                    "alice".to_owned(),
                    prepared.change_set.digest,
                    prepared.prepared_change.plan_digest().to_owned(),
                    &Attribution::stdio(),
                    &cancellation,
                )
                .await
                .expect_err("a moved ordering must be refused");
            assert!(error.to_string().contains("changed"), "{error}");
            assert!(
                seen.lock()
                    .expect("log")
                    .iter()
                    .all(|(method, _, _)| method == "GET")
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn firewall_rule_update_and_delete_refuse_drift_and_send_nothing() {
        for action in [
            crate::FirewallRuleWriteOperation::Update,
            crate::FirewallRuleWriteOperation::Delete,
        ] {
            let rule = Arc::new(std::sync::Mutex::new(
                json!({"uuid": "rule-1", "name": "as-prepared"}),
            ));
            let (base_url, server, seen) = rule_server(rule.clone()).await;
            let (manager, _) = rule_manager(&base_url);
            let cancellation = CancellationToken::new();
            let body = if action == crate::FirewallRuleWriteOperation::Update {
                json!({"name": "renamed"})
            } else {
                Value::Null
            };

            let prepared = manager
                .prepare_firewall_rule_write(
                    "alice".to_owned(),
                    action,
                    rule_location(None, Some("rule-1")),
                    None,
                    body,
                    &cancellation,
                )
                .await
                .expect("prepare");
            assert_eq!(prepared.prepared_change.before()["name"], "as-prepared");

            *rule.lock().expect("rule") = json!({"uuid": "rule-1", "name": "changed-elsewhere"});

            let error = manager
                .apply_firewall_rule_write(
                    prepared.change_set.change_set_id.clone(),
                    "alice".to_owned(),
                    prepared.change_set.digest,
                    prepared.prepared_change.plan_digest().to_owned(),
                    &Attribution::stdio(),
                    &cancellation,
                )
                .await
                .expect_err("a drifted rule must be refused");
            assert!(error.to_string().contains("changed"), "{error}");
            assert!(
                seen.lock()
                    .expect("log")
                    .iter()
                    .all(|(method, _, _)| method == "GET"),
                "a refused write must not issue a mutation"
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn firewall_rule_prepare_refuses_misplaced_arguments() {
        let rule = Arc::new(std::sync::Mutex::new(json!({"uuid": "rule-1"})));
        let (base_url, server, seen) = rule_server(rule).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();
        use crate::FirewallRuleWriteOperation::{Create, Delete, Update};
        let cases = [
            // create naming an existing rule
            (Create, Some("rule-1"), None, json!({"name": "r"})),
            // update/delete without a rule
            (Update, None, None, json!({"name": "r"})),
            (Delete, None, None, Value::Null),
            // position outside create
            (Update, Some("rule-1"), Some(1), json!({"name": "r"})),
            (Delete, Some("rule-1"), Some(1), Value::Null),
            // position given twice
            (Create, None, Some(1), json!({"name": "r", "position": 2})),
            // create without an object body
            (Create, None, None, Value::Null),
            // delete carrying a body
            (Delete, Some("rule-1"), None, json!({"name": "r"})),
            // dot segments are refused outright
            (Update, Some(".."), None, json!({"name": "r"})),
            (Update, Some("."), None, json!({"name": "r"})),
        ];
        for (case, (action, rule_uuid, position, body)) in cases.into_iter().enumerate() {
            let result = manager
                .prepare_firewall_rule_write(
                    "alice".to_owned(),
                    action,
                    rule_location(None, rule_uuid),
                    position,
                    body.clone(),
                    &cancellation,
                )
                .await;
            assert!(result.is_err(), "case {case} was accepted");
        }
        assert!(
            seen.lock().expect("log").is_empty(),
            "a refused prepare must not reach SDC"
        );
        server.abort();
    }

    #[tokio::test]
    async fn firewall_rule_identifiers_cannot_escape_their_path_segment() {
        let rule = Arc::new(std::sync::Mutex::new(json!({"uuid": "x"})));
        let (base_url, server, seen) = rule_server(rule).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();
        for (n, id) in ["a/b", "../rules", "a?b=c", "a#b"].into_iter().enumerate() {
            manager
                .prepare_firewall_rule_write(
                    format!("owner-{n}"),
                    crate::FirewallRuleWriteOperation::Delete,
                    rule_location(Some(id), Some(id)),
                    None,
                    Value::Null,
                    &cancellation,
                )
                .await
                .expect("an encoded identifier stays one segment");
        }
        for (_, path, _) in seen.lock().expect("log").iter() {
            // api, v1, policies, firewall, policy, scope, rule_groups, group, rules, rule
            // = ten segments, so ten slashes: no identifier added or removed one.
            assert_eq!(path.matches('/').count(), 10, "{path}");
            assert!(!path.contains("/../"), "{path}");
        }
        server.abort();
    }

    fn move_request(
        rules: &[&str],
        group: Option<&str>,
        position: u32,
    ) -> crate::FirewallLayoutRequest {
        crate::FirewallLayoutRequest {
            policy_uuid: "policy-1".to_owned(),
            scope: crate::FirewallRuleScope::Zone,
            change: crate::FirewallLayoutChange::MoveRules {
                rule_uuids: rules.iter().map(|r| (*r).to_owned()).collect(),
                target_group_uuid: group.map(str::to_owned),
                position,
            },
        }
    }

    fn scope_layout(order: &[(&str, &str)]) -> Value {
        let items: Vec<Value> = order
            .iter()
            .enumerate()
            .map(|(position, (uuid, kind))| json!({"uuid": uuid, "type": kind, "position": position}))
            .collect();
        json!({"items": items, "count": items.len()})
    }

    #[tokio::test]
    async fn firewall_rule_move_sends_the_bound_order_and_refuses_reordering() {
        let layout = Arc::new(std::sync::Mutex::new(scope_layout(&[
            ("a", "rule"),
            ("b", "rule"),
            ("group-1", "group"),
        ])));
        let (base_url, server, seen) = rule_server(layout.clone()).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_firewall_layout_write(
                "alice".to_owned(),
                move_request(&["b", "a"], None, 0),
                &cancellation,
            )
            .await
            .expect("prepare");
        let attribution = Attribution::stdio();
        let apply = |prepared: &crate::FirewallRuleLayoutPrepareResult| {
            manager.apply_firewall_layout_write(
                prepared.change_set.change_set_id.clone(),
                "alice".to_owned(),
                prepared.change_set.digest.clone(),
                prepared.prepared_change.plan_digest().to_owned(),
                &attribution,
                &cancellation,
            )
        };

        // Someone reorders the scope after planning: apply must refuse.
        *layout.lock().expect("layout") =
            scope_layout(&[("b", "rule"), ("a", "rule"), ("group-1", "group")]);
        let error = apply(&prepared).await.expect_err("drift must be refused");
        assert!(error.to_string().contains("changed"), "{error}");
        assert!(
            seen.lock()
                .expect("log")
                .iter()
                .all(|(method, _, _)| method == "GET"),
            "a refused write must not issue a mutation"
        );

        // A fresh plan against the new ordering applies exactly the bound body.
        let prepared = manager
            .prepare_firewall_layout_write(
                "alice".to_owned(),
                move_request(&["a", "b"], Some("group-1"), 1),
                &cancellation,
            )
            .await
            .expect("prepare");
        apply(&prepared).await.expect("apply");
        let log = seen.lock().expect("log");
        let write = log.last().expect("a write was sent");
        assert_eq!(write.0, "POST");
        assert_eq!(
            write.1,
            "/api/v1/policies/firewall/policy-1/zone/move_rules"
        );
        assert_eq!(
            write.2,
            json!({
                "rule_uuids": ["a", "b"],
                "target_rule_group_id": "group-1",
                "position": 1,
                "target_scope": "ZONE",
            })
        );
        server.abort();
    }

    #[tokio::test]
    async fn firewall_rule_group_create_is_drift_checked_and_posts_to_rule_groups() {
        let layout = Arc::new(std::sync::Mutex::new(scope_layout(&[])));
        let (base_url, server, seen) = rule_server(layout.clone()).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();
        let request = crate::FirewallLayoutRequest {
            policy_uuid: "policy-1".to_owned(),
            scope: crate::FirewallRuleScope::Global,
            change: crate::FirewallLayoutChange::CreateGroup {
                name: "web".to_owned(),
                description: None,
                position: Some(0),
            },
        };
        let prepared = manager
            .prepare_firewall_layout_write("alice".to_owned(), request, &cancellation)
            .await
            .expect("prepare");
        manager
            .apply_firewall_layout_write(
                prepared.change_set.change_set_id.clone(),
                "alice".to_owned(),
                prepared.change_set.digest.clone(),
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");
        let log = seen.lock().expect("log");
        let write = log.last().expect("a write was sent");
        assert_eq!(write.0, "POST");
        assert_eq!(
            write.1,
            "/api/v1/policies/firewall/policy-1/global/rule_groups"
        );
        assert_eq!(write.2, json!({"name": "web", "position": 0}));
        server.abort();
    }

    #[tokio::test]
    async fn firewall_layout_identifiers_cannot_escape_their_path_segment() {
        let layout = Arc::new(std::sync::Mutex::new(scope_layout(&[("a", "rule")])));
        let (base_url, server, seen) = rule_server(layout).await;
        let (manager, _) = rule_manager(&base_url);
        let cancellation = CancellationToken::new();
        for (n, id) in ["..", ".", "a b", ""].into_iter().enumerate() {
            let mut request = move_request(&["a"], None, 0);
            request.policy_uuid = id.to_owned();
            assert!(
                manager
                    .prepare_firewall_layout_write(format!("owner-{n}"), request, &cancellation)
                    .await
                    .is_err(),
                "{id:?}"
            );
        }
        // Encoded separators stay inside one segment.
        for (n, id) in ["a/b", "a?b=c", "a#b"].into_iter().enumerate() {
            let mut request = move_request(&["a"], None, 0);
            request.policy_uuid = id.to_owned();
            manager
                .prepare_firewall_layout_write(format!("enc-{n}"), request, &cancellation)
                .await
                .expect("an encoded identifier stays one segment");
        }
        for (_, path, _) in seen.lock().expect("log").iter() {
            // api, v1, policies, firewall, policy, scope, heirarchy
            assert_eq!(path.matches('/').count(), 7, "{path}");
        }
        server.abort();
    }

    // ---- IPS writes (#266) -------------------------------------------------

    fn custom_signature(name: &str) -> Value {
        json!({
            "uuid": "sig-1",
            "name": name,
            "signature_type": "signature",
            "severity": "Info"
        })
    }

    fn ips_update_fixture(before: Value) -> SdcPreparedIpsWrite {
        SdcPreparedIpsWrite::new(
            IpsWriteAction::Update,
            IpsWriteFamily::Signature,
            Some("sig-1".to_owned()),
            json!({"name": "CUSTOM-X", "severity": "Minor"}),
            before,
        )
        .expect("prepared IPS write")
    }

    /// A fake SDC that records every request, serves one mutable signature on
    /// GET, and answers writes with `write_response` and `write_status`.
    async fn ips_server(
        signature: Arc<std::sync::Mutex<Value>>,
        write_status: axum::http::StatusCode,
        write_response: Value,
    ) -> (Url, tokio::task::JoinHandle<()>, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let app = Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri, body: axum::body::Bytes| {
                let signature = signature.clone();
                let log = log.clone();
                let write_response = write_response.clone();
                async move {
                    let parsed = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    log.lock().expect("log").push((
                        method.to_string(),
                        uri.path().to_owned(),
                        parsed,
                    ));
                    if method == axum::http::Method::GET {
                        (
                            axum::http::StatusCode::OK,
                            Json(signature.lock().expect("signature").clone()),
                        )
                    } else {
                        (write_status, Json(write_response))
                    }
                }
            },
        );
        let (url, task) = serve(app).await;
        (url, task, seen)
    }

    /// Two-person manager: lab mode off, so every write needs a second human.
    fn ips_manager(base_url: &Url) -> (ChangeManager, SdcClient) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let manager = ChangeManager::load(
            client.clone(),
            "tenant-a",
            base_url.to_string(),
            None,
            Duration::from_secs(60),
            false,
            None,
            None,
        )
        .expect("change manager");
        (manager, client)
    }

    fn writes(seen: &Seen) -> Vec<(String, String, Value)> {
        seen.lock()
            .expect("log")
            .iter()
            .filter(|(method, _, _)| method != "GET")
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn an_ips_create_needs_an_independent_human_and_reports_the_new_uuid() {
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(Value::Null)),
            axum::http::StatusCode::OK,
            json!({"uuid": "sig-new", "name": "CUSTOM-X"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();
        let body = json!({"name": "CUSTOM-X", "signature_type": "signature", "severity": "Info"});

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Create,
                IpsWriteFamily::Signature,
                None,
                None,
                body.clone(),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert!(prepared.prepared_change.before().is_null());
        assert!(
            seen.lock().expect("log").is_empty(),
            "planning a create must not contact SDC at all"
        );

        // Neither the owner nor an agent can stand in as the second approver.
        for (approver, actor) in [
            ("alice", mecmcp_audit::ActorType::Human),
            ("bob", mecmcp_audit::ActorType::Agent),
        ] {
            assert!(
                manager
                    .approve(
                        prepared.change_set.change_set_id.clone(),
                        approver.to_owned(),
                        prepared.change_set.digest.clone(),
                        actor,
                    )
                    .await
                    .is_err(),
                "{approver}/{actor:?} must not approve"
            );
        }
        // An unapproved change set must not apply.
        assert!(
            manager
                .apply_ips_write(
                    prepared.change_set.change_set_id.clone(),
                    "alice".to_owned(),
                    prepared.change_set.digest.clone(),
                    prepared.prepared_change.plan_digest().to_owned(),
                    &Attribution::stdio(),
                    &cancellation,
                )
                .await
                .is_err(),
            "an unapproved IPS write must not apply"
        );
        assert!(
            writes(&seen).is_empty(),
            "nothing may be sent before approval"
        );

        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("independent human approval");
        let applied = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");

        assert!(matches!(
            applied.outcome,
            CommitOutcome::Reconciled {
                succeeded: true,
                ..
            }
        ));
        assert_eq!(applied.created_uuid.as_deref(), Some("sig-new"));
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1, "exactly one write: {sent:?}");
        assert_eq!(sent[0].0, "POST");
        assert_eq!(sent[0].1, "/api/v1/ips_signatures");
        assert_eq!(sent[0].2, body, "the approved body is sent verbatim");
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_update_binds_the_observed_state_and_puts_the_exact_body() {
        let signature = Arc::new(std::sync::Mutex::new(custom_signature("CUSTOM-X")));
        let (base_url, server, seen) = ips_server(
            signature,
            axum::http::StatusCode::OK,
            json!({"uuid": "sig-1"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();
        let body = json!({"name": "CUSTOM-X", "signature_type": "signature", "severity": "Minor"});

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                body.clone(),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(
            prepared.prepared_change.before(),
            &custom_signature("CUSTOM-X"),
            "prepare must bind the live object, not assume it"
        );

        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("approve");
        let applied = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");

        assert!(applied.validation.target_unchanged);
        assert_eq!(applied.created_uuid, None, "an update reports no new UUID");
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1, "exactly one write: {sent:?}");
        assert_eq!(sent[0].0, "PUT");
        assert_eq!(sent[0].1, "/api/v1/ips_signatures/sig-1");
        assert_eq!(sent[0].2, body);
        server.abort();
    }

    #[tokio::test]
    async fn a_predefined_signature_is_refused_at_prepare_without_a_change_set() {
        let mut predefined = custom_signature("HTTP:SQL:INJ:COMMENT");
        predefined["import_id"] = json!("12345");
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(predefined)),
            axum::http::StatusCode::OK,
            json!({}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);

        let error = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                json!({"name": "HTTP:SQL:INJ:COMMENT", "severity": "Info"}),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a predefined signature must not be planned");
        assert!(error.to_string().contains("predefined"), "{error}");
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_update_that_drifted_after_approval_is_refused_and_released() {
        let signature = Arc::new(std::sync::Mutex::new(custom_signature("CUSTOM-X")));
        let (base_url, server, seen) = ips_server(
            signature.clone(),
            axum::http::StatusCode::OK,
            json!({"uuid": "sig-1"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                json!({"name": "CUSTOM-X", "severity": "Minor"}),
                &cancellation,
            )
            .await
            .expect("prepare");
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("approve");

        // Someone edits the signature in the portal after approval.
        signature.lock().expect("signature")["severity"] = json!("Critical");

        let error = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("a drifted target must not be written");
        let message = error.to_string();
        assert!(
            message.contains("discarded"),
            "nothing was sent, so the blocked operation must be released: {message}"
        );
        assert!(writes(&seen).is_empty(), "the stale PUT must never be sent");

        // The tenant is not wedged: a fresh plan against the new state applies.
        let replanned = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                json!({"name": "CUSTOM-X", "severity": "Minor"}),
                &cancellation,
            )
            .await
            .expect("re-prepare");
        manager
            .approve(
                replanned.change_set.change_set_id.clone(),
                "bob".to_owned(),
                replanned.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("re-approve");
        manager
            .apply_ips_write(
                replanned.change_set.change_set_id,
                "alice".to_owned(),
                replanned.change_set.digest,
                replanned.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("a fresh plan applies after a released drift refusal");
        assert_eq!(writes(&seen).len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_change_set_cannot_be_applied_through_the_object_write_path() {
        // Each write kind binds its own mutation-policy signature and operation
        // discriminator, so an approved IPS change set must not be replayable
        // through apply_sdc_object_write.
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(Value::Null)),
            axum::http::StatusCode::OK,
            json!({"uuid": "sig-new"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Create,
                IpsWriteFamily::Signature,
                None,
                None,
                json!({"name": "CUSTOM-X"}),
                &cancellation,
            )
            .await
            .expect("prepare");
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("approve");

        assert!(
            manager
                .apply_object_write(
                    prepared.change_set.change_set_id,
                    "alice".to_owned(),
                    prepared.change_set.digest,
                    prepared.prepared_change.plan_digest().to_owned(),
                    &Attribution::stdio(),
                    &cancellation,
                )
                .await
                .is_err(),
            "an IPS plan must not apply as an object write"
        );
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    fn rule_body() -> Value {
        json!({
            "name": "CUSTOM-RULE",
            "ips_signature": [
                { "uuid": "sig-a", "name": "CUSTOM-A" },
                { "uuid": "sig-b", "name": "CUSTOM-B" }
            ],
            "then": { "action": "no-action", "log_attacks": true },
            "position": 0
        })
    }

    fn reads(seen: &Seen) -> Vec<String> {
        seen.lock()
            .expect("log")
            .iter()
            .filter(|(method, _, _)| method == "GET")
            .map(|(_, path, _)| path.clone())
            .collect()
    }

    #[tokio::test]
    async fn an_ips_rule_adds_signatures_to_a_profile_after_independent_approval() {
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(
                json!({"uuid": "exists", "name": "x"}),
            )),
            axum::http::StatusCode::OK,
            json!({"uuid": "rule-new", "name": "CUSTOM-RULE"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Create,
                IpsWriteFamily::Rule,
                Some("p-1".to_owned()),
                None,
                rule_body(),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(prepared.prepared_change.profile_uuid(), Some("p-1"));
        assert_eq!(
            reads(&seen),
            vec![
                "/api/v1/ips_profiles/p-1".to_owned(),
                "/api/v1/ips_signatures/sig-a".to_owned(),
                "/api/v1/ips_signatures/sig-b".to_owned(),
            ],
            "prepare must confirm the profile and every referenced signature exist"
        );
        assert!(writes(&seen).is_empty());

        assert!(
            manager
                .approve(
                    prepared.change_set.change_set_id.clone(),
                    "alice".to_owned(),
                    prepared.change_set.digest.clone(),
                    mecmcp_audit::ActorType::Human,
                )
                .await
                .is_err(),
            "the owner cannot approve its own rule"
        );
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("independent human approval");
        let applied = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");

        assert_eq!(applied.created_uuid.as_deref(), Some("rule-new"));
        assert_eq!(applied.validation.family, Some(IpsWriteFamily::Rule));
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1, "exactly one write: {sent:?}");
        assert_eq!(sent[0].0, "POST");
        assert_eq!(sent[0].1, "/api/v1/ips_profiles/p-1/ips_rules");
        assert_eq!(sent[0].2, rule_body(), "the approved rule is sent verbatim");
        server.abort();
    }

    #[tokio::test]
    async fn a_rule_referencing_a_missing_signature_is_refused_at_prepare() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let app =
            Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
                let log = log.clone();
                async move {
                    let path = uri.path().to_owned();
                    log.lock()
                        .expect("log")
                        .push((method.to_string(), path.clone(), Value::Null));
                    if path.ends_with("/sig-b") {
                        (axum::http::StatusCode::NOT_FOUND, Json(json!({})))
                    } else {
                        (axum::http::StatusCode::OK, Json(json!({"uuid": "exists"})))
                    }
                }
            });
        let (base_url, server) = serve(app).await;
        let (manager, _) = ips_manager(&base_url);

        manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Create,
                IpsWriteFamily::Rule,
                Some("p-1".to_owned()),
                None,
                rule_body(),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a dangling signature reference must not be planned");
        assert!(writes(&seen).is_empty());

        // And the family/profile pairing is enforced before any read.
        let before = seen.lock().expect("log").len();
        for (family, profile) in [
            (IpsWriteFamily::Rule, None),
            (IpsWriteFamily::Signature, Some("p-1".to_owned())),
        ] {
            assert!(
                manager
                    .prepare_ips_write(
                        "alice".to_owned(),
                        IpsWriteAction::Create,
                        family,
                        profile,
                        None,
                        rule_body(),
                        &CancellationToken::new(),
                    )
                    .await
                    .is_err()
            );
        }
        assert_eq!(seen.lock().expect("log").len(), before, "no request sent");
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_rule_update_reads_and_puts_the_rule_under_its_profile() {
        let existing = json!({
            "uuid": "r-1",
            "name": "CUSTOM-RULE",
            "ips_signature": [{ "uuid": "sig-a", "name": "CUSTOM-A" }],
            "then": { "action": "no-action", "log_attacks": true }
        });
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(existing.clone())),
            axum::http::StatusCode::OK,
            json!({"uuid": "r-1"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::Rule,
                Some("p-1".to_owned()),
                Some("r-1".to_owned()),
                rule_body(),
                &cancellation,
            )
            .await
            .expect("prepare");
        assert_eq!(prepared.prepared_change.before(), &existing);
        assert_eq!(reads(&seen)[0], "/api/v1/ips_profiles/p-1/ips_rules/r-1");

        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("approve");
        let applied = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply");
        assert!(applied.validation.target_unchanged);
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "PUT");
        assert_eq!(sent[0].1, "/api/v1/ips_profiles/p-1/ips_rules/r-1");
        assert_eq!(sent[0].2, rule_body());
        server.abort();
    }

    /// Approve as an independent human and apply one prepared IPS write.
    async fn approve_and_apply_ips(
        manager: &ChangeManager,
        prepared: IpsPrepareResult,
    ) -> Result<IpsApplyResult, SdcError> {
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("approve");
        manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.prepared_change.plan_digest().to_owned(),
                &Attribution::stdio(),
                &CancellationToken::new(),
            )
            .await
    }

    const JSON_TYPE: [(axum::http::header::HeaderName, &str); 1] =
        [(axum::http::header::CONTENT_TYPE, "application/json")];

    /// A fake estate for reference checks. `routes` maps an exact GET path to
    /// its response; any other GET is an existing object, and every write
    /// answers with an empty `200`, as SDC's deletes do.
    async fn ips_estate_server(
        routes: Vec<(&'static str, Value)>,
    ) -> (Url, tokio::task::JoinHandle<()>, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let routes = Arc::new(routes);
        let app = Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri, body: axum::body::Bytes| {
                let log = log.clone();
                let routes = routes.clone();
                async move {
                    let path = uri.path().to_owned();
                    let parsed = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    log.lock()
                        .expect("log")
                        .push((method.to_string(), path.clone(), parsed));
                    if method != axum::http::Method::GET {
                        return (axum::http::StatusCode::OK, JSON_TYPE, String::new());
                    }
                    let response = routes.iter().find(|(route, _)| *route == path).map_or_else(
                        || json!({"uuid": "exists", "name": "x"}),
                        |(_, value)| value.clone(),
                    );
                    (axum::http::StatusCode::OK, JSON_TYPE, response.to_string())
                }
            },
        );
        let (url, task) = serve(app).await;
        (url, task, seen)
    }

    /// An estate with one firewall policy whose zone rules are `zone_rules`.
    fn firewall_estate(zone_rules: Value) -> Vec<(&'static str, Value)> {
        vec![
            (
                "/api/v1/ips_profiles/p-1",
                json!({"uuid": "p-1", "name": "P1"}),
            ),
            ("/api/v1/firewall_global_settings", json!({"name": "g"})),
            ("/api/v1/firewall_global_profiles", json!({"name": "g"})),
            (
                "/api/v1/firewall_device_global_settings",
                json!({"items": []}),
            ),
            (
                "/api/v1/policies/firewall",
                json!({"items": [{"uuid": "pol-1"}]}),
            ),
            (
                "/api/v1/policies/firewall/pol-1/global/rules",
                json!({"items": []}),
            ),
            ("/api/v1/policies/firewall/pol-1/zone/rules", zone_rules),
        ]
    }

    #[tokio::test]
    async fn an_ips_rule_delete_removes_only_that_rule_without_a_scan() {
        let (base_url, server, seen) = ips_estate_server(vec![(
            "/api/v1/ips_profiles/p-1/ips_rules/r-1",
            json!({"uuid": "r-1", "name": "CUSTOM-RULE"}),
        )])
        .await;
        let (manager, _) = ips_manager(&base_url);

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Rule,
                Some("p-1".to_owned()),
                Some("r-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect("prepare");
        assert!(prepared.prepared_change.request().is_null());
        assert_eq!(
            reads(&seen),
            vec![
                "/api/v1/ips_profiles/p-1/ips_rules/r-1".to_owned(),
                "/api/v1/ips_profiles/p-1".to_owned(),
            ],
            "a rule is a leaf: before-state and parent only, no reference scan"
        );

        let applied = approve_and_apply_ips(&manager, prepared)
            .await
            .expect("apply");
        assert!(applied.created_uuid.is_none());
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1, "exactly one write: {sent:?}");
        assert_eq!(sent[0].0, "DELETE");
        assert_eq!(sent[0].1, "/api/v1/ips_profiles/p-1/ips_rules/r-1");
        assert!(sent[0].2.is_null(), "a delete sends no body");
        server.abort();
    }

    fn exempt_rule_body() -> Value {
        json!({
            "name": "CUSTOM-EXEMPT",
            "ips_signature": [
                { "uuid": "sig-a", "name": "CUSTOM-A" },
                { "uuid": "sig-b", "name": "CUSTOM-B" }
            ]
        })
    }

    #[tokio::test]
    async fn an_ips_exempt_rule_create_is_posted_under_its_profile() {
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(
                json!({"uuid": "exists", "name": "x"}),
            )),
            axum::http::StatusCode::OK,
            json!({"uuid": "x-new", "name": "CUSTOM-EXEMPT"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Create,
                IpsWriteFamily::ExemptRule,
                Some("p-1".to_owned()),
                None,
                exempt_rule_body(),
                &CancellationToken::new(),
            )
            .await
            .expect("prepare");
        assert_eq!(
            reads(&seen),
            vec![
                "/api/v1/ips_profiles/p-1".to_owned(),
                "/api/v1/ips_signatures/sig-a".to_owned(),
                "/api/v1/ips_signatures/sig-b".to_owned(),
            ],
            "prepare must confirm the profile and every referenced signature exist"
        );
        let applied = approve_and_apply_ips(&manager, prepared)
            .await
            .expect("apply");
        assert_eq!(applied.created_uuid.as_deref(), Some("x-new"));
        assert_eq!(applied.validation.family, Some(IpsWriteFamily::ExemptRule));
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1, "exactly one write: {sent:?}");
        assert_eq!(sent[0].0, "POST");
        assert_eq!(sent[0].1, "/api/v1/ips_profiles/p-1/exempt_rules");
        assert_eq!(sent[0].2, exempt_rule_body());
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_exempt_rule_update_and_delete_use_the_exempt_rules_path() {
        let existing = json!({
            "uuid": "x-1",
            "name": "CUSTOM-EXEMPT",
            "ips_signature": [{ "uuid": "sig-a", "name": "CUSTOM-A" }]
        });
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(existing.clone())),
            axum::http::StatusCode::OK,
            json!({"uuid": "x-1"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);

        let update = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::ExemptRule,
                Some("p-1".to_owned()),
                Some("x-1".to_owned()),
                exempt_rule_body(),
                &CancellationToken::new(),
            )
            .await
            .expect("prepare update");
        assert_eq!(update.prepared_change.before(), &existing);
        assert_eq!(reads(&seen)[0], "/api/v1/ips_profiles/p-1/exempt_rules/x-1");
        approve_and_apply_ips(&manager, update)
            .await
            .expect("apply update");

        let delete = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::ExemptRule,
                Some("p-1".to_owned()),
                Some("x-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect("prepare delete");
        approve_and_apply_ips(&manager, delete)
            .await
            .expect("apply delete");

        let sent = writes(&seen);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0].0, "PUT");
        assert_eq!(sent[0].1, "/api/v1/ips_profiles/p-1/exempt_rules/x-1");
        assert_eq!(sent[0].2, exempt_rule_body());
        assert_eq!(sent[1].0, "DELETE");
        assert_eq!(sent[1].1, "/api/v1/ips_profiles/p-1/exempt_rules/x-1");
        assert!(sent[1].2.is_null());
        server.abort();
    }

    #[tokio::test]
    async fn an_exempt_rule_with_a_missing_profile_signature_or_pairing_is_refused_at_prepare() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let app =
            Router::new().fallback(move |method: axum::http::Method, uri: axum::http::Uri| {
                let log = log.clone();
                async move {
                    let path = uri.path().to_owned();
                    log.lock()
                        .expect("log")
                        .push((method.to_string(), path.clone(), Value::Null));
                    if path.ends_with("/sig-b") || path == "/api/v1/ips_profiles/gone" {
                        (axum::http::StatusCode::NOT_FOUND, Json(json!({})))
                    } else {
                        (axum::http::StatusCode::OK, Json(json!({"uuid": "exists"})))
                    }
                }
            });
        let (base_url, server) = serve(app).await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();
        let prepare = |family, profile: Option<&str>| {
            manager.prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Create,
                family,
                profile.map(str::to_owned),
                None,
                exempt_rule_body(),
                &cancellation,
            )
        };

        prepare(IpsWriteFamily::ExemptRule, Some("gone"))
            .await
            .expect_err("a missing profile must not be planned");
        prepare(IpsWriteFamily::ExemptRule, Some("p-1"))
            .await
            .expect_err("a dangling signature reference must not be planned");
        assert!(writes(&seen).is_empty());

        let before = seen.lock().expect("log").len();
        prepare(IpsWriteFamily::ExemptRule, None)
            .await
            .expect_err("an exempt rule needs its profile");
        prepare(IpsWriteFamily::Profile, Some("p-1"))
            .await
            .expect_err("a flat family takes no profile");
        assert_eq!(seen.lock().expect("log").len(), before, "no request sent");
        server.abort();
    }

    #[tokio::test]
    async fn an_exempt_rule_update_that_drifted_after_approval_is_refused() {
        let existing = json!({
            "uuid": "x-1",
            "name": "CUSTOM-EXEMPT",
            "ips_signature": [{ "uuid": "sig-a", "name": "CUSTOM-A" }]
        });
        let state = Arc::new(std::sync::Mutex::new(existing));
        let (base_url, server, seen) = ips_server(
            state.clone(),
            axum::http::StatusCode::OK,
            json!({"uuid": "x-1"}),
        )
        .await;
        let (manager, _) = ips_manager(&base_url);

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Update,
                IpsWriteFamily::ExemptRule,
                Some("p-1".to_owned()),
                Some("x-1".to_owned()),
                exempt_rule_body(),
                &CancellationToken::new(),
            )
            .await
            .expect("prepare");
        state.lock().expect("state")["name"] = json!("changed-elsewhere");

        let error = approve_and_apply_ips(&manager, prepared)
            .await
            .expect_err("a drifted exempt rule must not be written");
        assert!(error.to_string().contains("discarded"), "{error}");
        assert!(writes(&seen).is_empty(), "the stale PUT must never be sent");
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_delete_takes_no_body() {
        let (base_url, server, seen) = ips_estate_server(Vec::new()).await;
        let (manager, _) = ips_manager(&base_url);
        manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Profile,
                None,
                Some("p-1".to_owned()),
                json!({"name": "P1"}),
                &CancellationToken::new(),
            )
            .await
            .expect_err("a delete with a body must not be planned");
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn a_profile_still_used_by_a_firewall_rule_is_not_deleted() {
        let (base_url, server, seen) = ips_estate_server(firewall_estate(json!({"items": [
            {"uuid": "fw-1", "advanced_security": {"ips_profile": {"inherited": true}}},
            {"uuid": "fw-2", "advanced_security": {"ips_profile": {"uuid": "p-1", "name": "P1"}}}
        ]})))
        .await;
        let (manager, _) = ips_manager(&base_url);

        let error = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Profile,
                None,
                Some("p-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect_err("a referenced profile must not be planned for delete")
            .to_string();
        assert!(
            error.contains("firewall rule pol-1/zone/fw-2"),
            "the refusal names the referrer: {error}"
        );
        assert!(
            !error.contains("fw-1"),
            "an inheriting rule is not a referrer"
        );
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn a_profile_named_by_a_global_setting_is_not_deleted() {
        let mut estate = firewall_estate(json!({"items": []}));
        estate[3] = (
            "/api/v1/firewall_device_global_settings",
            json!({"items": [{"device_id": "00000000-0000-4000-8000-000000000009", "ips_profile": {"uuid": "p-1"}}]}),
        );
        estate[1] = (
            "/api/v1/firewall_global_settings",
            json!({"ips_profile": {"uuid": "p-1", "name": "P1"}}),
        );
        let (base_url, server, seen) = ips_estate_server(estate).await;
        let (manager, _) = ips_manager(&base_url);

        let error = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Profile,
                None,
                Some("p-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect_err("a profile in use by a global setting must not be deleted")
            .to_string();
        assert!(error.contains("2 object(s)"), "{error}");
        assert!(error.contains("firewall global settings"), "{error}");
        assert!(
            error.contains("device global settings 00000000-0000-4000-8000-000000000009"),
            "{error}"
        );
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn an_unreferenced_profile_is_deleted_after_approval() {
        let (base_url, server, seen) = ips_estate_server(firewall_estate(json!({"items": [
            {"uuid": "fw-1", "advanced_security": {"ips_profile": {"uuid": "p-other"}}}
        ]})))
        .await;
        let (manager, _) = ips_manager(&base_url);

        let prepared = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Profile,
                None,
                Some("p-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect("an unreferenced profile is plannable");
        let scanned = reads(&seen);
        for path in [
            "/api/v1/firewall_global_settings",
            "/api/v1/firewall_global_profiles",
            "/api/v1/firewall_device_global_settings",
            "/api/v1/policies/firewall/pol-1/global/rules",
            "/api/v1/policies/firewall/pol-1/zone/rules",
        ] {
            assert!(
                scanned.iter().any(|read| read == path),
                "{path} not scanned"
            );
        }

        approve_and_apply_ips(&manager, prepared)
            .await
            .expect("apply");
        let sent = writes(&seen);
        assert_eq!(sent.len(), 1, "exactly one write: {sent:?}");
        assert_eq!(sent[0].0, "DELETE");
        assert_eq!(sent[0].1, "/api/v1/ips_profiles/p-1");
        server.abort();
    }

    #[tokio::test]
    async fn a_signature_used_by_an_exempt_rule_is_not_deleted() {
        let (base_url, server, seen) = ips_estate_server(vec![
            ("/api/v1/ips_signatures/sig-1", custom_signature("CUSTOM-X")),
            ("/api/v1/ips_profiles", json!({"items": [{"uuid": "p-1"}]})),
            (
                "/api/v1/ips_profiles/p-1/ips_rules",
                json!({"items": [
                    {"uuid": "r-1", "ips_signature": [{"uuid": "sig-other"}]}
                ]}),
            ),
            (
                "/api/v1/ips_profiles/p-1/exempt_rules",
                json!({"items": [
                    {"uuid": "x-1", "ips_signature": [{"uuid": "sig-1"}]}
                ]}),
            ),
        ])
        .await;
        let (manager, _) = ips_manager(&base_url);

        let error = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect_err("a referenced signature must not be planned for delete")
            .to_string();
        assert!(error.contains("IPS exempt rule p-1/x-1"), "{error}");
        assert!(!error.contains("r-1"), "{error}");
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn a_predefined_signature_delete_is_refused_before_any_scan() {
        let (base_url, server, seen) = ips_estate_server(vec![(
            "/api/v1/ips_signatures/sig-1",
            json!({"uuid": "sig-1", "name": "HTTP:X", "signature_type": "signature", "import_id": "123"}),
        )])
        .await;
        let (manager, _) = ips_manager(&base_url);

        manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect_err("a predefined signature must never be deleted");
        assert_eq!(
            reads(&seen),
            vec!["/api/v1/ips_signatures/sig-1".to_owned()],
            "the guard refuses on the before-state alone"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_scan_that_reads_fewer_items_than_count_refuses_the_delete() {
        for profiles in [
            // A page capped below the requested size, with more reported.
            json!({"items": [{"uuid": "x-0"}], "count": 51}),
            json!({"items": [{"uuid": "x-0"}], "count": "51"}),
            // A count with no items at all.
            json!({"count": 3}),
        ] {
            let (base_url, server, seen) = ips_estate_server(vec![
                ("/api/v1/ips_signatures/sig-1", custom_signature("CUSTOM-X")),
                ("/api/v1/ips_profiles", profiles),
            ])
            .await;
            let (manager, _) = ips_manager(&base_url);

            let error = manager
                .prepare_ips_write(
                    "alice".to_owned(),
                    IpsWriteAction::Delete,
                    IpsWriteFamily::Signature,
                    None,
                    Some("sig-1".to_owned()),
                    Value::Null,
                    &CancellationToken::new(),
                )
                .await
                .expect_err("a partial read must fail closed")
                .to_string();
            assert!(error.contains("could not be shown unreferenced"), "{error}");
            assert!(writes(&seen).is_empty());
            server.abort();
        }
    }

    #[tokio::test]
    async fn a_reference_scan_that_never_ends_refuses_the_delete() {
        // Every list page comes back full, so the scan can only stop at its
        // budget. It must refuse rather than pass on a partial read.
        let full_page = json!({"items": (0..100).map(|n| json!({"uuid": format!("x-{n}")})).collect::<Vec<_>>()});
        let (base_url, server, seen) = ips_estate_server(vec![
            ("/api/v1/ips_signatures/sig-1", custom_signature("CUSTOM-X")),
            ("/api/v1/ips_profiles", full_page),
        ])
        .await;
        let (manager, _) = ips_manager(&base_url);

        let error = manager
            .prepare_ips_write(
                "alice".to_owned(),
                IpsWriteAction::Delete,
                IpsWriteFamily::Signature,
                None,
                Some("sig-1".to_owned()),
                Value::Null,
                &CancellationToken::new(),
            )
            .await
            .expect_err("an unbounded scan must fail closed")
            .to_string();
        assert!(error.contains("could not be shown unreferenced"), "{error}");
        assert!(writes(&seen).is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn a_planned_ips_write_can_be_released_because_nothing_was_written() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let transaction =
            SdcIpsTransaction::new(client, "sha256:unused".to_owned(), CancellationToken::new());
        let outcome = transaction
            .rollback(mecmcp_changeset::RollbackRef::CandidateRevert)
            .await
            .expect("releasing an uncommitted IPS write must succeed");
        assert!(outcome.succeeded);
        transaction
            .rollback(mecmcp_changeset::RollbackRef::Archive(1))
            .await
            .expect_err("SDC has no rollback archive to load");
    }

    #[tokio::test]
    async fn ips_write_stage_rejects_a_tampered_or_unapproved_envelope() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = SdcClient::from_test_parts(
            "https://example.invalid/",
            "test-secret".to_owned(),
            64 * 1024,
            100,
        );
        let prepared = ips_update_fixture(custom_signature("CUSTOM-X"));
        let transaction = SdcIpsTransaction::new(
            client.clone(),
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("an intact envelope stages");

        let mut raw = serde_json::to_value(&prepared).expect("serializes");
        raw["request"]["severity"] = json!("Critical");
        let tampered: SdcPreparedIpsWrite =
            serde_json::from_value(raw).expect("tampered envelope still deserializes");
        transaction
            .stage(std::slice::from_ref(&tampered))
            .await
            .expect_err("a mutated request must not reach commit");

        // An intact envelope bound to a different approved digest is refused.
        let other = SdcIpsTransaction::new(
            client,
            "sha256:someone-elses-plan".to_owned(),
            CancellationToken::new(),
        );
        other
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect_err("a plan must only stage under its own approved digest");
    }

    #[tokio::test]
    async fn ips_write_validates_when_the_target_is_unchanged() {
        // Guards against the drift checks passing vacuously.
        let (base_url, server, _) = ips_server(
            Arc::new(std::sync::Mutex::new(custom_signature("CUSTOM-X"))),
            axum::http::StatusCode::OK,
            json!({}),
        )
        .await;
        let (_, client) = ips_manager(&base_url);
        let prepared = ips_update_fixture(custom_signature("CUSTOM-X"));
        let transaction = SdcIpsTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        let staged = transaction
            .stage(std::slice::from_ref(&prepared))
            .await
            .expect("stages");
        let report = transaction
            .validate(&staged)
            .await
            .expect("an unchanged target validates");
        assert!(report.valid && report.target_unchanged);
        server.abort();
    }

    #[tokio::test]
    async fn an_ips_validation_rejection_from_sdc_leaves_the_write_discardable() {
        let (base_url, server, seen) = ips_server(
            Arc::new(std::sync::Mutex::new(Value::Null)),
            axum::http::StatusCode::BAD_REQUEST,
            json!({"code": "invalid", "message": "pattern_sets is malformed"}),
        )
        .await;
        let (_, client) = ips_manager(&base_url);
        let prepared = SdcPreparedIpsWrite::new(
            IpsWriteAction::Create,
            IpsWriteFamily::Signature,
            None,
            json!({"name": "CUSTOM-X"}),
            Value::Null,
        )
        .expect("prepared");
        let transaction = SdcIpsTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        transaction
            .commit(
                &vec![prepared.clone()],
                &Attribution::stdio(),
                &mecmcp_changeset::CommitOptions::default(),
            )
            .await
            .expect_err("a 400 must fail the commit");
        assert!(
            transaction.refused_before_write(),
            "a definitive rejection must be discardable"
        );
        assert_eq!(transaction.created_uuid(), None);
        assert_eq!(writes(&seen).len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn a_failed_ips_pre_write_recheck_is_still_discardable() {
        // The target vanished between approval and commit: the recheck read
        // fails, nothing is sent, and the record must stay discardable.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let app = Router::new().route(
            "/api/v1/ips_signatures/sig-1",
            get(|| async { (axum::http::StatusCode::NOT_FOUND, Json(json!({}))) }),
        );
        let (base_url, server) = serve(app).await;
        let client =
            SdcClient::from_test_parts(base_url.as_str(), "test-secret".to_owned(), 64 * 1024, 100);
        let prepared = ips_update_fixture(custom_signature("CUSTOM-X"));
        let transaction = SdcIpsTransaction::new(
            client,
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        transaction
            .commit(
                &vec![prepared.clone()],
                &Attribution::stdio(),
                &mecmcp_changeset::CommitOptions::default(),
            )
            .await
            .expect_err("a target that vanished must not be written");
        assert!(
            transaction.refused_before_write(),
            "a failed pre-write read must still be discardable"
        );
        server.abort();
    }

    /// A fake SDC for rule batches: every GET answers with `rule-state`
    /// (read through `current`), and write number `fail_at` (0-based, counting
    /// writes only) is rejected with a 400; the others answer
    /// `{"uuid": "new-<n>"}`.
    async fn batch_server(
        current: Arc<std::sync::Mutex<Value>>,
        fail_at: Option<usize>,
    ) -> (Url, tokio::task::JoinHandle<()>, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let count = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback(
            move |method: axum::http::Method, uri: axum::http::Uri, body: axum::body::Bytes| {
                let current = current.clone();
                let log = log.clone();
                let count = count.clone();
                async move {
                    let parsed = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    log.lock().expect("log").push((
                        method.to_string(),
                        uri.path().to_owned(),
                        parsed,
                    ));
                    if method == axum::http::Method::GET {
                        return (
                            axum::http::StatusCode::OK,
                            Json(current.lock().expect("current").clone()),
                        );
                    }
                    let n = count.fetch_add(1, Ordering::SeqCst);
                    if Some(n) == fail_at {
                        (
                            axum::http::StatusCode::BAD_REQUEST,
                            Json(json!({"code": "invalid", "message": "then.action is invalid"})),
                        )
                    } else {
                        (
                            axum::http::StatusCode::OK,
                            Json(json!({"uuid": format!("new-{n}")})),
                        )
                    }
                }
            },
        );
        let (url, task) = serve(app).await;
        (url, task, seen)
    }

    fn rule_state() -> Value {
        json!({"uuid": "r-9", "name": "OLD", "ips_signature": [{"uuid": "sig-a"}]})
    }

    fn batch_writes() -> Vec<IpsRuleBatchWrite> {
        serde_json::from_value(json!([
            {"action": "create", "family": "rule", "body": rule_body()},
            {"action": "create", "family": "exempt_rule",
             "body": {"name": "EXEMPT-A", "ips_signature": [{"uuid": "sig-a"}]}},
            {"action": "delete", "family": "rule", "uuid": "r-9"}
        ]))
        .expect("batch writes")
    }

    async fn prepare_and_approve_batch(
        manager: &ChangeManager,
    ) -> (IpsBatchPrepareResult, CancellationToken) {
        let cancellation = CancellationToken::new();
        let prepared = manager
            .prepare_ips_rule_batch(
                "alice".to_owned(),
                "p-1".to_owned(),
                batch_writes(),
                &cancellation,
            )
            .await
            .expect("prepare batch");
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("one independent approval covers the batch");
        (prepared, cancellation)
    }

    #[tokio::test]
    async fn an_ips_rule_batch_is_approved_once_and_sent_in_order() {
        let (base_url, server, seen) =
            batch_server(Arc::new(std::sync::Mutex::new(rule_state())), None).await;
        let (manager, _) = ips_manager(&base_url);
        let (prepared, cancellation) = prepare_and_approve_batch(&manager).await;

        assert_eq!(prepared.prepared_changes.len(), 3);
        assert_eq!(prepared.plan["write_count"], json!(3));
        let mut expected_reads = vec![
            "/api/v1/ips_profiles/p-1".to_owned(),
            "/api/v1/ips_profiles/p-1/ips_rules/r-9".to_owned(),
        ];
        // `sig-b` comes from `rule_body`; each signature is read once.
        expected_reads.extend(
            ["sig-a", "sig-b"].map(|signature| format!("/api/v1/ips_signatures/{signature}")),
        );
        assert_eq!(reads(&seen), expected_reads);
        assert!(writes(&seen).is_empty(), "prepare must not write");

        let details = manager
            .prepared_change(prepared.change_set.change_set_id.clone())
            .await
            .expect("details");
        assert_eq!(details["operation"], json!("ips_write_batch"));
        assert_eq!(details["writes"].as_array().map(Vec::len), Some(3));
        assert_eq!(
            details["plan_digest"],
            json!(prepared.plan_digest),
            "a caller that lost the prepare response can recover the apply digest"
        );

        let applied = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.plan_digest,
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("apply batch");
        assert!(matches!(
            applied.outcome,
            CommitOutcome::Reconciled {
                succeeded: true,
                ..
            }
        ));
        assert_eq!(applied.validation.write_count, 3);
        assert_eq!(applied.validation.family, None);
        assert_eq!(
            applied.created_uuid, None,
            "a batch reports UUIDs per write"
        );
        let statuses = applied
            .writes
            .iter()
            .map(|write| (write.status, write.created_uuid.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            statuses,
            vec![
                (crate::IpsWriteStatus::Applied, Some("new-0".to_owned())),
                (crate::IpsWriteStatus::Applied, Some("new-1".to_owned())),
                (crate::IpsWriteStatus::Applied, None),
            ]
        );
        let sent = writes(&seen)
            .into_iter()
            .map(|(method, path, _)| format!("{method} {path}"))
            .collect::<Vec<_>>();
        assert_eq!(
            sent,
            vec![
                "POST /api/v1/ips_profiles/p-1/ips_rules",
                "POST /api/v1/ips_profiles/p-1/exempt_rules",
                "DELETE /api/v1/ips_profiles/p-1/ips_rules/r-9",
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_known_partial_batch_is_a_failure_the_operator_can_clear() {
        let (base_url, server, seen) =
            batch_server(Arc::new(std::sync::Mutex::new(rule_state())), Some(1)).await;
        let (manager, _) = ips_manager(&base_url);
        let (prepared, cancellation) = prepare_and_approve_batch(&manager).await;
        let plan_digest = prepared.plan_digest.clone();

        let applied = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.plan_digest,
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect("a partial apply is reported, not hidden behind an error");
        // Every write's fate is known, so this is a failure, not an unknown
        // outcome: `Indeterminate` could not be cleared by any tool here.
        let CommitOutcome::Reconciled {
            succeeded: false,
            details: Some(reason),
            ..
        } = &applied.outcome
        else {
            panic!("expected a reconciled failure, got {:?}", applied.outcome);
        };
        assert!(reason.contains("partially applied"), "{reason}");
        assert!(reason.contains("ips_create as new-0"), "{reason}");
        assert!(reason.contains("discard_sdc_operation"), "{reason}");

        // The failed operation blocks the next apply until it is cleared...
        let (next, _) = prepare_and_approve_batch(&manager).await;
        let attribution = Attribution::stdio();
        let apply_next = || {
            manager.apply_ips_write(
                next.change_set.change_set_id.clone(),
                "alice".to_owned(),
                next.change_set.digest.clone(),
                next.plan_digest.clone(),
                &attribution,
                &cancellation,
            )
        };
        apply_next()
            .await
            .expect_err("an unreconciled operation blocks the tenant");
        // A cancelled discard changes nothing, even when the tenant guard wins
        // its race with cancellation (`select!` picks either at random).
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        for _ in 0..32 {
            manager
                .discard(
                    applied.operation_id.clone(),
                    "alice".to_owned(),
                    plan_digest.clone(),
                    &cancelled,
                )
                .await
                .expect_err("a cancelled discard leaves the operation blocking");
        }
        // ...and the owner can clear it with the existing discard path.
        manager
            .discard(
                applied.operation_id.clone(),
                "alice".to_owned(),
                plan_digest,
                &cancellation,
            )
            .await
            .expect("a known partial failure is discardable");
        // The cleared record keeps the failure and does not claim a revert.
        let record = manager
            .coordinator
            .record(&applied.operation_id, "alice", &manager.tenant)
            .await
            .expect("the cleared operation stays on record");
        assert_eq!(record.state, LifecycleState::Discarded);
        let details = record.details.unwrap_or_default();
        assert!(details.contains("partially applied"), "{details}");
        assert!(details.contains("remains in SDC"), "{details}");
        assert!(!details.contains("candidate reverted"), "{details}");
        apply_next()
            .await
            .expect("the tenant is unblocked after the discard");
        assert_eq!(
            applied
                .writes
                .iter()
                .map(|write| write.status)
                .collect::<Vec<_>>(),
            vec![
                crate::IpsWriteStatus::Applied,
                crate::IpsWriteStatus::Rejected,
                crate::IpsWriteStatus::NotAttempted,
            ]
        );
        // Two from the partial batch (it stops at the failure), three from the
        // batch applied after the discard.
        assert_eq!(writes(&seen).len(), 5);
        server.abort();
    }

    #[tokio::test]
    async fn a_write_the_client_would_refuse_stops_the_batch_before_any_write() {
        let (base_url, server, seen) =
            batch_server(Arc::new(std::sync::Mutex::new(rule_state())), None).await;
        let (manager, _) = ips_manager(&base_url);
        let cancellation = CancellationToken::new();
        let mut writes_in = batch_writes();
        // Passes the envelope guards, but the client refuses to send a body
        // carrying a redaction marker.
        writes_in[1].body = Some(json!({
            "name": "EXEMPT-A",
            "description": "copied from a [REDACTED] read",
            "ips_signature": [{"uuid": "sig-a"}]
        }));
        let prepared = manager
            .prepare_ips_rule_batch(
                "alice".to_owned(),
                "p-1".to_owned(),
                writes_in,
                &cancellation,
            )
            .await
            .expect("prepare accepts it");
        manager
            .approve(
                prepared.change_set.change_set_id.clone(),
                "bob".to_owned(),
                prepared.change_set.digest.clone(),
                mecmcp_audit::ActorType::Human,
            )
            .await
            .expect("approve");
        let error = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.plan_digest,
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("the local refusal must surface before anything is sent");
        assert!(error.to_string().contains("discarded"), "{error}");
        assert!(
            writes(&seen).is_empty(),
            "write 0 must not land ahead of a write that can never be sent"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_batch_over_the_signature_budget_is_refused_before_any_read() {
        let (base_url, server, seen) =
            batch_server(Arc::new(std::sync::Mutex::new(rule_state())), None).await;
        let (manager, _) = ips_manager(&base_url);
        // Two rules of 200 distinct signatures each: each within a rule's own
        // limit, 400 together.
        let rule = |offset: usize| {
            json!({
                "action": "create",
                "family": "rule",
                "body": {
                    "name": format!("R{offset}"),
                    "ips_signature": (offset..offset + 200)
                        .map(|n| json!({"uuid": format!("sig-{n}")}))
                        .collect::<Vec<_>>(),
                    "then": {"action": "no-action"}
                }
            })
        };
        let writes_in: Vec<IpsRuleBatchWrite> =
            serde_json::from_value(json!([rule(0), rule(200)])).expect("writes");
        let error = manager
            .prepare_ips_rule_batch(
                "alice".to_owned(),
                "p-1".to_owned(),
                writes_in,
                &CancellationToken::new(),
            )
            .await
            .expect_err("400 distinct signatures exceed the batch budget");
        assert!(error.to_string().contains("400"), "{error}");
        assert!(
            reads(&seen).is_empty(),
            "the budget is checked before any read"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_batch_whose_first_write_is_rejected_stays_discardable() {
        let (base_url, server, seen) =
            batch_server(Arc::new(std::sync::Mutex::new(rule_state())), Some(0)).await;
        let (manager, _) = ips_manager(&base_url);
        let (prepared, cancellation) = prepare_and_approve_batch(&manager).await;

        let error = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.plan_digest,
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("nothing landed, so this is a clean refusal");
        assert!(error.to_string().contains("discarded"), "{error}");
        assert_eq!(writes(&seen).len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn drift_on_any_batch_target_refuses_before_the_first_write() {
        let current = Arc::new(std::sync::Mutex::new(rule_state()));
        let (base_url, server, seen) = batch_server(current.clone(), None).await;
        let (manager, _) = ips_manager(&base_url);
        let (prepared, cancellation) = prepare_and_approve_batch(&manager).await;
        // The rule the third write deletes changed after approval.
        current.lock().expect("current")["name"] = json!("EDITED-IN-PORTAL");

        let error = manager
            .apply_ips_write(
                prepared.change_set.change_set_id,
                "alice".to_owned(),
                prepared.change_set.digest,
                prepared.plan_digest,
                &Attribution::stdio(),
                &cancellation,
            )
            .await
            .expect_err("drift must refuse the whole batch");
        assert!(error.to_string().contains("discarded"), "{error}");
        assert!(
            writes(&seen).is_empty(),
            "no write may be sent when any target drifted"
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_batch_names_the_write_that_fails_to_plan() {
        let (base_url, server, seen) =
            batch_server(Arc::new(std::sync::Mutex::new(rule_state())), None).await;
        let (manager, _) = ips_manager(&base_url);
        let mut writes_in = batch_writes();
        writes_in[1].body = Some(json!({
            "name": "EXEMPT-A",
            "ips_signature": [{"uuid": "sig-a"}],
            "then": {"action": "no-action"}
        }));
        let error = manager
            .prepare_ips_rule_batch(
                "alice".to_owned(),
                "p-1".to_owned(),
                writes_in,
                &CancellationToken::new(),
            )
            .await
            .expect_err("an exempt rule with `then` is refused");
        assert!(error.to_string().contains("write 1:"), "{error}");
        assert!(writes(&seen).is_empty());
        server.abort();
    }
}
