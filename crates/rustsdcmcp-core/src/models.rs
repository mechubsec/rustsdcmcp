//! Typed SDC request and asynchronous-job models.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Bounded SDC list request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {
    /// Zero-based result offset.
    pub from: u64,
    /// Explicit positive result count.
    pub size: u32,
}

impl ListRequest {
    /// Construct a page under the configured maximum.
    ///
    /// # Errors
    ///
    /// Refuses `size=0`, which SDC interprets as an unbounded response.
    pub fn new(from: u64, size: u32, max_size: u32) -> Result<Self, ListRequestError> {
        if max_size == 0 || size == 0 || size > max_size {
            return Err(ListRequestError { max_size });
        }
        Ok(Self { from, size })
    }

    /// Exact SDC `from` and `size` query pairs.
    #[must_use]
    pub fn query_pairs(self) -> Vec<(String, String)> {
        vec![
            ("from".to_owned(), self.from.to_string()),
            ("size".to_owned(), self.size.to_string()),
        ]
    }
}

/// Invalid bounded SDC page request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("page size must be between 1 and {max_size}")]
pub struct ListRequestError {
    /// Configured maximum page size.
    pub max_size: u32,
}

/// Policy family accepted by batch preview and deploy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyType {
    /// Firewall security policy.
    Firewall,
    /// NAT policy.
    Nat,
}

/// SDC deployment target type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TargetType {
    /// One device UUID.
    Device,
    /// One device-group UUID.
    DeviceGroup,
}

/// One section of a device's configuration as SDC models it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceConfigSection {
    /// Physical and logical interfaces.
    Interfaces,
    /// Sub-interfaces; narrow to one parent with `interface_name`.
    Subinterfaces,
    /// Security zones.
    Zones,
    /// Routing instances.
    RoutingInstances,
    /// IDP sensor configuration.
    IdpSensors,
}

impl DeviceConfigSection {
    /// The path segment under `/api/v1/devices/{device_uuid}/config/`.
    #[must_use]
    pub const fn segment(self) -> &'static str {
        match self {
            Self::Interfaces => "interfaces",
            Self::Subinterfaces => "subinterfaces",
            Self::Zones => "zones",
            Self::RoutingInstances => "routing_instances",
            Self::IdpSensors => "idp_sensors",
        }
    }
}

/// Kind of asynchronous device-image job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImageJob {
    /// Image staged onto a device, not yet installed.
    Stage,
    /// Image deployed (installed) onto a device.
    Deploy,
}

impl ImageJob {
    /// The path segment under `/api/v1/device_image_definitions/`.
    #[must_use]
    pub const fn segment(self) -> &'static str {
        match self {
            Self::Stage => "stage_image",
            Self::Deploy => "deploy_image",
        }
    }
}

/// One SDC policy operation target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Device or device-group identifier.
    pub target_id: String,
    /// Target family.
    pub target_type: TargetType,
}

impl Target {
    /// Construct a device target.
    #[must_use]
    pub fn device(identifier: impl Into<String>) -> Self {
        Self {
            target_id: identifier.into(),
            target_type: TargetType::Device,
        }
    }
}

/// Refuse deploy targets the pinned API documents as unsupported.
///
/// `apiTargetType` in the vendored spec reads
/// `DEVICE_GROUP: Group of devices (Not supported, future support)`, and
/// `Target1.type` adds `DEVICE_GROUP will be supported later`. The variant is
/// modelled because the API declares it, so a request naming a group is built
/// and sent today and SDC rejects it — costing a preview job and returning a
/// generic error that names nothing.
///
/// Refusing locally is trivially reversible: when SDC supports it, delete this
/// guard and its test.
///
/// # Errors
///
/// Returns [`crate::SdcError::InvalidInput`] when any target is a device group.
pub fn validate_deploy_targets(targets: &[Target]) -> Result<(), crate::SdcError> {
    if targets
        .iter()
        .any(|target| target.target_type == TargetType::DeviceGroup)
    {
        return Err(crate::SdcError::InvalidInput(
            "DEVICE_GROUP is not supported as a deploy target: the pinned SDC API \
             marks it \"Not supported, future support\". Target devices individually.",
        ));
    }
    Ok(())
}

/// Exact `PolicyOperationEntry` from the pinned OpenAPI document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyOperation {
    /// Policy UUID.
    pub policy_id: String,
    /// Policy family.
    pub policy_type: PolicyType,
    /// Targets to deploy.
    #[serde(default)]
    pub deploy_targets: Vec<Target>,
    /// Targets to undeploy.
    #[serde(default)]
    pub undeploy_targets: Vec<Target>,
}

/// Exact batch preview request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewRequest {
    /// Policies and target operations to preview.
    pub policies: Vec<PolicyOperation>,
}

/// Exact selective-deploy request (`POST /api/v1/policies/selective_deploy`).
///
/// It carries the same per-policy entries as the preview, so a deploy names
/// exactly the targets that were previewed and approved. `unassign_on_undeploy`
/// is deliberately never sent: it defaults to `false` in the pinned spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRequest {
    /// Policies, each with the deploy and undeploy targets to act on.
    pub policies: Vec<PolicyOperation>,
}

impl DeployRequest {
    /// Refuse a request that could act beyond named, supported targets.
    ///
    /// The pinned spec says one request holds one policy type. A policy with no
    /// target is refused because it is the shape an old (pre-selective) change
    /// set carries, and the platform may read an empty list as "everything".
    ///
    /// # Errors
    ///
    /// Returns [`crate::SdcError::InvalidInput`] or
    /// [`crate::SdcError::PreparedChange`] when the request is not exact.
    pub fn validate(&self) -> Result<(), crate::SdcError> {
        let mut family = None;
        for policy in &self.policies {
            if policy.deploy_targets.is_empty() && policy.undeploy_targets.is_empty() {
                return Err(crate::SdcError::PreparedChange(
                    "deploy request names no target for a policy; change sets prepared before \
                     targeted deployment existed are refused because they would deploy to \
                     every assigned device. Prepare the deployment again"
                        .to_owned(),
                ));
            }
            validate_deploy_targets(&policy.deploy_targets)?;
            validate_deploy_targets(&policy.undeploy_targets)?;
            if *family.get_or_insert(policy.policy_type) != policy.policy_type {
                return Err(crate::SdcError::InvalidInput(
                    "one deploy request can hold only one policy type (firewall or NAT)",
                ));
            }
        }
        Ok(())
    }
}

/// Every device a request names, to deploy to or undeploy from.
#[must_use]
pub fn target_device_ids(policies: &[PolicyOperation]) -> std::collections::BTreeSet<&str> {
    policies
        .iter()
        .flat_map(|policy| policy.deploy_targets.iter().chain(&policy.undeploy_targets))
        .map(|target| target.target_id.as_str())
        .collect()
}

impl JobStatus {
    /// Why this job does not show every named device completed, one line each.
    ///
    /// A named device with no entry, a device whose status is anything but
    /// completed, and a device nobody named all count. An empty list is the only
    /// answer that means "every approved target finished".
    #[must_use]
    pub fn device_problems(&self, named: &std::collections::BTreeSet<&str>) -> Vec<String> {
        let mut problems = Vec::new();
        for device in named {
            if !self
                .device_deployment_status
                .iter()
                .any(|entry| entry.device_id == *device)
            {
                problems.push(format!("{device}: no result"));
            }
        }
        // Every entry counts: a device listed twice must not hide its failure.
        for entry in &self.device_deployment_status {
            let device = entry.device_id.as_str();
            if !named.contains(device) {
                problems.push(format!("{device}: not an approved target"));
            } else if entry.status != DeviceDeploymentStatus::Completed {
                problems.push(format!("{device}: {}", entry.status.as_wire()));
            }
        }
        problems
    }
}

impl From<&PreviewRequest> for DeployRequest {
    fn from(preview: &PreviewRequest) -> Self {
        Self {
            policies: preview.policies.clone(),
        }
    }
}

/// Tenant identity returned by `/api/v2/tenant/tenant-id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantScope {
    /// Tenant UUID bound to the credential.
    pub tenant_id: String,
}

/// Overall preview/deploy state documented by SDC.
///
/// SDC is a management plane whose API adds states over time. An unrecognized
/// value is preserved verbatim rather than rejected, so a vendor-side addition
/// degrades one classification instead of failing every read tool that returns
/// a job status. It is never treated as terminal or successful.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentStatus {
    /// SDC could not classify the operation.
    Unknown,
    /// Queued but not started.
    Pending,
    /// Work is in progress.
    InProgress,
    /// All targets completed.
    Completed,
    /// Some targets failed.
    PartialSuccess,
    /// All targets failed.
    Failed,
    /// A state absent from the pinned OpenAPI document, kept verbatim.
    Unrecognized(String),
}

impl DeploymentStatus {
    /// Exact wire value from the pinned OpenAPI document.
    #[must_use]
    pub fn as_wire(&self) -> &str {
        match self {
            Self::Unknown => "DEPLOY_STATUS_UNKNOWN",
            Self::Pending => "PENDING",
            Self::InProgress => "IN_PROGRESS",
            Self::Completed => "COMPLETED",
            Self::PartialSuccess => "PARTIAL_SUCCESS",
            Self::Failed => "FAILED",
            Self::Unrecognized(value) => value,
        }
    }

    fn from_wire(value: &str) -> Self {
        match value {
            "DEPLOY_STATUS_UNKNOWN" => Self::Unknown,
            "PENDING" => Self::Pending,
            "IN_PROGRESS" => Self::InProgress,
            "COMPLETED" => Self::Completed,
            "PARTIAL_SUCCESS" => Self::PartialSuccess,
            "FAILED" => Self::Failed,
            other => Self::Unrecognized(other.to_owned()),
        }
    }

    /// Whether SDC declares this state terminal.
    ///
    /// An unrecognized state is not terminal: polling continues to its
    /// deadline and reports an indeterminate outcome rather than inventing a
    /// verdict for a state this build cannot classify.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::PartialSuccess | Self::Failed)
    }

    /// Whether every target completed successfully.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        matches!(self, Self::Completed)
    }
}

impl Serialize for DeploymentStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_wire())
    }
}

impl<'de> Deserialize<'de> for DeploymentStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::from_wire(&String::deserialize(deserializer)?))
    }
}

/// Per-device deployment state documented by SDC.
///
/// Preserves unrecognized values for the same reason as [`DeploymentStatus`]:
/// one device reporting a state this build predates must not fail the whole
/// job-status read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceDeploymentStatus {
    /// Unknown state.
    Unknown,
    /// Work is in progress.
    InProgress,
    /// Work completed.
    Completed,
    /// Work failed.
    Failed,
    /// Work is pending.
    Pending,
    /// Target was skipped.
    Skipped,
    /// Target failure was explicitly ignored by SDC.
    IgnoredFailure,
    /// A state absent from the pinned OpenAPI document, kept verbatim.
    Unrecognized(String),
}

impl DeviceDeploymentStatus {
    /// Exact wire value from the pinned OpenAPI document.
    #[must_use]
    pub fn as_wire(&self) -> &str {
        match self {
            Self::Unknown => "DEVICE_STATUS_UNKNOWN",
            Self::InProgress => "DEVICE_STATUS_IN_PROGRESS",
            Self::Completed => "DEVICE_STATUS_COMPLETED",
            Self::Failed => "DEVICE_STATUS_FAILED",
            Self::Pending => "DEVICE_STATUS_PENDING",
            Self::Skipped => "DEVICE_STATUS_SKIPPED",
            Self::IgnoredFailure => "DEVICE_STATUS_IGNORED_FAILURE",
            Self::Unrecognized(value) => value,
        }
    }

    fn from_wire(value: &str) -> Self {
        match value {
            "DEVICE_STATUS_UNKNOWN" => Self::Unknown,
            "DEVICE_STATUS_IN_PROGRESS" => Self::InProgress,
            "DEVICE_STATUS_COMPLETED" => Self::Completed,
            "DEVICE_STATUS_FAILED" => Self::Failed,
            "DEVICE_STATUS_PENDING" => Self::Pending,
            "DEVICE_STATUS_SKIPPED" => Self::Skipped,
            "DEVICE_STATUS_IGNORED_FAILURE" => Self::IgnoredFailure,
            other => Self::Unrecognized(other.to_owned()),
        }
    }
}

impl Serialize for DeviceDeploymentStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_wire())
    }
}

impl<'de> Deserialize<'de> for DeviceDeploymentStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::from_wire(&String::deserialize(deserializer)?))
    }
}

/// Per-device entry in a preview/deploy status response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatusEntry {
    /// Device UUID.
    pub device_id: String,
    /// Device display name.
    #[serde(default)]
    pub device_name: String,
    /// Device-level status.
    pub status: DeviceDeploymentStatus,
    /// SDC status detail.
    #[serde(default)]
    pub message: String,
}

/// Shared shape of preview and deploy status responses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobStatus {
    /// Overall status.
    pub status: DeploymentStatus,
    /// Per-device statuses.
    #[serde(default)]
    pub device_deployment_status: Vec<DeviceStatusEntry>,
    /// SDC status detail.
    #[serde(default)]
    pub message: String,
    /// Preview identifier, when this is a preview.
    #[serde(default)]
    pub preview_id: Option<String>,
    /// Deploy identifier, when this is a deploy.
    #[serde(default)]
    pub deploy_id: Option<String>,
}

/// Preview submission response.
#[derive(Debug, Deserialize)]
pub(crate) struct PreviewResponse {
    pub(crate) preview_id: String,
}

/// NAT write operation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NatWriteOperation {
    /// Create NAT policy.
    CreatePolicy,
    /// Update NAT policy.
    UpdatePolicy,
    /// Delete NAT policy.
    DeletePolicy,
    /// Create NAT rule.
    CreateRule,
    /// Update NAT rule.
    UpdateRule,
    /// Delete NAT rule.
    DeleteRule,
    /// Create NAT rule group.
    CreateRuleGroup,
    /// Update NAT rule group.
    UpdateRuleGroup,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_group_deploy_target_is_refused_with_a_reason() {
        let targets = vec![Target {
            target_id: "group-1".to_owned(),
            target_type: TargetType::DeviceGroup,
        }];

        let error = validate_deploy_targets(&targets)
            .expect_err("DEVICE_GROUP is documented as unsupported and must be refused here");

        let rendered = error.to_string();
        assert!(
            rendered.contains("DEVICE_GROUP"),
            "the message must name the target type so an operator can act on it; got: {rendered}"
        );
        assert!(
            rendered.contains("not supported"),
            "the message must quote the pinned spec's wording; got: {rendered}"
        );
    }

    #[test]
    fn a_device_target_is_accepted() {
        let targets = vec![Target::device("00000000-0000-4000-8000-000000000003")];
        assert!(validate_deploy_targets(&targets).is_ok());
    }

    #[test]
    fn an_empty_target_list_is_not_this_functions_concern() {
        // Emptiness is validated elsewhere; this guard is only about target type,
        // and silently rejecting here would move an unrelated error message.
        assert!(validate_deploy_targets(&[]).is_ok());
    }
}
