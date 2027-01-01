//! rmcp handler for Security Director Cloud tools.

use mecmcp_audit::{Attribution, AuditScope};
use mecmcp_auth::{CallerCtx, NoGrant};
use mecmcp_redact::redact_text;
use mecmcp_server::{
    OutputRedaction, ResultFormat, ResultLimits, audit_scope, authorize_call,
    caller_from_extensions, filter_tools_for_scope, tool_error, tool_result,
};
use rmcp::{
    RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        CallToolResult, Extensions, Implementation, ListToolsResult, PaginatedRequestParams,
        ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use rustsdcmcp_core::{
    ChangeManager, DeviceConfigSection, FirewallLayoutChange, FirewallLayoutRequest,
    FirewallRuleLayoutOperation, FirewallRuleLocation, FirewallRuleScope,
    FirewallRuleWriteOperation, ImageJob, IpsRuleBatchWrite, IpsWriteAction, IpsWriteFamily,
    ListPage, ListRequest, NatWriteOperation, ObjectWriteAction, PolicyOperation, ResourceKind,
    SdcClient, SdcError, WritableResource, apply_oob_drift, page_list, page_paired_lists,
    project_ca_certificates, project_license, project_licenses, project_local_certificates,
    project_users_and_roles, redact_rma_state, redact_secrets, redact_secrets_keeping_ips_patterns,
    redact_secrets_keeping_ips_signature_names, redact_secrets_keeping_object_names,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const RESULT_LIMITS: ResultLimits = ResultLimits {
    max_text_bytes: 8 * 1024 * 1024,
    max_json_bytes: 8 * 1024 * 1024,
};

/// Exact MCP tool registry used for token validation and drift tests.
pub const KNOWN_TOOLS: &[&str] = &[
    "get_sdc_tenant_scope",
    "list_sdc_devices",
    "get_sdc_device",
    "list_sdc_config_versions",
    "list_sdc_device_config",
    "get_sdc_device_config_revision",
    "list_sdc_image_definitions",
    "get_sdc_image_job_status",
    "get_sdc_mnha_sync_status",
    "get_sdc_rma_state",
    "get_sdc_rma_reactivation_status",
    "list_sdc_firewall_policies",
    "get_sdc_firewall_policy",
    "list_sdc_firewall_rules",
    "get_sdc_firewall_rule",
    "list_sdc_firewall_rule_groups",
    "get_sdc_firewall_hierarchy",
    "list_sdc_nat_policies",
    "get_sdc_nat_policy",
    "list_sdc_nat_rules",
    "get_sdc_nat_rule",
    "list_sdc_nat_rule_groups",
    "get_sdc_nat_hierarchy",
    "list_sdc_nat_pools",
    "get_sdc_nat_pool",
    "list_sdc_device_groups",
    "get_sdc_device_group",
    "list_sdc_resources",
    "get_sdc_resource",
    "list_sdc_ips_rules",
    "get_sdc_ips_rule",
    "list_sdc_ips_exempt_rules",
    "get_sdc_ips_exempt_rule",
    "list_sdc_ecf_rule_sets",
    "list_sdc_ecf_rules",
    "list_sdc_ipsec_profiles",
    "get_sdc_ipsec_profile",
    "list_sdc_tunnels",
    "get_sdc_tunnel",
    "get_sdc_tunnel_count",
    "list_sdc_sites",
    "get_sdc_site",
    "list_sdc_ca_certificates",
    "list_sdc_local_certificates",
    "list_sdc_device_ca_certificates",
    "list_sdc_device_local_certificates",
    "list_sdc_licenses",
    "get_sdc_license",
    "get_sdc_preview_status",
    "get_sdc_deploy_status",
    "get_sdc_preview_device_result",
    "get_sdc_deploy_device_result",
    "prepare_sdc_policy_deploy",
    "approve_sdc_change_set",
    "cancel_sdc_change_set",
    "apply_sdc_change_set",
    "get_sdc_change_set",
    "get_sdc_change_set_details",
    "discard_sdc_operation",
    "prepare_sdc_object_write",
    "apply_sdc_object_write",
    "prepare_sdc_ips_write",
    "prepare_sdc_ips_rule_batch",
    "apply_sdc_ips_write",
    "prepare_sdc_nat_write",
    "apply_sdc_nat_write",
    "prepare_sdc_firewall_write",
    "apply_sdc_firewall_write",
    "prepare_sdc_firewall_rule_write",
    "apply_sdc_firewall_rule_write",
    "prepare_sdc_firewall_layout_write",
    "apply_sdc_firewall_layout_write",
    "prepare_sdc_license_write",
    "apply_sdc_license_write",
    "prepare_sdc_device_inventory_sync",
    "apply_sdc_device_inventory_sync",
    "get_sdc_firewall_policy_state",
    "get_sdc_firewall_global_settings",
    "get_sdc_firewall_global_profile",
    "get_sdc_content_security_settings",
    "list_sdc_device_global_settings",
    "list_users_and_roles",
];

/// Tools that can cause an SDC deployment or object lifecycle mutation.
pub const WRITE_TOOLS: &[&str] = &[
    "prepare_sdc_policy_deploy",
    "approve_sdc_change_set",
    "cancel_sdc_change_set",
    "apply_sdc_change_set",
    "prepare_sdc_object_write",
    "apply_sdc_object_write",
    "prepare_sdc_ips_write",
    "prepare_sdc_ips_rule_batch",
    "apply_sdc_ips_write",
    "prepare_sdc_nat_write",
    "apply_sdc_nat_write",
    "prepare_sdc_firewall_write",
    "apply_sdc_firewall_write",
    "prepare_sdc_firewall_rule_write",
    "apply_sdc_firewall_rule_write",
    "prepare_sdc_firewall_layout_write",
    "apply_sdc_firewall_layout_write",
    "prepare_sdc_license_write",
    "apply_sdc_license_write",
    "prepare_sdc_device_inventory_sync",
    "apply_sdc_device_inventory_sync",
    "discard_sdc_operation",
];

/// Reads with a smaller blast radius than a write, but that disclose tenant
/// identity/access data (who has access) rather than network configuration.
///
/// Excluded from wildcard tool grants alongside [`WRITE_TOOLS`] — see
/// CLAUDE.md's IAM decision log — so an existing wildcard-scoped token does
/// not silently gain this surface; a token must name these tools explicitly.
/// Unlike `WRITE_TOOLS`, an unauthenticated stdio caller may still use them:
/// stdio has no bearer token to scope in the first place.
pub const SCOPED_READ_TOOLS: &[&str] = &["list_users_and_roles"];

/// Tool names excluded from a wildcard tool scope: [`WRITE_TOOLS`] plus
/// [`SCOPED_READ_TOOLS`].
///
/// A `&'static [&'static str]`, not a `Vec`, because
/// [`mecmcp_transport::ToolScopePreflight::new`] (used by the HTTP
/// transport's preflight, in `http_transport.rs`) requires a `'static`
/// slice. Kept as an explicit literal rather than built from `WRITE_TOOLS`
/// and `SCOPED_READ_TOOLS` at runtime, since a `const` can't concatenate two
/// slices; a test below pins it equal to their union so the two can't drift.
pub const WILDCARD_EXCLUDED_TOOLS: &[&str] = &[
    "prepare_sdc_policy_deploy",
    "approve_sdc_change_set",
    "cancel_sdc_change_set",
    "apply_sdc_change_set",
    "prepare_sdc_object_write",
    "apply_sdc_object_write",
    "prepare_sdc_ips_write",
    "prepare_sdc_ips_rule_batch",
    "apply_sdc_ips_write",
    "prepare_sdc_nat_write",
    "apply_sdc_nat_write",
    "prepare_sdc_firewall_write",
    "apply_sdc_firewall_write",
    "prepare_sdc_firewall_rule_write",
    "apply_sdc_firewall_rule_write",
    "prepare_sdc_firewall_layout_write",
    "apply_sdc_firewall_layout_write",
    "prepare_sdc_license_write",
    "apply_sdc_license_write",
    "prepare_sdc_device_inventory_sync",
    "apply_sdc_device_inventory_sync",
    "discard_sdc_operation",
    "list_users_and_roles",
];

fn wildcard_exclusions() -> Vec<&'static str> {
    WILDCARD_EXCLUDED_TOOLS.to_vec()
}

/// Security Director Cloud MCP handler.
#[derive(Clone)]
pub struct SdcHandler {
    tenant: Arc<str>,
    client: SdcClient,
    changes: Arc<ChangeManager>,
    /// `Some(COMPACT_TOOLS)` under `--tool-mode compact`; `None` lists all.
    compact_tools: Option<&'static [&'static str]>,
    tool_router: ToolRouter<Self>,
}

/// What `--tool-mode compact` lists: the generic dispatchers, the tenant-scope
/// entry point the instructions name, and the change-set lifecycle. Listing
/// only; every tool stays callable within the caller's token scope.
pub const COMPACT_TOOLS: &[&str] = &[
    "list_sdc_resources",
    "get_sdc_resource",
    "get_sdc_tenant_scope",
    "get_sdc_change_set",
    "get_sdc_change_set_details",
    "approve_sdc_change_set",
    "cancel_sdc_change_set",
    "apply_sdc_change_set",
];

impl SdcHandler {
    /// Construct a handler for one configured tenant.
    #[must_use]
    pub fn new(
        tenant: impl Into<Arc<str>>,
        client: SdcClient,
        changes: Arc<ChangeManager>,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            client,
            changes,
            compact_tools: None,
            tool_router: Self::sdc_tool_router(),
        }
    }

    /// List only `COMPACT_TOOLS` under `ToolMode::Compact`. Listing only.
    #[must_use]
    pub fn with_tool_mode(mut self, mode: mecmcp_runtime::cli::ToolMode) -> Self {
        self.compact_tools =
            (mode == mecmcp_runtime::cli::ToolMode::Compact).then_some(COMPACT_TOOLS);
        self
    }

    fn authorize(
        &self,
        caller: Option<&CallerCtx<NoGrant>>,
        tool: &'static str,
        tenant: &str,
    ) -> Result<(), HandlerAuthorizationError> {
        authorize_request(caller, tool, tenant, &self.tenant)
    }

    /// Slice a list handler's fetched `{<items_key>: [...], ...}` envelope
    /// into one byte-budgeted page, so a large tenant degrades to more calls
    /// instead of handing the model a response far past LLM context size.
    ///
    /// `items_key` must match the collection key the underlying SDC endpoint
    /// actually returns -- most `/api/v1/` endpoints use `items`, but some
    /// `/api/v2/` endpoints (tunnels, sites, IPsec profiles) use their own
    /// collection name.
    ///
    /// Applied uniformly to every list handler regardless of whether the
    /// underlying SDC endpoint also paginates with `from`/`size`: that bounds
    /// item *count*, not the byte size of the page, and an estate-scale
    /// tenant's full-size page can still be megabytes of JSON.
    fn paginate_list(
        &self,
        result: Result<Value, SdcError>,
        items_key: &'static str,
        fields: Option<&[String]>,
        continuation_token: Option<&str>,
    ) -> Result<ListPage, SdcError> {
        result.and_then(|value| {
            page_list(
                &value,
                items_key,
                fields,
                continuation_token,
                self.client.list_page_budget_bytes(),
            )
            .map_err(SdcError::from)
        })
    }
}

fn authorize_request(
    caller: Option<&CallerCtx<NoGrant>>,
    tool: &'static str,
    tenant: &str,
    configured_tenant: &str,
) -> Result<(), HandlerAuthorizationError> {
    if caller.is_none() && WRITE_TOOLS.contains(&tool) {
        return Err(HandlerAuthorizationError(
            "SDC write tools require an authenticated bearer token".to_owned(),
        ));
    }
    authorize_call(caller, tool, Some(tenant), &wildcard_exclusions())
        .map_err(|error| HandlerAuthorizationError(error.to_string()))?;
    if tenant != configured_tenant {
        return Err(HandlerAuthorizationError(
            "requested tenant is not configured or authorized".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct HandlerAuthorizationError(String);

fn owner(caller: Option<&CallerCtx<NoGrant>>) -> String {
    caller
        .map(|caller| caller.token_name.clone())
        .unwrap_or_else(|| "stdio".to_owned())
}

fn attribution(caller: Option<&CallerCtx<NoGrant>>, change_ref: Option<String>) -> Attribution {
    let mut attribution = caller
        .map(Attribution::from_caller)
        .unwrap_or_else(Attribution::stdio);
    attribution.change_ref = change_ref;
    attribution
}

/// The actor type `approve_sdc_change_set` hands mecmcp for its human-approver
/// check. Pulled out of the handler so the enforcement wiring itself — not
/// just the underlying `attribution()` mapping — has a direct unit test.
fn approver_actor_type(caller: Option<&CallerCtx<NoGrant>>) -> mecmcp_audit::ActorType {
    attribution(caller, None).actor_type
}

/// `finish`'s sole caller is `finish_redacted`, which has already run every
/// `Ok` value through `rustsdcmcp_core::redact_secrets` before this point —
/// that pass applies SDC's `mecmcp_redact::Profile` key exemptions
/// (`continuation_token`, `nextPageToken`, session-logging flags) around the
/// shared crate's generic denylist scan, so those fields survive the scan
/// intact under their real names. `mecmcp_server::tool_result`'s own
/// `OutputRedaction::Apply` would run that same generic scan a second time
/// with no knowledge of the profile, re-redacting `continuation_token`
/// (breaking pagination, MEC-440 B1) and the session-logging fields (MEC-973
/// F1). `SkipForInternalRead` is the documented per-call opt-out for exactly
/// this situation — the value is not unredacted, it was already redacted
/// upstream with exemptions the generic pass cannot express.
fn finish<T: Serialize>(mut audit: AuditScope, result: Result<T, SdcError>) -> CallToolResult {
    match &result {
        Ok(_) => audit.succeed(),
        // mecmcp-audit only truncates, so redact here, as `tool_result` does
        // for the caller's copy.
        Err(error) => audit.fail(redact_text(&error.to_string())),
    }
    tool_result(
        result,
        ResultFormat::PrettyJson,
        RESULT_LIMITS,
        OutputRedaction::SkipForInternalRead {
            tool: "rustsdcmcp::finish_redacted",
            reason: "value already redacted by rustsdcmcp_core::redact_secrets, which guards \
                     continuation_token/nextPageToken/session-logging fields that the generic \
                     denylist scan would otherwise re-redact (MEC-440 B1, MEC-973 F1)",
        },
    )
}

/// `finish`, for reads whose upstream shape may carry credentials.
///
/// Every credential-bearing family goes through this or one of its IPS
/// variants below: the response is serialized to `Value` so `redact_secrets`
/// can scan it regardless of the handler's return type. A serialization
/// failure fails closed as [`SdcError::InvalidJson`] rather than falling back
/// to the unredacted value.
fn finish_redacted<T: Serialize>(audit: AuditScope, result: Result<T, SdcError>) -> CallToolResult {
    finish_redacted_with(audit, result, redact_secrets)
}

/// [`finish_redacted`] for the views an approver decides from: object names
/// stay readable.
fn finish_redacted_approval<T: Serialize>(
    audit: AuditScope,
    result: Result<T, SdcError>,
) -> CallToolResult {
    finish_redacted_with(audit, result, redact_secrets_keeping_object_names)
}

/// [`finish_redacted`] for a read of IPS signatures themselves: each
/// signature's own `name` comes back verbatim (#277).
fn finish_redacted_ips_signatures<T: Serialize>(
    audit: AuditScope,
    result: Result<T, SdcError>,
) -> CallToolResult {
    finish_redacted_with(audit, result, |value| {
        redact_secrets_keeping_ips_signature_names(value, true)
    })
}

/// [`finish_redacted`] for IPS rule and exempt-rule reads: the
/// `ips_signature[].name` references come back verbatim (#277).
fn finish_redacted_ips_references<T: Serialize>(
    audit: AuditScope,
    result: Result<T, SdcError>,
) -> CallToolResult {
    finish_redacted_with(audit, result, |value| {
        redact_secrets_keeping_ips_signature_names(value, false)
    })
}

/// [`finish_redacted`] for `list_sdc_resources` / `get_sdc_resource`: only
/// the `ips_signatures` family keeps its signature names.
fn finish_redacted_resource<T: Serialize>(
    audit: AuditScope,
    resource: ResourceKind,
    result: Result<T, SdcError>,
) -> CallToolResult {
    if resource == ResourceKind::IpsSignatures {
        finish_redacted_ips_signatures(audit, result)
    } else {
        finish_redacted(audit, result)
    }
}

/// [`finish_redacted`] for IPS write results and IPS change-set details: IPS
/// detection patterns come back verbatim so an approver reads exactly what
/// apply will send (#266), as do signature names (#277), and everything else
/// is redacted as usual.
fn finish_redacted_ips<T: Serialize>(
    audit: AuditScope,
    result: Result<T, SdcError>,
) -> CallToolResult {
    finish_redacted_with(audit, result, redact_secrets_keeping_ips_patterns)
}

fn finish_redacted_with<T: Serialize>(
    audit: AuditScope,
    result: Result<T, SdcError>,
    redact: fn(Value) -> Value,
) -> CallToolResult {
    let result = result.and_then(|value| {
        serde_json::to_value(value)
            .map(redact)
            .map_err(|_| SdcError::InvalidJson)
    });
    finish(audit, result)
}

/// Arguments shared by tenant-level tools.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TenantArgs {
    /// Configured tenant alias.
    pub tenant: String,
}

/// Arguments for bounded list tools.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one NAT pool.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatPoolArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// NAT pool ID.
    pub pool_id: String,
}

/// Arguments for one device group.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceGroupArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device group UUID.
    pub group_uuid: String,
}

/// Arguments for a device group list, with an optional server-side projection.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceGroupListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Zero-based start index.
    ///
    /// Defaulted like `ListArgs::from`; omitting it must stay valid.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Optional `fields` projection applied by the API, one entry per field.
    ///
    /// `size` bounds the number of groups, not the size of each one, and a
    /// group embeds its membership. Projecting keeps an estate-scale list
    /// readable.
    #[serde(default)]
    pub fields: Vec<String>,
    /// Continuation token from a prior call's response; omit to start at the
    /// first byte-budgeted page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for planning one firewall policy write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareFirewallArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which mutation to plan.
    pub action: rustsdcmcp_core::FirewallWriteOperation,
    /// Target policy UUID. Required for update and delete, absent for create.
    #[serde(default)]
    pub uuid: Option<String>,
    /// Policy definition. Required for create and update, absent for delete.
    #[serde(default)]
    pub body: Option<Value>,
}

/// Arguments for applying one approved firewall policy write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyFirewallArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare.
    pub expected_plan_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for firewall policy state read.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallPolicyStateArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Firewall policy UUID.
    pub policy_uuid: String,
    /// Include per-device deployment states in the response.
    #[serde(default)]
    pub include_assigned_devices: bool,
}

/// Arguments for planning one license/certificate write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareLicenseArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which mutation to plan.
    pub action: rustsdcmcp_core::LicenseWriteOperation,
    /// Target device UUID.
    pub device_uuid: String,
    /// Request body; every value is a string, with files as their text content.
    /// `install_license`: `license_file`, `secondary_license_file`.
    /// `install_ca_certificate`: `ca_certificate`, `ca_profile_id`.
    /// `install_local_certificate`: `certificate_id`, `local_certificate`,
    /// `local_certificate_key_file`, `pass_phrase`.
    /// `delete_certificate`: `name`, `type` (`CA` or `LOCAL`).
    pub body: Value,
}

/// Arguments for planning a device configuration sync.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareDeviceInventorySyncArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Devices whose inventory SDC should re-read.
    pub device_uuids: Vec<String>,
}

/// Arguments for running one approved device sync.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyDeviceInventorySyncArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Approved change-set identifier.
    pub change_set_id: String,
    /// Exact approved digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare.
    pub expected_plan_digest: String,
    /// Optional external change reference for the audit record.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for applying one approved license/certificate write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyLicenseArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare.
    pub expected_plan_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for one device.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_uuid: String,
}

/// Arguments for listing one device's archived configuration versions,
/// byte-budget paginated.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigVersionsListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_uuid: String,
    /// Continuation token from a prior call's response; omit to start at the
    /// first page.
    #[serde(default)]
    pub continuation_token: Option<String>,
    /// Optional projection: keep only these top-level fields on each entry.
    /// Empty means every field.
    #[serde(default)]
    pub fields: Vec<String>,
}

/// Arguments for listing one section of a device's configuration.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfigListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_uuid: String,
    /// Configuration section to list.
    pub section: DeviceConfigSection,
    /// Junos interface name, e.g. ge-0/0/1; slashes are translated to the underscores the API expects.
    /// Valid only with `section=subinterfaces`.
    #[serde(default)]
    pub interface_name: Option<String>,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one device-image job.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImageJobArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Whether the job stages or deploys an image.
    pub job: ImageJob,
    /// Job ID returned when the stage or deploy was started.
    pub job_id: String,
}

/// Arguments for one MNHA sync job.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MnhaSyncArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// MNHA sync job ID.
    pub mnha_sync_id: String,
}

/// Arguments for one device's RMA state.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RmaDeviceArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_id: String,
}

/// Arguments for one RMA reactivation job.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RmaReactivationArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Reactivation job ID.
    pub reactivation_id: String,
}

/// Arguments for device certificate list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceCertificateListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_uuid: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for device license list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceLicenseListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_uuid: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for listing per-device firewall global settings.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceGlobalSettingsListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Optional device ID to narrow the list to one device.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Zero-based offset (sent upstream as `offset`).
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size (sent upstream as `limit`).
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one license.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LicenseArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Device UUID.
    pub device_uuid: String,
    /// License UUID.
    pub license_uuid: String,
}

/// Arguments for tenant-wide certificate list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CertificateListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one policy.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy UUID.
    pub policy_id: String,
}

/// Arguments for a generic allowlisted collection.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Allowlisted resource family.
    pub resource: ResourceKind,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Optional `fields` projection applied by the API, one entry per field.
    ///
    /// `size` bounds the number of objects, not the size of each one, and
    /// profile families embed rule and pattern lists. Projecting keeps an
    /// estate-scale list readable.
    #[serde(default)]
    pub fields: Vec<String>,
    /// Continuation token from a prior call's response; omit to start at the
    /// first byte-budgeted page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for firewall policy rules list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallRulesListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy UUID.
    pub policy_uuid: String,
    /// Scope: 'global' or 'zone'.
    pub scope: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one firewall policy rule.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy UUID.
    pub policy_uuid: String,
    /// Scope: 'global' or 'zone'.
    pub scope: String,
    /// Rule group UUID, when the rule lives inside a rule group. Omit for a rule directly in the policy.
    #[serde(default)]
    pub group_uuid: Option<String>,
    /// Rule UUID.
    pub rule_uuid: String,
}

/// Arguments for firewall policy rule groups list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleGroupsListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy UUID.
    pub policy_uuid: String,
    /// Scope: 'global' or 'zone'.
    pub scope: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for firewall policy hierarchy.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallHierarchyArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy UUID.
    pub policy_uuid: String,
    /// Scope: 'global' or 'zone'.
    pub scope: String,
}

/// Arguments for NAT policy rules list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatRulesListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy ID.
    pub policy_id: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one NAT policy rule.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatRuleArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy ID.
    pub policy_id: String,
    /// Rule ID.
    pub rule_id: String,
}

/// Arguments for NAT policy rule groups list.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatRuleGroupsListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy ID.
    pub policy_id: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for NAT policy hierarchy.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NatHierarchyArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Policy ID.
    pub policy_id: String,
}

/// Arguments for one generic allowlisted resource.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Allowlisted resource family.
    pub resource: ResourceKind,
    /// Resource UUID.
    pub uuid: String,
}

/// Arguments for listing the rules nested under one IPS profile.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsRuleListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Parent IPS profile UUID.
    pub profile_uuid: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one rule nested under one IPS profile.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsRuleArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Parent IPS profile UUID.
    pub profile_uuid: String,
    /// Rule UUID.
    pub rule_uuid: String,
}

/// Arguments for listing the rule sets of one enhanced content-filtering profile.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EcfRuleSetListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Parent enhanced content-filtering profile UUID.
    pub profile_uuid: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for listing the rules of one rule set.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EcfRuleListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Parent enhanced content-filtering profile UUID.
    pub profile_uuid: String,
    /// Parent rule-set UUID.
    pub rule_set_uuid: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for listing IPsec profiles.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecProfileListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for one IPsec profile.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsecProfileArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// IPsec profile name.
    pub profile_name: String,
}

/// Arguments for listing tunnels.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Zero-based offset.
    #[serde(default)]
    pub from: u64,
    /// Explicit positive page size.
    pub size: u32,
    /// Continuation token from a prior call's response, for when this
    /// `from`/`size` page itself exceeds the response byte budget; omit to
    /// start at the first byte-budgeted sub-page.
    #[serde(default)]
    pub continuation_token: Option<String>,
}

/// Arguments for listing users and roles.
///
/// Users and roles paginate independently: a tenant can have far more users
/// than roles, and coupling their page sizes would force either truncating
/// users or over-fetching roles.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UsersAndRolesListArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Zero-based offset into the user list.
    #[serde(default)]
    pub users_from: u64,
    /// Explicit positive page size for users.
    pub users_size: u32,
    /// Zero-based offset into the role list.
    #[serde(default)]
    pub roles_from: u64,
    /// Explicit positive page size for roles.
    pub roles_size: u32,
    /// Continuation token for the user sub-list from a prior call's
    /// response, for when a `users_from`/`users_size` page itself exceeds
    /// the response byte budget; omit to start at the first byte-budgeted
    /// sub-page.
    #[serde(default)]
    pub users_continuation_token: Option<String>,
    /// Continuation token for the role sub-list from a prior call's
    /// response, for when a `roles_from`/`roles_size` page itself exceeds
    /// the response byte budget; omit to start at the first byte-budgeted
    /// sub-page.
    #[serde(default)]
    pub roles_continuation_token: Option<String>,
}

/// Arguments for one tunnel.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Tunnel ID.
    pub tunnel_id: String,
}

/// Arguments for one site.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SiteArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Site name; sites are addressed by name, not UUID.
    pub site_name: String,
}

/// Arguments for one asynchronous job.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Preview or deploy identifier.
    pub job_id: String,
}

/// Arguments for one device result within an asynchronous job.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobDeviceArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Preview or deploy identifier.
    pub job_id: String,
    /// Device UUID.
    pub device_id: String,
}

/// Arguments for previewing and planning a deployment.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Exact policy target operations to preview.
    pub policies: Vec<PolicyOperation>,
}

/// Arguments for independent change-set approval.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact plan digest returned by prepare.
    pub expected_digest: String,
}

/// Arguments for applying an approved change set.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact approved preview digest returned by prepare.
    pub expected_preview_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for discarding one terminal-but-unreconciled operation.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscardOperationArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Operation identifier reported by the change-set state.
    pub operation_id: String,
    /// The operation's expected fingerprint, so a stale caller cannot clear an
    /// operation it has not read.
    pub expected_fingerprint: String,
}

/// Arguments for planning one object write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareObjectArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which mutation to plan.
    pub action: ObjectWriteAction,
    /// Allowlisted **writable** resource family.
    ///
    /// Narrower than the read catalog: most readable families have no
    /// validated write path.
    pub resource: WritableResource,
    /// Target object UUID. Required for update and delete, absent for create.
    #[serde(default)]
    pub uuid: Option<String>,
    /// Object definition. Required for create and update, absent for delete.
    #[serde(default)]
    pub body: Option<Value>,
}

/// Arguments for applying one approved object write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyObjectArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare.
    pub expected_plan_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for planning one IPS signature, profile, rule, or exempt-rule write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareIpsArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which mutation to plan.
    pub action: IpsWriteAction,
    /// `signature` for a custom IPS signature, group, or anomaly
    /// (`/api/v1/ips_signatures`); `profile` for an IPS profile
    /// (`/api/v1/ips_profiles`); `rule` for an IPS rule inside a profile
    /// (`/api/v1/ips_profiles/{profile_uuid}/ips_rules`), which is how
    /// signatures are added to a profile; `exempt_rule` for an IPS exempt rule
    /// inside a profile (`/api/v1/ips_profiles/{profile_uuid}/exempt_rules`),
    /// which exempts the referenced signatures from the profile's rules.
    pub family: IpsWriteFamily,
    /// Parent IPS profile UUID. Required for `rule` and `exempt_rule`, rejected otherwise.
    #[serde(default)]
    pub profile_uuid: Option<String>,
    /// Target UUID. Required for update and delete, absent for create.
    #[serde(default)]
    pub uuid: Option<String>,
    /// Full object definition, as the `IpsSignatureInput`, `IpsProfileInput`,
    /// `IPSRuleInput` or `IPSExemptRuleInput` schema describes it. Required for create and update,
    /// absent for delete. Must include `name`. A rule also needs
    /// `ips_signature: [{"uuid": …, "name": …}]` and `then.action` (for
    /// example `no-action`, `recommended`, `close-client-and-server`). An
    /// exempt rule needs the same `ips_signature` list and no `then`. An
    /// update replaces the whole object, so send every field to keep.
    #[serde(default)]
    pub body: Option<Value>,
}

/// Arguments for planning several IPS rule and exempt-rule writes inside one
/// profile as a single change set.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareIpsRuleBatchArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Parent IPS profile UUID shared by every write.
    pub profile_uuid: String,
    /// 1-32 writes, sent by apply in this order. Each is `{action, family,
    /// uuid?, body?}` with the same rules as `prepare_sdc_ips_write`:
    /// `family` is `rule` or `exempt_rule`; `uuid` is required for update and
    /// delete and absent for create; `body` is the full `IPSRuleInput` or
    /// `IPSExemptRuleInput` for create and update and absent for delete. Two
    /// writes may not target the same rule.
    pub writes: Vec<IpsRuleBatchWrite>,
}

/// Arguments for applying one approved IPS change set.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyIpsArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare: `prepared_change.plan_digest`
    /// from `prepare_sdc_ips_write`, or `plan_digest` from
    /// `prepare_sdc_ips_rule_batch`.
    pub expected_plan_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for current change-set status.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeSetArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
}

/// Arguments for planning one firewall rule write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareFirewallRuleArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which rule mutation to plan.
    pub action: FirewallRuleWriteOperation,
    /// Firewall policy UUID.
    pub policy_uuid: String,
    /// Rule scope: `zone` or `global`.
    pub scope: FirewallRuleScope,
    /// Rule group UUID, when the rule lives in (or is created in) a group.
    #[serde(default)]
    pub group_uuid: Option<String>,
    /// Rule UUID. Required for update and delete, absent for create.
    #[serde(default)]
    pub rule_uuid: Option<String>,
    /// Zero-based insert position for create (0 = top). Create only. Apply
    /// refuses if the rule ordering changed after prepare.
    #[serde(default)]
    pub position: Option<u32>,
    /// Rule definition. Required for create and update, absent for delete.
    #[serde(default)]
    pub body: Option<Value>,
}

/// Arguments for planning one firewall rule ordering or rule-group write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareFirewallLayoutArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which layout mutation to plan.
    pub action: FirewallRuleLayoutOperation,
    /// Firewall policy UUID.
    pub policy_uuid: String,
    /// Policy scope: `zone` or `global`.
    pub scope: FirewallRuleScope,
    /// Rules to move, in order. `move_rules` only.
    #[serde(default)]
    pub rule_uuids: Option<Vec<String>>,
    /// Destination rule group UUID. `move_rules` only.
    #[serde(default)]
    pub target_group_uuid: Option<String>,
    /// `move_rules`: destination position (required). `create_group`: position
    /// of the new group in the policy, from 0 (optional).
    #[serde(default)]
    pub position: Option<u32>,
    /// Rule group name. `create_group` only.
    #[serde(default)]
    pub name: Option<String>,
    /// Rule group description. `create_group` only.
    #[serde(default)]
    pub description: Option<String>,
}

impl PrepareFirewallLayoutArgs {
    /// Convert to a typed request, refusing arguments the action does not take.
    fn into_request(self) -> Result<FirewallLayoutRequest, SdcError> {
        let change = match self.action {
            FirewallRuleLayoutOperation::MoveRules => {
                if self.name.is_some() || self.description.is_some() {
                    return Err(SdcError::InvalidInput(
                        "name and description are only valid for create_group",
                    ));
                }
                FirewallLayoutChange::MoveRules {
                    rule_uuids: self.rule_uuids.ok_or(SdcError::InvalidInput(
                        "rule_uuids is required for move_rules",
                    ))?,
                    target_group_uuid: self.target_group_uuid,
                    position: self.position.ok_or(SdcError::InvalidInput(
                        "position is required for move_rules",
                    ))?,
                }
            }
            FirewallRuleLayoutOperation::CreateGroup => {
                if self.rule_uuids.is_some() || self.target_group_uuid.is_some() {
                    return Err(SdcError::InvalidInput(
                        "rule_uuids and target_group_uuid are only valid for move_rules",
                    ));
                }
                FirewallLayoutChange::CreateGroup {
                    name: self
                        .name
                        .ok_or(SdcError::InvalidInput("name is required for create_group"))?,
                    description: self.description,
                    position: self.position,
                }
            }
        };
        Ok(FirewallLayoutRequest {
            policy_uuid: self.policy_uuid,
            scope: self.scope,
            change,
        })
    }
}

/// Arguments for applying one approved firewall rule write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyFirewallRuleArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare.
    pub expected_plan_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

/// Arguments for planning one NAT write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrepareNatArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Which NAT mutation to plan.
    pub action: NatWriteOperation,
    /// Target policy ID. Required for all operations except CreatePolicy.
    #[serde(default)]
    pub policy_id: Option<String>,
    /// Target rule ID. Required for UpdateRule and DeleteRule.
    #[serde(default)]
    pub rule_id: Option<String>,
    /// Target rule group ID. Required for UpdateRuleGroup and refused for
    /// every other action.
    #[serde(default)]
    pub group_id: Option<String>,
    /// Object definition. Required for create and update, absent for delete.
    #[serde(default)]
    pub body: Option<Value>,
}

/// Arguments for applying one approved NAT write.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyNatArgs {
    /// Configured tenant alias.
    pub tenant: String,
    /// Change-set identifier.
    pub change_set_id: String,
    /// Exact approved plan digest.
    pub expected_digest: String,
    /// Exact plan digest returned by prepare.
    pub expected_plan_digest: String,
    /// Optional external ticket or change reference.
    #[serde(default)]
    pub change_ref: Option<String>,
}

#[tool_router(router = sdc_tool_router, vis = "pub(crate)")]
impl SdcHandler {
    #[tool(
        name = "get_sdc_tenant_scope",
        description = "Return the SDC tenant ID bound to the configured credential."
    )]
    async fn get_sdc_tenant_scope(
        &self,
        Parameters(args): Parameters<TenantArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_tenant_scope",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_tenant_scope", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.tenant_scope(&cancellation).await,
        ))
    }

    #[tool(
        name = "list_sdc_devices",
        description = "List managed SDC devices with bounded pagination. Each device includes an oob_drift advisory. A missing device_config_state is not_reported, not an in-sync result; none is reserved for a documented in-sync value, and device_sync_status IN_SYNC does not prove the device matches SDC."
    )]
    async fn list_sdc_devices(
        &self,
        Parameters(args): Parameters<ListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_devices",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_devices", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self.client.list_devices(page, &cancellation).await,
            Err(error) => Err(error),
        };
        let result = result.map(Self::apply_oob_drift_to_list);
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    /// Apply oob_drift to each device in a list response.
    fn apply_oob_drift_to_list(mut value: Value) -> Value {
        if let Value::Object(ref mut obj) = value
            && let Some(items) = obj.get_mut("items")
            && let Some(items_arr) = items.as_array_mut()
        {
            for item in items_arr.iter_mut() {
                *item = apply_oob_drift(std::mem::replace(item, Value::Null));
            }
        }
        value
    }

    #[tool(
        name = "get_sdc_device",
        description = "Get one managed SDC device by UUID. The device includes an oob_drift advisory. A missing device_config_state is not_reported, not an in-sync result; none is reserved for a documented in-sync value, and device_sync_status IN_SYNC does not prove the device matches SDC."
    )]
    async fn get_sdc_device(
        &self,
        Parameters(args): Parameters<DeviceArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(caller, "get_sdc_device", "read", vec![args.tenant.clone()]);
        if let Err(error) = self.authorize(caller, "get_sdc_device", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = self
            .client
            .get_device(&args.device_uuid, &cancellation)
            .await
            .map(apply_oob_drift);
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_config_versions",
        description = "List archived configuration versions for one device, byte-budget paginated. SDC itself has no from/size parameters for this endpoint, so a device with a long archive comes back as a page plus a continuation_token rather than one unbounded (and possibly refused) response. Pass continuation_token back to fetch the next page, and an optional fields list to shrink each entry further."
    )]
    async fn list_sdc_config_versions(
        &self,
        Parameters(args): Parameters<ConfigVersionsListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_config_versions",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_config_versions", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = self
            .client
            .list_config_versions(&args.device_uuid, &cancellation)
            .await
            .and_then(|value| {
                let fields = (!args.fields.is_empty()).then_some(args.fields.as_slice());
                page_list(
                    &value,
                    "items",
                    fields,
                    args.continuation_token.as_deref(),
                    self.client.list_page_budget_bytes(),
                )
                .map_err(SdcError::from)
            });
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_device_config",
        description = "List one section (interfaces, subinterfaces, zones, routing_instances, idp_sensors) of a device's configuration as SDC models it, with bounded pagination. Use to reconcile SDC's view against the device."
    )]
    async fn list_sdc_device_config(
        &self,
        Parameters(args): Parameters<DeviceConfigListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_device_config",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_device_config", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_device_config(
                        &args.device_uuid,
                        args.section,
                        args.interface_name.as_deref(),
                        page,
                        &cancellation,
                    )
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_device_config_revision",
        description = "Get the configuration revision status SDC holds for one device."
    )]
    async fn get_sdc_device_config_revision(
        &self,
        Parameters(args): Parameters<DeviceArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_device_config_revision",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_device_config_revision", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_device_config_revision(&args.device_uuid, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_image_definitions",
        description = "List device software image definitions with bounded pagination."
    )]
    async fn list_sdc_image_definitions(
        &self,
        Parameters(args): Parameters<ListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_image_definitions",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_image_definitions", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_image_definitions(page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_image_job_status",
        description = "Get the status of one device-image stage or deploy job. Read-only; this server cannot start one."
    )]
    async fn get_sdc_image_job_status(
        &self,
        Parameters(args): Parameters<ImageJobArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_image_job_status",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_image_job_status", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_image_job_status(args.job, &args.job_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_mnha_sync_status",
        description = "Get the status of one MNHA cluster sync job. Read-only; this server cannot start a sync."
    )]
    async fn get_sdc_mnha_sync_status(
        &self,
        Parameters(args): Parameters<MnhaSyncArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_mnha_sync_status",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_mnha_sync_status", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_mnha_sync_status(&args.mnha_sync_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_rma_state",
        description = "Get the RMA state of one device by UUID, including missing license keys blocking reactivation."
    )]
    async fn get_sdc_rma_state(
        &self,
        Parameters(args): Parameters<RmaDeviceArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_rma_state",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_rma_state", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_rma_state(&args.device_id, &cancellation)
                .await
                .map(redact_rma_state),
        ))
    }

    #[tool(
        name = "get_sdc_rma_reactivation_status",
        description = "Get the status of one RMA reactivation job."
    )]
    async fn get_sdc_rma_reactivation_status(
        &self,
        Parameters(args): Parameters<RmaReactivationArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_rma_reactivation_status",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_rma_reactivation_status", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_rma_reactivation_status(&args.reactivation_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_firewall_policies",
        description = "List SDC firewall policies with bounded pagination."
    )]
    async fn list_sdc_firewall_policies(
        &self,
        Parameters(args): Parameters<ListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_firewall_policies",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_firewall_policies", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_firewall_policies(page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_firewall_policy",
        description = "Get one SDC firewall policy by UUID."
    )]
    async fn get_sdc_firewall_policy(
        &self,
        Parameters(args): Parameters<PolicyArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_firewall_policy",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_firewall_policy", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_firewall_policy(&args.policy_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_nat_policies",
        description = "List SDC NAT policies with bounded pagination."
    )]
    async fn list_sdc_nat_policies(
        &self,
        Parameters(args): Parameters<ListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_nat_policies",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_nat_policies", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self.client.list_nat_policies(page, &cancellation).await,
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_nat_policy",
        description = "Get one SDC NAT policy by ID."
    )]
    async fn get_sdc_nat_policy(
        &self,
        Parameters(args): Parameters<PolicyArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_nat_policy",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_nat_policy", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_nat_policy(&args.policy_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_firewall_rules",
        description = "List firewall policy rules with bounded pagination. Scope must be 'global' or 'zone'."
    )]
    async fn list_sdc_firewall_rules(
        &self,
        Parameters(args): Parameters<FirewallRulesListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_firewall_rules",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_firewall_rules", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_firewall_rules(&args.policy_uuid, &args.scope, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_firewall_rule",
        description = "Get one firewall policy rule by UUID. Scope must be 'global' or 'zone'. Pass group_uuid when the rule lives inside a rule group."
    )]
    async fn get_sdc_firewall_rule(
        &self,
        Parameters(args): Parameters<FirewallRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_firewall_rule",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_firewall_rule", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_firewall_rule_at(
                    &args.policy_uuid,
                    &args.scope,
                    args.group_uuid.as_deref(),
                    &args.rule_uuid,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_firewall_rule_groups",
        description = "List firewall policy rule groups with bounded pagination. Scope must be 'global' or 'zone'."
    )]
    async fn list_sdc_firewall_rule_groups(
        &self,
        Parameters(args): Parameters<FirewallRuleGroupsListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_firewall_rule_groups",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_firewall_rule_groups", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_firewall_rule_groups(&args.policy_uuid, &args.scope, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_firewall_hierarchy",
        description = "Get firewall policy rule hierarchy showing rule groups and ordering. Scope must be 'global' or 'zone'."
    )]
    async fn get_sdc_firewall_hierarchy(
        &self,
        Parameters(args): Parameters<FirewallHierarchyArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_firewall_hierarchy",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_firewall_hierarchy", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_firewall_hierarchy(&args.policy_uuid, &args.scope, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_nat_rules",
        description = "List NAT policy rules with bounded pagination."
    )]
    async fn list_sdc_nat_rules(
        &self,
        Parameters(args): Parameters<NatRulesListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_nat_rules",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_nat_rules", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_nat_rules(&args.policy_id, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_nat_rule",
        description = "Get one NAT policy rule by ID."
    )]
    async fn get_sdc_nat_rule(
        &self,
        Parameters(args): Parameters<NatRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_nat_rule",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_nat_rule", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_nat_rule(&args.policy_id, &args.rule_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_nat_rule_groups",
        description = "List NAT policy rule groups with bounded pagination."
    )]
    async fn list_sdc_nat_rule_groups(
        &self,
        Parameters(args): Parameters<NatRuleGroupsListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_nat_rule_groups",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_nat_rule_groups", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_nat_rule_groups(&args.policy_id, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_nat_hierarchy",
        description = "Get NAT policy rule hierarchy showing rule groups and ordering."
    )]
    async fn get_sdc_nat_hierarchy(
        &self,
        Parameters(args): Parameters<NatHierarchyArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_nat_hierarchy",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_nat_hierarchy", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_nat_hierarchy(&args.policy_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_nat_pools",
        description = "List SDC NAT pools with bounded pagination."
    )]
    async fn list_sdc_nat_pools(
        &self,
        Parameters(args): Parameters<ListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_nat_pools",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_nat_pools", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self.client.list_nat_pools(page, &cancellation).await,
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_device_groups",
        description = "List SDC device groups with bounded pagination. Optional `fields` applies the API's server-side projection; a group embeds its membership, so an unprojected list of large groups can exceed the response limit."
    )]
    async fn list_sdc_device_groups(
        &self,
        Parameters(args): Parameters<DeviceGroupListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_device_groups",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_device_groups", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_device_groups(page, &args.fields, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let fields = (!args.fields.is_empty()).then_some(args.fields.as_slice());
        let result =
            self.paginate_list(result, "items", fields, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_device_group",
        description = "Get one SDC device group by UUID, including its member devices. Note that SDC does not currently support deploying policy to a device group: the pinned API marks the DEVICE_GROUP target type as not supported, future support."
    )]
    async fn get_sdc_device_group(
        &self,
        Parameters(args): Parameters<DeviceGroupArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_device_group",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_device_group", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_device_group(&args.group_uuid, &cancellation)
                .await,
        ))
    }

    #[tool(name = "get_sdc_nat_pool", description = "Get one SDC NAT pool by ID.")]
    async fn get_sdc_nat_pool(
        &self,
        Parameters(args): Parameters<NatPoolArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_nat_pool",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_nat_pool", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.get_nat_pool(&args.pool_id, &cancellation).await,
        ))
    }

    #[tool(
        name = "list_sdc_ca_certificates",
        description = "List CA certificates across all devices with bounded pagination."
    )]
    async fn list_sdc_ca_certificates(
        &self,
        Parameters(args): Parameters<CertificateListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_ca_certificates",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_ca_certificates", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self
                .client
                .list_ca_certificates(page, &cancellation)
                .await
                .and_then(project_ca_certificates),
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_local_certificates",
        description = "List local certificates across all devices with bounded pagination."
    )]
    async fn list_sdc_local_certificates(
        &self,
        Parameters(args): Parameters<CertificateListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_local_certificates",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_local_certificates", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self
                .client
                .list_local_certificates(page, &cancellation)
                .await
                .and_then(project_local_certificates),
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_device_ca_certificates",
        description = "List CA certificates for one device with bounded pagination."
    )]
    async fn list_sdc_device_ca_certificates(
        &self,
        Parameters(args): Parameters<DeviceCertificateListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_device_ca_certificates",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_device_ca_certificates", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self
                .client
                .list_device_ca_certificates(&args.device_uuid, page, &cancellation)
                .await
                .and_then(project_ca_certificates),
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_device_local_certificates",
        description = "List local certificates for one device with bounded pagination."
    )]
    async fn list_sdc_device_local_certificates(
        &self,
        Parameters(args): Parameters<DeviceCertificateListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_device_local_certificates",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) =
            self.authorize(caller, "list_sdc_device_local_certificates", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self
                .client
                .list_device_local_certificates(&args.device_uuid, page, &cancellation)
                .await
                .and_then(project_local_certificates),
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_licenses",
        description = "List licenses for one device with bounded pagination."
    )]
    async fn list_sdc_licenses(
        &self,
        Parameters(args): Parameters<DeviceLicenseListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_licenses",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_licenses", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self
                .client
                .list_licenses(&args.device_uuid, page, &cancellation)
                .await
                .and_then(project_licenses),
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_license",
        description = "Get one license by device UUID and license UUID."
    )]
    async fn get_sdc_license(
        &self,
        Parameters(args): Parameters<LicenseArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(caller, "get_sdc_license", "read", vec![args.tenant.clone()]);
        if let Err(error) = self.authorize(caller, "get_sdc_license", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_license(&args.device_uuid, &args.license_uuid, &cancellation)
                .await
                .and_then(project_license),
        ))
    }

    #[tool(
        name = "prepare_sdc_firewall_write",
        description = "Plan one firewall policy create, update, or delete and create a digest-bound change set. This does not write."
    )]
    async fn prepare_sdc_firewall_write(
        &self,
        Parameters(args): Parameters<PrepareFirewallArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_firewall_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_firewall_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_firewall_write(
                    owner(caller),
                    args.action,
                    args.uuid,
                    args.body.unwrap_or(Value::Null),
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_firewall_write",
        description = "Apply only an independently approved SDC firewall policy write, refusing it if the target changed since it was planned."
    )]
    async fn apply_sdc_firewall_write(
        &self,
        Parameters(args): Parameters<ApplyFirewallArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_firewall_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_firewall_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_firewall_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_license_write",
        description = "Plan one license or certificate install/delete and create a digest-bound change set. This does not write."
    )]
    async fn prepare_sdc_license_write(
        &self,
        Parameters(args): Parameters<PrepareLicenseArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_license_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_license_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        // The projected view, not the raw result: `before` is captured from the
        // same endpoints the read tools serve, and returning it verbatim would
        // disclose through the write tools what the read tools drop (#55).
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_license_write(
                    owner(caller),
                    args.action,
                    args.device_uuid,
                    args.body,
                    &cancellation,
                )
                .await
                .and_then(|result| result.caller_view()),
        ))
    }

    #[tool(
        name = "apply_sdc_license_write",
        description = "Apply only an independently approved SDC license/certificate write."
    )]
    async fn apply_sdc_license_write(
        &self,
        Parameters(args): Parameters<ApplyLicenseArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_license_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_license_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_license_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await
                // Same reason as prepare: the plan carries the captured
                // before-state, and the caller sees it projected (#55).
                .and_then(|result| result.caller_view()),
        ))
    }

    #[tool(
        name = "prepare_sdc_device_inventory_sync",
        description = "Plan a device INVENTORY sync and create a digest-bound change set. SDC re-reads each device's inventory and updates its own model; no device is written. This does NOT reconcile configuration drift: device_config_state (OUT_OF_BAND_CHANGED) is left untouched. This does not run the sync."
    )]
    async fn prepare_sdc_device_inventory_sync(
        &self,
        Parameters(args): Parameters<PrepareDeviceInventorySyncArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_device_inventory_sync",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) =
            self.authorize(caller, "prepare_sdc_device_inventory_sync", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_device_sync(owner(caller), args.device_uuids, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_device_inventory_sync",
        description = "Run only an independently approved SDC device inventory sync. Reconciles inventory state, not configuration."
    )]
    async fn apply_sdc_device_inventory_sync(
        &self,
        Parameters(args): Parameters<ApplyDeviceInventorySyncArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_device_inventory_sync",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_device_inventory_sync", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_device_sync(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_firewall_policy_state",
        description = "Retrieve the operational state of a firewall policy by its UUID. Returns deployment state and optionally per-device states."
    )]
    async fn get_sdc_firewall_policy_state(
        &self,
        Parameters(args): Parameters<FirewallPolicyStateArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_firewall_policy_state",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_firewall_policy_state", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_firewall_policy_state(
                    &args.policy_uuid,
                    args.include_assigned_devices,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_firewall_global_settings",
        description = "Get the tenant's firewall global settings. Refused, not truncated, above the response size cap."
    )]
    async fn get_sdc_firewall_global_settings(
        &self,
        Parameters(args): Parameters<TenantArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_firewall_global_settings",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_firewall_global_settings", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_firewall_global_settings(&cancellation)
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_firewall_global_profile",
        description = "Get the tenant's firewall global profile. Refused, not truncated, above the response size cap."
    )]
    async fn get_sdc_firewall_global_profile(
        &self,
        Parameters(args): Parameters<TenantArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_firewall_global_profile",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_firewall_global_profile", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.get_firewall_global_profile(&cancellation).await,
        ))
    }

    #[tool(
        name = "get_sdc_content_security_settings",
        description = "Get the tenant's content-security settings. Refused, not truncated, above the response size cap."
    )]
    async fn get_sdc_content_security_settings(
        &self,
        Parameters(args): Parameters<TenantArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_content_security_settings",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) =
            self.authorize(caller, "get_sdc_content_security_settings", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_content_security_settings(&cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_device_global_settings",
        description = "List per-device firewall global settings with bounded pagination, optionally for one device."
    )]
    async fn list_sdc_device_global_settings(
        &self,
        Parameters(args): Parameters<DeviceGlobalSettingsListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_device_global_settings",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_device_global_settings", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_device_global_settings(args.device_id.as_deref(), page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_users_and_roles",
        description = "List tenant users and roles, metadata only: user_id, email, name, status, last_login, and role names; role UUID, name, capabilities, and whether it is predefined. SDC's IAM surface has no API-key concept and no created/created_by field on either resource, so neither is returned. Gated separately from a wildcard tool scope — a token must name this tool explicitly. Each sub-list is additionally byte-budget paginated; pass users_continuation_token and/or roles_continuation_token back to fetch the next sub-page."
    )]
    async fn list_users_and_roles(
        &self,
        Parameters(args): Parameters<UsersAndRolesListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_users_and_roles",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_users_and_roles", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let max_page_size = self.client.max_page_size();
        let pages = ListRequest::new(args.users_from, args.users_size, max_page_size)
            .and_then(|users_page| {
                ListRequest::new(args.roles_from, args.roles_size, max_page_size)
                    .map(|roles_page| (users_page, roles_page))
            })
            .map_err(SdcError::from);
        let result = match pages {
            Ok((users_page, roles_page)) => self
                .client
                .list_users_and_roles(users_page, roles_page, &cancellation)
                .await
                .and_then(project_users_and_roles),
            Err(error) => Err(error),
        };
        let budget_bytes = self.client.list_page_budget_bytes();
        let result = result.and_then(|value| {
            let Value::Object(mut outer) = value else {
                return Err(SdcError::InvalidJson);
            };
            let users_envelope = outer.remove("users").ok_or(SdcError::InvalidJson)?;
            let roles_envelope = outer.remove("roles").ok_or(SdcError::InvalidJson)?;
            let (users_page, roles_page) = page_paired_lists(
                &users_envelope,
                "users",
                args.users_continuation_token.as_deref(),
                &roles_envelope,
                "roles",
                args.roles_continuation_token.as_deref(),
                budget_bytes,
            )
            .map_err(SdcError::from)?;
            Ok(serde_json::json!({ "users": users_page, "roles": roles_page }))
        });
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_resources",
        description = "List one allowlisted SDC resource collection. The `resource` enum in this schema is the catalog of available families. Credential fields are redacted."
    )]
    async fn list_sdc_resources(
        &self,
        Parameters(args): Parameters<ResourceListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_resources",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_resources", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_resource(args.resource, page, &args.fields, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let fields = (!args.fields.is_empty()).then_some(args.fields.as_slice());
        let result =
            self.paginate_list(result, "items", fields, args.continuation_token.as_deref());
        Ok(finish_redacted_resource(audit, args.resource, result))
    }

    #[tool(
        name = "get_sdc_resource",
        description = "Get one object from an allowlisted SDC resource collection by UUID. The `resource` enum in this schema is the catalog of available families. Credential fields are redacted."
    )]
    async fn get_sdc_resource(
        &self,
        Parameters(args): Parameters<ResourceArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_resource",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_resource", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_resource(
            audit,
            args.resource,
            self.client
                .get_resource(args.resource, &args.uuid, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_ips_rules",
        description = "List the IPS rules of one IPS profile with bounded pagination."
    )]
    async fn list_sdc_ips_rules(
        &self,
        Parameters(args): Parameters<IpsRuleListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_ips_rules",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_ips_rules", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_ips_rules(&args.profile_uuid, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted_ips_references(audit, result))
    }

    #[tool(
        name = "get_sdc_ips_rule",
        description = "Get one IPS rule of one IPS profile."
    )]
    async fn get_sdc_ips_rule(
        &self,
        Parameters(args): Parameters<IpsRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_ips_rule",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_ips_rule", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_ips_references(
            audit,
            self.client
                .get_ips_rule(&args.profile_uuid, &args.rule_uuid, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_ips_exempt_rules",
        description = "List the exempt rules of one IPS profile with bounded pagination."
    )]
    async fn list_sdc_ips_exempt_rules(
        &self,
        Parameters(args): Parameters<IpsRuleListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_ips_exempt_rules",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_ips_exempt_rules", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_ips_exempt_rules(&args.profile_uuid, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted_ips_references(audit, result))
    }

    #[tool(
        name = "get_sdc_ips_exempt_rule",
        description = "Get one exempt rule of one IPS profile."
    )]
    async fn get_sdc_ips_exempt_rule(
        &self,
        Parameters(args): Parameters<IpsRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_ips_exempt_rule",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_ips_exempt_rule", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_ips_references(
            audit,
            self.client
                .get_ips_exempt_rule(&args.profile_uuid, &args.rule_uuid, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_ecf_rule_sets",
        description = "List the rule sets of one enhanced content-filtering profile with bounded pagination."
    )]
    async fn list_sdc_ecf_rule_sets(
        &self,
        Parameters(args): Parameters<EcfRuleSetListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_ecf_rule_sets",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_ecf_rule_sets", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_ecf_rule_sets(&args.profile_uuid, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_ecf_rules",
        description = "List the rules of one enhanced content-filtering rule set with bounded pagination."
    )]
    async fn list_sdc_ecf_rules(
        &self,
        Parameters(args): Parameters<EcfRuleListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_ecf_rules",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_ecf_rules", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => {
                self.client
                    .list_ecf_rules(&args.profile_uuid, &args.rule_set_uuid, page, &cancellation)
                    .await
            }
            Err(error) => Err(error),
        };
        let result = self.paginate_list(result, "items", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "list_sdc_ipsec_profiles",
        description = "List IPsec profiles with bounded pagination. This is a /api/v2/ endpoint. Pre-shared keys and rendered configuration bodies are redacted."
    )]
    async fn list_sdc_ipsec_profiles(
        &self,
        Parameters(args): Parameters<IpsecProfileListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_ipsec_profiles",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_ipsec_profiles", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self.client.list_ipsec_profiles(page, &cancellation).await,
            Err(error) => Err(error),
        };
        // `/api/v2/ipsec-profiles` keys its collection `profiles`, not `items`.
        let result =
            self.paginate_list(result, "profiles", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_ipsec_profile",
        description = "Get one IPsec profile by name. Profiles are addressed by profile_name, not UUID. Pre-shared keys and rendered configuration bodies are redacted."
    )]
    async fn get_sdc_ipsec_profile(
        &self,
        Parameters(args): Parameters<IpsecProfileArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_ipsec_profile",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_ipsec_profile", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .get_ipsec_profile(&args.profile_name, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "list_sdc_tunnels",
        description = "List tunnels with bounded pagination. Tunnels are read-only derived state."
    )]
    async fn list_sdc_tunnels(
        &self,
        Parameters(args): Parameters<TunnelListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "list_sdc_tunnels",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "list_sdc_tunnels", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self.client.list_tunnels(page, &cancellation).await,
            Err(error) => Err(error),
        };
        // `/api/v2/tunnels` keys its collection `tunnels`, not `items`.
        let result =
            self.paginate_list(result, "tunnels", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_tunnel",
        description = "Get one tunnel by ID. Tunnels are read-only derived state."
    )]
    async fn get_sdc_tunnel(
        &self,
        Parameters(args): Parameters<TunnelArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(caller, "get_sdc_tunnel", "read", vec![args.tenant.clone()]);
        if let Err(error) = self.authorize(caller, "get_sdc_tunnel", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.get_tunnel(&args.tunnel_id, &cancellation).await,
        ))
    }

    #[tool(
        name = "get_sdc_tunnel_count",
        description = "Get tunnel status count. Returns counts by status."
    )]
    async fn get_sdc_tunnel_count(
        &self,
        Parameters(args): Parameters<TenantArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_tunnel_count",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_tunnel_count", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.tunnel_count(&cancellation).await,
        ))
    }

    #[tool(
        name = "list_sdc_sites",
        description = "List sites with bounded pagination. Pre-shared keys and rendered site config are redacted."
    )]
    async fn list_sdc_sites(
        &self,
        Parameters(args): Parameters<ListArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(caller, "list_sdc_sites", "read", vec![args.tenant.clone()]);
        if let Err(error) = self.authorize(caller, "list_sdc_sites", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let result = ListRequest::new(args.from, args.size, self.client.max_page_size())
            .map_err(SdcError::from);
        let result = match result {
            Ok(page) => self.client.list_sites(page, &cancellation).await,
            Err(error) => Err(error),
        };
        // `/api/v2/sites` keys its collection `sites`, not `items`.
        let result = self.paginate_list(result, "sites", None, args.continuation_token.as_deref());
        Ok(finish_redacted(audit, result))
    }

    #[tool(
        name = "get_sdc_site",
        description = "Get one site by name. Pre-shared keys and rendered site config are redacted."
    )]
    async fn get_sdc_site(
        &self,
        Parameters(args): Parameters<SiteArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(caller, "get_sdc_site", "read", vec![args.tenant.clone()]);
        if let Err(error) = self.authorize(caller, "get_sdc_site", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.get_site(&args.site_name, &cancellation).await,
        ))
    }

    #[tool(
        name = "get_sdc_preview_status",
        description = "Read one SDC policy preview job status."
    )]
    async fn get_sdc_preview_status(
        &self,
        Parameters(args): Parameters<JobArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_preview_status",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_preview_status", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .preview_status(&args.job_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_deploy_status",
        description = "Read one SDC policy deploy job status."
    )]
    async fn get_sdc_deploy_status(
        &self,
        Parameters(args): Parameters<JobArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_deploy_status",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_deploy_status", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client.deploy_status(&args.job_id, &cancellation).await,
        ))
    }

    #[tool(
        name = "get_sdc_preview_device_result",
        description = "Read one per-device SDC preview result in CLI format. Credential fields in the diff are redacted."
    )]
    async fn get_sdc_preview_device_result(
        &self,
        Parameters(args): Parameters<JobDeviceArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_preview_device_result",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_preview_device_result", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.client
                .preview_device_result(&args.job_id, &args.device_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_deploy_device_result",
        description = "Read one per-device SDC deploy result in CLI format."
    )]
    async fn get_sdc_deploy_device_result(
        &self,
        Parameters(args): Parameters<JobDeviceArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_deploy_device_result",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_deploy_device_result", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.client
                .deploy_device_result(&args.job_id, &args.device_id, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_policy_deploy",
        description = "Preview SDC policy target changes and create a digest-bound change set. This does not deploy. A deploy has been observed committing a deletion its preview did not disclose (#66), so treat the preview as a lower bound on what will change, not a complete statement of it. Drift detection relies on SDC's device_config_state flag: an absent or unrecognized flag does not prove the device matches SDC, and a deploy can remove device-local configuration SDC does not model."
    )]
    async fn prepare_sdc_policy_deploy(
        &self,
        Parameters(args): Parameters<PrepareArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_policy_deploy",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_policy_deploy", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare(owner(caller), args.policies, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "approve_sdc_change_set",
        description = "Approve an exact SDC change-set digest as an independent human principal distinct from its owner."
    )]
    async fn approve_sdc_change_set(
        &self,
        Parameters(args): Parameters<ApproveArgs>,
        extensions: Extensions,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "approve_sdc_change_set",
            "approve",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "approve_sdc_change_set", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let approver_actor_type = approver_actor_type(caller);
        Ok(finish_redacted(
            audit,
            self.changes
                .approve(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    approver_actor_type,
                )
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_change_set",
        description = "Apply only an independently approved, preview-bound SDC policy deployment and wait for a terminal outcome."
    )]
    async fn apply_sdc_change_set(
        &self,
        Parameters(args): Parameters<ApplyArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_change_set",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_change_set", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_preview_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_object_write",
        description = "Plan one address, application, service, or scheduler write and create a digest-bound change set. This does not write. Show any `warnings` in the result to the approver."
    )]
    async fn prepare_sdc_object_write(
        &self,
        Parameters(args): Parameters<PrepareObjectArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_object_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_object_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_object_write(
                    owner(caller),
                    args.action,
                    args.resource,
                    args.uuid,
                    args.body.unwrap_or(Value::Null),
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_object_write",
        description = "Apply only an independently approved SDC object write, refusing it if the target changed since it was planned."
    )]
    async fn apply_sdc_object_write(
        &self,
        Parameters(args): Parameters<ApplyObjectArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_object_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_object_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_object_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_ips_write",
        description = "Plan one custom IPS signature, IPS profile, IPS rule, or IPS exempt rule create, update, or delete and create a digest-bound change set. This does not write. Signatures are added to a profile by creating a rule (family `rule`, with `profile_uuid`) that references them, and an exempt rule (family `exempt_rule`, with `profile_uuid`, no `then`) exempts the signatures it references from the profile's rules; the profile and every referenced signature must already exist. Predefined signatures (those with an import_id or activation_date from the signature bundle) are refused. Deleting a profile still referenced by a firewall rule or global setting, or a signature still referenced by an IPS or exempt rule, is refused with the referrers named. SDC IPS rules and exempt rules carry no zone or address match: scope comes from the firewall rule the profile is attached to. A completed write changes SDC only; nothing reaches a device until a policy using it is deployed."
    )]
    async fn prepare_sdc_ips_write(
        &self,
        Parameters(args): Parameters<PrepareIpsArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_ips_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_ips_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_ips(
            audit,
            self.changes
                .prepare_ips_write(
                    owner(caller),
                    args.action,
                    args.family,
                    args.profile_uuid,
                    args.uuid,
                    args.body.unwrap_or(Value::Null),
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_ips_rule_batch",
        description = "Plan 1-32 IPS rule and exempt-rule creates, updates, and deletes inside one IPS profile as a single digest-bound change set, approved once and applied with apply_sdc_ips_write. This does not write. Each write follows the same rules and guards as prepare_sdc_ips_write; the profile and every referenced signature must already exist, and no two writes may target the same rule. Signatures, profiles, and deletes that need a reference scan are not batched; use prepare_sdc_ips_write for those. Apply re-checks every target before sending anything, then sends the writes in order and stops at the first failure. SDC cannot undo earlier writes as a unit, so a later write's rejection leaves a failed operation, cleared with discard_sdc_operation once the remainder is handled, and `writes` gives each write's status. Together the writes may reference at most 256 distinct signatures. SDC IPS rules and exempt rules carry no zone or address match. A completed write changes SDC only; nothing reaches a device until a policy using it is deployed."
    )]
    async fn prepare_sdc_ips_rule_batch(
        &self,
        Parameters(args): Parameters<PrepareIpsRuleBatchArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_ips_rule_batch",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_ips_rule_batch", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_ips(
            audit,
            self.changes
                .prepare_ips_rule_batch(
                    owner(caller),
                    args.profile_uuid,
                    args.writes,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_ips_write",
        description = "Apply only an independently approved SDC IPS change set from prepare_sdc_ips_write or prepare_sdc_ips_rule_batch, refusing it if any target changed since it was planned. A batch is sent in order and stops at the first failure; `writes` reports each write's status. This changes SDC only; deploy a policy to reach devices."
    )]
    async fn apply_sdc_ips_write(
        &self,
        Parameters(args): Parameters<ApplyIpsArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_ips_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_ips_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted_ips(
            audit,
            self.changes
                .apply_ips_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_firewall_rule_write",
        description = "Plan one firewall policy rule create, update, or delete and create a digest-bound change set. This does not write. Show any `warnings` in the result to the approver."
    )]
    async fn prepare_sdc_firewall_rule_write(
        &self,
        Parameters(args): Parameters<PrepareFirewallRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_firewall_rule_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_firewall_rule_write", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_firewall_rule_write(
                    owner(caller),
                    args.action,
                    FirewallRuleLocation {
                        policy_uuid: args.policy_uuid,
                        scope: args.scope,
                        group_uuid: args.group_uuid,
                        rule_uuid: args.rule_uuid,
                    },
                    args.position,
                    args.body.unwrap_or(Value::Null),
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_firewall_rule_write",
        description = "Apply only an independently approved SDC firewall rule write, refusing it if the rule changed since it was planned."
    )]
    async fn apply_sdc_firewall_rule_write(
        &self,
        Parameters(args): Parameters<ApplyFirewallRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_firewall_rule_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_firewall_rule_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_firewall_rule_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_firewall_layout_write",
        description = "Plan moving firewall policy rules or creating a rule group and create a digest-bound change set. This does not write."
    )]
    async fn prepare_sdc_firewall_layout_write(
        &self,
        Parameters(args): Parameters<PrepareFirewallLayoutArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_firewall_layout_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) =
            self.authorize(caller, "prepare_sdc_firewall_layout_write", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let request = match args.into_request() {
            Ok(request) => request,
            Err(error) => return Ok(finish_redacted::<()>(audit, Err(error))),
        };
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_firewall_layout_write(owner(caller), request, &cancellation)
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_firewall_layout_write",
        description = "Apply only an independently approved SDC firewall rule ordering or rule-group write, refusing it if the scope's ordering changed since it was planned."
    )]
    async fn apply_sdc_firewall_layout_write(
        &self,
        Parameters(args): Parameters<ApplyFirewallRuleArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_firewall_layout_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_firewall_layout_write", &args.tenant)
        {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_firewall_layout_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "prepare_sdc_nat_write",
        description = "Plan one NAT policy, rule, or rule-group write and create a digest-bound change set. This does not write. Show any `warnings` in the result to the approver."
    )]
    async fn prepare_sdc_nat_write(
        &self,
        Parameters(args): Parameters<PrepareNatArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "prepare_sdc_nat_write",
            "prepare",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "prepare_sdc_nat_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted_approval(
            audit,
            self.changes
                .prepare_nat_write(
                    owner(caller),
                    args.action,
                    args.policy_id,
                    args.rule_id,
                    args.group_id,
                    args.body.unwrap_or(Value::Null),
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "apply_sdc_nat_write",
        description = "Apply only an independently approved SDC NAT write, refusing it if the target changed since it was planned."
    )]
    async fn apply_sdc_nat_write(
        &self,
        Parameters(args): Parameters<ApplyNatArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "apply_sdc_nat_write",
            "apply",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "apply_sdc_nat_write", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let attribution = attribution(caller, args.change_ref);
        Ok(finish_redacted(
            audit,
            self.changes
                .apply_nat_write(
                    args.change_set_id,
                    owner(caller),
                    args.expected_digest,
                    args.expected_plan_digest,
                    &attribution,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_change_set",
        description = "Return the current shared lifecycle state for one SDC change set."
    )]
    async fn get_sdc_change_set(
        &self,
        Parameters(args): Parameters<ChangeSetArgs>,
        extensions: Extensions,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_change_set",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_change_set", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.changes.status(args.change_set_id).await,
        ))
    }

    #[tool(
        name = "cancel_sdc_change_set",
        description = "Withdraw one SDC change set that has not been applied, including an approved one, so it can no longer be approved or applied. Only its owner or approver may cancel it."
    )]
    async fn cancel_sdc_change_set(
        &self,
        Parameters(args): Parameters<ChangeSetArgs>,
        extensions: Extensions,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "cancel_sdc_change_set",
            "cancel",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "cancel_sdc_change_set", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.changes.cancel(args.change_set_id, owner(caller)).await,
        ))
    }

    #[tool(
        name = "discard_sdc_operation",
        description = "Discard one terminal-but-unreconciled SDC operation so applies are unblocked. A failed deploy otherwise refuses every later apply on the tenant. Requires the operation's expected fingerprint, and only its owner may discard it. The operation remains visible in change-set state."
    )]
    async fn discard_sdc_operation(
        &self,
        Parameters(args): Parameters<DiscardOperationArgs>,
        extensions: Extensions,
        cancellation: CancellationToken,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "discard_sdc_operation",
            "discard",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "discard_sdc_operation", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        Ok(finish_redacted(
            audit,
            self.changes
                .discard(
                    args.operation_id,
                    owner(caller),
                    args.expected_fingerprint,
                    &cancellation,
                )
                .await,
        ))
    }

    #[tool(
        name = "get_sdc_change_set_details",
        description = "Retrieve the prepared change from a change set, including preview_digest. \
                       Use this to recover the preview digest when the original PrepareResult was \
                       not persisted after prepare_sdc_policy_deploy."
    )]
    async fn get_sdc_change_set_details(
        &self,
        Parameters(args): Parameters<ChangeSetArgs>,
        extensions: Extensions,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let caller = caller_from_extensions::<NoGrant>(&extensions);
        let mut audit = audit_scope(
            caller,
            "get_sdc_change_set_details",
            "read",
            vec![args.tenant.clone()],
        );
        if let Err(error) = self.authorize(caller, "get_sdc_change_set_details", &args.tenant) {
            audit.deny("scope");
            return Ok(tool_error(error));
        }
        let prepared = self.changes.prepared_change(args.change_set_id).await;
        // An approver reviews an IPS write here, so its patterns must read
        // exactly as they will be sent (#266). Every other kind is unchanged.
        if is_ips_write(&prepared) {
            Ok(finish_redacted_ips(audit, prepared))
        } else {
            Ok(finish_redacted_approval(audit, prepared))
        }
    }
}

fn is_ips_write(prepared: &Result<Value, SdcError>) -> bool {
    matches!(
        prepared,
        Ok(value) if matches!(
            value.get("operation").and_then(Value::as_str),
            Some("ips_write" | "ips_write_batch")
        )
    )
}

/// Wrap a filtered tool list in the result shape a 2026-07-28 client accepts.
///
/// `ListToolsResult::with_all_items` leaves `ttl_ms` and `cache_scope` unset and
/// both are omitted on the wire; a client on that protocol validates the result
/// and rejects it, which surfaces as "tools fetch failed" against a server that
/// is healthy and answering in milliseconds. Servers that do not override
/// `list_tools` get these from rmcp's generated handler — this one filters by
/// scope, so it supplies them itself.
///
/// Gated on the negotiated version exactly as rmcp does: the fields belong to
/// 2026-07-28 and later, and a strict legacy client rejects what it did not
/// negotiate.
///
/// `private` where rmcp's unfiltered list says `public`, because this list is
/// per token: a cache keyed only on the URL must not serve one caller's
/// permitted surface to another.
fn listed_tools(tools: Vec<rmcp::model::Tool>, cache_hints: bool) -> ListToolsResult {
    let listed = ListToolsResult::with_all_items(tools);
    if cache_hints {
        listed
            .with_ttl_ms(0)
            .with_cache_scope(rmcp::model::CacheScope::Private)
    } else {
        listed
    }
}

#[tool_handler(router = self.tool_router)]

impl ServerHandler for SdcHandler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("rustsdcmcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Security Director Cloud MCP server. Start with get_sdc_tenant_scope, \
                 use bounded read tools for discovery, and use prepare/approve/apply \
                 for policy deployment. There is no direct deploy tool.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        // `with_all_items` leaves `ttl_ms` and `cache_scope` unset, and both
        // are omitted on the wire. A 2026-07-28 client validates the tools/list
        // result and rejects one without them — reported as "tools fetch
        // failed" against a server that is otherwise healthy and fast. Servers
        // that do not override `list_tools` get these from rmcp's generated
        // handler; this one filters by scope, so it supplies them itself.
        //
        // `private`: the list is per token, so a cache keyed only on the URL
        // must not serve one caller's surface to another.
        let cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(listed_tools(
            filter_tools_for_scope(
                mecmcp_server::filter_tools_for_mode(
                    self.tool_router.list_all(),
                    self.compact_tools,
                ),
                caller_from_extensions::<NoGrant>(&context.extensions),
                &wildcard_exclusions(),
            ),
            cache_hints,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mecmcp_auth::{ActorType, ScopeSet};
    use std::collections::BTreeSet;

    #[test]
    fn firewall_rule_args_group_uuid_is_optional() {
        let parsed: FirewallRuleArgs = serde_json::from_value(serde_json::json!({
            "tenant": "t", "policy_uuid": "p", "scope": "global", "rule_uuid": "r"
        }))
        .expect("group_uuid must stay optional");
        assert_eq!(parsed.group_uuid, None);
        let parsed: FirewallRuleArgs = serde_json::from_value(serde_json::json!({
            "tenant": "t", "policy_uuid": "p", "scope": "global",
            "group_uuid": "g", "rule_uuid": "r"
        }))
        .expect("group_uuid accepted");
        assert_eq!(parsed.group_uuid.as_deref(), Some("g"));
        let schema = serde_json::to_value(schemars::schema_for!(FirewallRuleArgs)).expect("schema");
        assert!(schema["properties"]["group_uuid"].is_object());
        let required = schema["required"].as_array().expect("required list");
        assert!(!required.iter().any(|name| name == "group_uuid"));
    }

    #[test]
    fn known_tools_matches_the_registered_router_exactly() {
        // `KNOWN_TOOLS` is what `token_cmd` validates minted token scopes against.
        // If it drifts from the router, a real tool becomes unmintable and a
        // deleted one stays mintable, both without any other test failing.
        let registered = SdcHandler::sdc_tool_router()
            .list_all()
            .iter()
            .map(|tool| tool.name.to_string())
            .collect::<BTreeSet<_>>();
        let known = KNOWN_TOOLS
            .iter()
            .map(|tool| (*tool).to_owned())
            .collect::<BTreeSet<_>>();
        assert_eq!(registered, known);
    }

    /// Compact mode lists exactly the registered `COMPACT_TOOLS`; full lists
    /// the whole router.
    #[test]
    fn tool_mode_compact_lists_only_registered_compact_tools() {
        let registered = SdcHandler::sdc_tool_router().list_all();
        let listed = |compact: Option<&'static [&'static str]>| {
            let mut names = mecmcp_server::filter_tools_for_mode(registered.clone(), compact)
                .iter()
                .map(|tool| tool.name.to_string())
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        assert_eq!(listed(None).len(), registered.len());

        let mut expected = COMPACT_TOOLS
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(listed(Some(COMPACT_TOOLS)), expected);
    }

    #[test]
    fn every_write_tool_is_a_registered_tool() {
        let known = KNOWN_TOOLS.iter().copied().collect::<BTreeSet<_>>();
        for tool in WRITE_TOOLS {
            assert!(known.contains(tool), "{tool} is not a registered tool");
        }
    }

    /// `finish_redacted` must work for handlers whose client call returns a
    /// typed struct, not just `serde_json::Value`: IPS/ECF handlers were
    /// exempted from redaction precisely because their result types weren't
    /// `Value`. Proves a non-`Value` `Serialize` result carrying a `community`
    /// field comes out scrubbed.
    #[test]
    fn finish_redacted_scrubs_non_value_serializable_results() {
        #[derive(Serialize)]
        struct IpsRuleLike {
            uuid: String,
            community: String,
        }

        let audit = AuditScope::new(Attribution::stdio(), "get_sdc_ips_rule", "read", vec![]);
        let result: Result<IpsRuleLike, SdcError> = Ok(IpsRuleLike {
            uuid: "r1".to_owned(),
            community: "public-secret".to_owned(),
        });
        let call_result = finish_redacted(audit, result);
        let serialized = serde_json::to_string(&call_result).expect("CallToolResult serializes");
        assert!(!serialized.contains("public-secret"));
        assert!(serialized.contains("REDACTED"));
    }

    /// IPS write results and IPS change-set details keep detection patterns
    /// verbatim; plain `finish_redacted` would mangle them (#266).
    #[test]
    fn ips_results_keep_patterns_while_other_results_do_not() {
        let value = serde_json::json!({
            "operation": "ips_write",
            "request": {
                "name": "CUSTOM-CLEARTEXT-LOGIN",
                "pattern_sets": [{ "pattern_members": [{ "pattern": ".*password=.*" }] }]
            },
            "api_key": "real-secret-value"
        });
        assert!(is_ips_write(&Ok(value.clone())));
        assert!(is_ips_write(&Ok(serde_json::json!({
            "operation": "ips_write_batch",
            "writes": [value.clone(), value.clone()]
        }))));
        assert!(!is_ips_write(&Ok(
            serde_json::json!({"operation": "object_write"})
        )));
        assert!(!is_ips_write(&Err(SdcError::InvalidJson)));

        let audit = AuditScope::new(
            Attribution::stdio(),
            "get_sdc_change_set_details",
            "read",
            vec![],
        );
        let kept = serde_json::to_string(&finish_redacted_ips(audit, Ok(value.clone())))
            .expect("serializes");
        assert!(kept.contains(r".*password=.*"), "{kept}");
        assert!(!kept.contains("real-secret-value"), "{kept}");

        let audit = AuditScope::new(Attribution::stdio(), "get_sdc_resource", "read", vec![]);
        let plain = serde_json::to_string(&finish_redacted(audit, Ok(value))).expect("serializes");
        assert!(
            !plain.contains(r".*password=.*"),
            "read tools keep the generic scan"
        );
    }

    /// IPS signature reads keep signature names; every other resource family
    /// keeps the generic scan over `name` (#277).
    #[test]
    fn ips_signature_reads_keep_names_while_other_families_do_not() {
        let name = "SNMP:COMMUNITY:LONG-STRING";
        let page = serde_json::json!({
            "items": [{ "name": name, "api_key": "real-secret-value" }]
        });
        let render = |resource: ResourceKind, value: Value| {
            let audit = AuditScope::new(Attribution::stdio(), "list_sdc_resources", "read", vec![]);
            serde_json::to_string(&finish_redacted_resource(audit, resource, Ok(value)))
                .expect("serializes")
        };

        let kept = render(ResourceKind::IpsSignatures, page.clone());
        assert!(kept.contains(name), "{kept}");
        assert!(!kept.contains("real-secret-value"), "{kept}");

        let plain = render(ResourceKind::IpsProfiles, page);
        assert!(!plain.contains(name), "{plain}");

        let rule = serde_json::json!({ "ips_signature": [{ "uuid": "u", "name": name }] });
        let audit = AuditScope::new(Attribution::stdio(), "get_sdc_ips_rule", "read", vec![]);
        let kept = serde_json::to_string(&finish_redacted_ips_references(audit, Ok(rule)))
            .expect("serializes");
        assert!(kept.contains(name), "{kept}");
    }

    /// Fails closed: a value that cannot serialize to JSON must not fall back
    /// to passing the original, unredacted value through.
    #[test]
    fn finish_redacted_fails_closed_on_serialize_error() {
        struct Unserializable;
        impl Serialize for Unserializable {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("boom"))
            }
        }

        let audit = AuditScope::new(Attribution::stdio(), "get_sdc_ips_rule", "read", vec![]);
        let result: Result<Unserializable, SdcError> = Ok(Unserializable);
        let call_result = finish_redacted(audit, result);
        assert_eq!(call_result.is_error, Some(true));
    }

    /// The audit record of a failed call carries the same redacted error text
    /// the caller sees, not the raw upstream message.
    #[test]
    fn finish_redacts_the_error_text_it_records() {
        let log = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let writer = Arc::clone(&log);
        // Process-wide, because a thread-scoped subscriber loses events when a
        // parallel test registers the audit callsite first.
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || LogWriter(Arc::clone(&writer)))
            .try_init()
            .expect("the only global subscriber in this test binary");
        let audit = AuditScope::new(Attribution::stdio(), "list_sdc_devices", "read", vec![]);
        finish::<()>(
            audit,
            Err(SdcError::Api {
                status: 400,
                code: "audit_probe".to_owned(),
                message: "rejected password hunter2-secret".to_owned(),
            }),
        );
        let text = String::from_utf8(log.lock().expect("log").clone()).expect("utf-8");
        let record = text
            .lines()
            .find(|line| line.contains("audit_probe"))
            .expect("audit record");
        assert!(!record.contains("hunter2-secret"), "{record}");
    }

    struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// `finish` must not re-run the shared denylist scan over a value
    /// `redact_secrets` already processed: the paging cursor has to survive
    /// (MEC-440 B1) while a real secret is still redacted.
    #[test]
    fn finish_redacted_keeps_paging_cursor_and_redacts_secret() {
        let audit = AuditScope::new(Attribution::stdio(), "list_sdc_devices", "read", vec![]);
        let result: Result<serde_json::Value, SdcError> = Ok(serde_json::json!({
            "continuation_token": "cursor-abc123",
            "items": [{"uuid": "d1", "password": "hunter2-secret"}],
        }));
        let serialized = serde_json::to_string(&finish_redacted(audit, result))
            .expect("CallToolResult serializes");
        assert!(serialized.contains("cursor-abc123"), "{serialized}");
        assert!(!serialized.contains("hunter2-secret"), "{serialized}");
    }

    /// F4 (MEC-1995 review of #216): the list path has its own envelope
    /// walk (`apply_oob_drift_to_list`), separate from the single-device
    /// path. Only the single-device fn had test coverage; a regression here
    /// (wrong envelope key, wrong item replacement) would silently drop the
    /// block from every `list_sdc_devices` response without failing any
    /// other test.
    #[test]
    fn apply_oob_drift_to_list_annotates_every_item_with_mixed_states() {
        let listed = serde_json::json!({
            "items": [
                {"uuid": "d1", "device_config_state": "OUT_OF_BAND_CHANGED"},
                {"uuid": "d2"},
                {"uuid": "d3", "device_config_state": "SOMETHING_ELSE"},
            ],
            "count": 3,
        });

        let out = SdcHandler::apply_oob_drift_to_list(listed);

        let items = out["items"].as_array().expect("items array");
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["oob_drift"]["state"], "out_of_band_changed");
        assert_eq!(items[1]["oob_drift"]["state"], "not_reported");
        assert_eq!(items[2]["oob_drift"]["state"], "unknown");
        // The envelope's own fields are untouched.
        assert_eq!(out["count"], 3);
    }

    /// An envelope with no `items` array (or a non-array `items`) must be
    /// returned unchanged rather than panicking.
    #[test]
    fn apply_oob_drift_to_list_tolerates_a_missing_items_array() {
        let empty = serde_json::json!({});
        assert_eq!(SdcHandler::apply_oob_drift_to_list(empty.clone()), empty);

        let not_an_array = serde_json::json!({"items": "unexpected"});
        assert_eq!(
            SdcHandler::apply_oob_drift_to_list(not_an_array.clone()),
            not_an_array
        );
    }

    fn caller(targets: ScopeSet, tools: ScopeSet) -> CallerCtx<NoGrant> {
        CallerCtx {
            token_name: "alice".to_owned(),
            client_name: None,
            model_id: None,
            session_id: None,
            devices: targets,
            tools,
            grant: None,
            provider: None,
            provider_tier: None,
            on_behalf_of: None,
            actor_type: ActorType::Human,
            oidc_subject: None,
            verified_approver: None,
            verified_proposer: None,
            oauth: None,
            token_created_at: None,
            token_expires_at: None,
            request_id: uuid::Uuid::new_v4(),
        }
    }

    #[test]
    fn unauthenticated_paths_are_read_only() {
        assert!(authorize_request(None, "get_sdc_tenant_scope", "tenant-a", "tenant-a").is_ok());
        assert!(
            authorize_request(None, "prepare_sdc_policy_deploy", "tenant-a", "tenant-a").is_err()
        );
        assert!(authorize_request(None, "approve_sdc_change_set", "tenant-a", "tenant-a").is_err());
    }

    #[test]
    fn authenticated_calls_require_exact_tool_and_tenant_scopes() {
        let scoped = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(vec!["prepare_sdc_policy_deploy".to_owned()]),
        );
        assert!(
            authorize_request(
                Some(&scoped),
                "prepare_sdc_policy_deploy",
                "tenant-a",
                "tenant-a"
            )
            .is_ok()
        );
        assert!(
            authorize_request(
                Some(&scoped),
                "prepare_sdc_policy_deploy",
                "tenant-b",
                "tenant-a"
            )
            .is_err()
        );
        assert!(
            authorize_request(
                Some(&scoped),
                "apply_sdc_change_set",
                "tenant-a",
                "tenant-a"
            )
            .is_err()
        );
    }

    /// `list_users_and_roles` must not be silently reachable by a token that
    /// pre-dates it. A wildcard tool scope is the common shape for read-only
    /// automation, and CLAUDE.md's IAM decision requires that a wildcard
    /// grant not extend to this tool without an explicit, named change to the
    /// token's scope.
    #[test]
    fn a_wildcard_tool_scope_does_not_reach_list_users_and_roles() {
        let wildcard = caller(ScopeSet::Wildcard, ScopeSet::Wildcard);
        assert!(
            authorize_request(
                Some(&wildcard),
                "list_users_and_roles",
                "tenant-a",
                "tenant-a"
            )
            .is_err(),
            "a wildcard tool scope must not silently reach a scoped-read tool"
        );

        let named = caller(
            ScopeSet::Wildcard,
            ScopeSet::Allowlist(vec!["list_users_and_roles".to_owned()]),
        );
        assert!(
            authorize_request(Some(&named), "list_users_and_roles", "tenant-a", "tenant-a").is_ok(),
            "an explicit allowlist entry must still reach the tool"
        );

        assert!(
            authorize_request(None, "list_users_and_roles", "tenant-a", "tenant-a").is_ok(),
            "stdio has no bearer token to scope, so it stays authorized like any other read"
        );
    }

    /// IPS writes are their own grant (#266). A token minted for object writes
    /// before IPS existed must not gain IPS authoring, a wildcard tool scope
    /// must not reach it, and stdio must not reach it at all.
    #[test]
    fn ips_writes_need_their_own_named_grant() {
        let ips_tools = [
            "prepare_sdc_ips_write",
            "prepare_sdc_ips_rule_batch",
            "apply_sdc_ips_write",
        ];

        let object_only = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(vec![
                "prepare_sdc_object_write".to_owned(),
                "apply_sdc_object_write".to_owned(),
            ]),
        );
        let wildcard = caller(ScopeSet::Wildcard, ScopeSet::Wildcard);
        for tool in ips_tools {
            assert!(
                authorize_request(Some(&object_only), tool, "tenant-a", "tenant-a").is_err(),
                "an object-write grant must not reach {tool}"
            );
            assert!(
                authorize_request(Some(&wildcard), tool, "tenant-a", "tenant-a").is_err(),
                "a wildcard tool scope must not reach {tool}"
            );
            assert!(
                authorize_request(None, tool, "tenant-a", "tenant-a").is_err(),
                "stdio must not reach {tool}"
            );
        }

        let named = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(ips_tools.iter().map(|tool| (*tool).to_owned()).collect()),
        );
        for tool in ips_tools {
            assert!(authorize_request(Some(&named), tool, "tenant-a", "tenant-a").is_ok());
            assert!(
                authorize_request(Some(&named), tool, "tenant-b", "tenant-a").is_err(),
                "{tool} must still be tenant-scoped"
            );
        }
        // And the IPS grant does not reach object writes in the other direction.
        assert!(
            authorize_request(
                Some(&named),
                "prepare_sdc_object_write",
                "tenant-a",
                "tenant-a"
            )
            .is_err()
        );
    }

    #[test]
    fn prepare_ips_rule_batch_args_take_only_rule_families() {
        let ok: PrepareIpsRuleBatchArgs = serde_json::from_value(serde_json::json!({
            "tenant": "production",
            "profile_uuid": "p-1",
            "writes": [
                {"action": "create", "family": "rule",
                 "body": {"name": "R", "ips_signature": [{"uuid": "s-1"}], "then": {"action": "no-action"}}},
                {"action": "update", "family": "exempt_rule", "uuid": "x-1",
                 "body": {"name": "E", "ips_signature": [{"uuid": "s-1"}]}},
                {"action": "delete", "family": "rule", "uuid": "r-9"}
            ]
        }))
        .expect("mixed batch");
        assert_eq!(ok.writes.len(), 3);
        assert_eq!(ok.writes[2].action, IpsWriteAction::Delete);
        assert!(ok.writes[2].body.is_none());

        for bad in [
            // Signatures and profiles are not batched.
            serde_json::json!({"tenant": "t", "profile_uuid": "p", "writes": [
                {"action": "create", "family": "signature", "body": {"name": "S"}}]}),
            serde_json::json!({"tenant": "t", "profile_uuid": "p", "writes": [
                {"action": "delete", "family": "profile", "uuid": "p"}]}),
            // The profile is given once, never per write.
            serde_json::json!({"tenant": "t", "profile_uuid": "p", "writes": [
                {"action": "delete", "family": "rule", "uuid": "r", "profile_uuid": "q"}]}),
            serde_json::json!({"tenant": "t", "writes": [
                {"action": "delete", "family": "rule", "uuid": "r"}]}),
        ] {
            assert!(
                serde_json::from_value::<PrepareIpsRuleBatchArgs>(bad.clone()).is_err(),
                "{bad} was accepted"
            );
        }
    }

    #[test]
    fn prepare_ips_args_require_a_body_and_reject_unknown_fields() {
        let ok: PrepareIpsArgs = serde_json::from_value(serde_json::json!({
            "tenant": "production",
            "action": "create",
            "family": "signature",
            "body": {"name": "CUSTOM-X"}
        }))
        .expect("minimal create");
        assert_eq!(ok.family, IpsWriteFamily::Signature);
        assert!(ok.uuid.is_none());
        assert!(ok.profile_uuid.is_none());

        let rule: PrepareIpsArgs = serde_json::from_value(serde_json::json!({
            "tenant": "production",
            "action": "create",
            "family": "rule",
            "profile_uuid": "p-1",
            "body": {"name": "R", "ips_signature": [{"uuid": "s-1"}], "then": {"action": "no-action"}}
        }))
        .expect("rule create");
        assert_eq!(rule.family, IpsWriteFamily::Rule);
        assert_eq!(rule.profile_uuid.as_deref(), Some("p-1"));

        let exempt: PrepareIpsArgs = serde_json::from_value(serde_json::json!({
            "tenant": "production",
            "action": "create",
            "family": "exempt_rule",
            "profile_uuid": "p-1",
            "body": {"name": "E", "ips_signature": [{"uuid": "s-1"}]}
        }))
        .expect("exempt rule create");
        assert_eq!(exempt.family, IpsWriteFamily::ExemptRule);

        // Delete carries no body; whether a body is required is enforced at
        // prepare, per action, not by the argument schema.
        let delete: PrepareIpsArgs = serde_json::from_value(serde_json::json!({
            "tenant": "production",
            "action": "delete",
            "family": "profile",
            "uuid": "p-1"
        }))
        .expect("profile delete");
        assert_eq!(delete.action, IpsWriteAction::Delete);
        assert!(delete.body.is_none());

        for bad in [
            serde_json::json!({"tenant": "production", "action": "remove", "family": "signature", "uuid": "s-1"}),
            serde_json::json!({"tenant": "production", "action": "create", "family": "address", "body": {"name": "X"}}),
            serde_json::json!({"tenant": "production", "action": "create", "family": "profile", "body": {"name": "X"}, "resource": "addresses"}),
        ] {
            assert!(
                serde_json::from_value::<PrepareIpsArgs>(bad.clone()).is_err(),
                "{bad} was accepted"
            );
        }
    }

    /// `approve_sdc_change_set` calls `approver_actor_type()` — not
    /// `attribution()` directly — to get the value it hands mecmcp's
    /// human-approver check. Testing `approver_actor_type()` itself, rather
    /// than the `attribution()` helper it happens to be built on, means a
    /// future edit that changes what the handler passes (say, defaulting to
    /// `Human` instead of calling through) fails this test even though
    /// `attribution()` is untouched.
    #[test]
    fn approver_actor_type_is_taken_from_the_caller_not_defaulted_to_human() {
        let human = caller(ScopeSet::Wildcard, ScopeSet::Wildcard);
        assert_eq!(
            approver_actor_type(Some(&human)),
            mecmcp_audit::ActorType::Human
        );

        let mut agent = caller(ScopeSet::Wildcard, ScopeSet::Wildcard);
        agent.actor_type = ActorType::Agent;
        assert_eq!(
            approver_actor_type(Some(&agent)),
            mecmcp_audit::ActorType::Agent,
            "an agent-minted token must not be attributed as human"
        );

        assert_eq!(
            approver_actor_type(None),
            mecmcp_audit::ActorType::Unknown,
            "a stdio caller with no context must not be attributed as human"
        );
    }

    #[test]
    fn firewall_write_authorization_sabotage() {
        // Prove that firewall write tools enforce scope checks.
        // Without these checks, a token scoped for one tenant could
        // write to another tenant's policies.

        // Token scoped for firewall writes on tenant-a
        let scoped_firewall = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(vec![
                "prepare_sdc_firewall_write".to_owned(),
                "apply_sdc_firewall_write".to_owned(),
            ]),
        );

        // Allowed: tenant-a with firewall write tools
        assert!(
            authorize_request(
                Some(&scoped_firewall),
                "prepare_sdc_firewall_write",
                "tenant-a",
                "tenant-a"
            )
            .is_ok()
        );
        assert!(
            authorize_request(
                Some(&scoped_firewall),
                "apply_sdc_firewall_write",
                "tenant-a",
                "tenant-a"
            )
            .is_ok()
        );

        // Blocked: wrong tenant
        assert!(
            authorize_request(
                Some(&scoped_firewall),
                "prepare_sdc_firewall_write",
                "tenant-b",
                "tenant-a"
            )
            .is_err()
        );
        assert!(
            authorize_request(
                Some(&scoped_firewall),
                "apply_sdc_firewall_write",
                "tenant-b",
                "tenant-a"
            )
            .is_err()
        );

        // Token scoped for object writes only
        let scoped_object = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(vec![
                "prepare_sdc_object_write".to_owned(),
                "apply_sdc_object_write".to_owned(),
            ]),
        );

        // Blocked: wrong tool
        assert!(
            authorize_request(
                Some(&scoped_object),
                "prepare_sdc_firewall_write",
                "tenant-a",
                "tenant-a"
            )
            .is_err()
        );
        assert!(
            authorize_request(
                Some(&scoped_object),
                "apply_sdc_firewall_write",
                "tenant-a",
                "tenant-a"
            )
            .is_err()
        );

        // Unauthenticated: blocked for write tools
        assert!(
            authorize_request(None, "prepare_sdc_firewall_write", "tenant-a", "tenant-a").is_err()
        );
        assert!(
            authorize_request(None, "apply_sdc_firewall_write", "tenant-a", "tenant-a").is_err()
        );

        // Read tool accessible without auth
        assert!(
            authorize_request(
                None,
                "get_sdc_firewall_policy_state",
                "tenant-a",
                "tenant-a"
            )
            .is_ok()
        );
    }

    #[test]
    fn firewall_rule_write_tools_require_authentication_and_scope() {
        for tool in [
            "prepare_sdc_firewall_rule_write",
            "apply_sdc_firewall_rule_write",
            "prepare_sdc_firewall_layout_write",
            "apply_sdc_firewall_layout_write",
        ] {
            assert!(
                authorize_request(None, tool, "tenant-a", "tenant-a").is_err(),
                "{tool} must require authentication"
            );
            let wildcard = caller(ScopeSet::Wildcard, ScopeSet::Wildcard);
            assert!(
                authorize_request(Some(&wildcard), tool, "tenant-a", "tenant-a").is_err(),
                "a wildcard tool scope must not reach {tool}"
            );
            let named = caller(
                ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
                ScopeSet::Allowlist(vec![tool.to_owned()]),
            );
            assert!(authorize_request(Some(&named), tool, "tenant-a", "tenant-a").is_ok());
            assert!(
                authorize_request(Some(&named), tool, "tenant-b", "tenant-a").is_err(),
                "{tool} must stay inside the token's tenant"
            );
        }
    }

    #[test]
    fn layout_args_refuse_arguments_the_action_does_not_take() {
        use serde_json::json;
        let args = |value: Value| -> PrepareFirewallLayoutArgs {
            serde_json::from_value(value).expect("deserializes")
        };
        let base = |extra: Value| {
            let mut v = json!({"tenant": "t", "policy_uuid": "p", "scope": "zone"});
            v.as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            v
        };
        let ok_move = base(json!({"action": "move_rules", "rule_uuids": ["a"], "position": 0}));
        assert!(args(ok_move).into_request().is_ok());
        for bad in [
            json!({"action": "move_rules", "position": 0}),
            json!({"action": "move_rules", "rule_uuids": ["a"]}),
            json!({"action": "move_rules", "rule_uuids": ["a"], "position": 0, "name": "g"}),
            json!({"action": "create_group"}),
            json!({"action": "create_group", "name": "g", "rule_uuids": ["a"]}),
            json!({"action": "create_group", "name": "g", "target_group_uuid": "x"}),
        ] {
            assert!(args(base(bad.clone())).into_request().is_err(), "{bad}");
        }
        assert!(
            args(base(json!({"action": "create_group", "name": "g"})))
                .into_request()
                .is_ok()
        );
        assert!(
            serde_json::from_value::<PrepareFirewallLayoutArgs>(base(
                json!({"action": "move_rules", "bogus": 1})
            ))
            .is_err(),
            "unknown fields are rejected"
        );
    }

    #[test]
    fn nat_write_tools_require_authentication() {
        // Unauthenticated calls must be rejected
        assert!(
            authorize_request(None, "prepare_sdc_nat_write", "tenant-a", "tenant-a").is_err(),
            "prepare_sdc_nat_write must require authentication"
        );
        assert!(
            authorize_request(None, "apply_sdc_nat_write", "tenant-a", "tenant-a").is_err(),
            "apply_sdc_nat_write must require authentication"
        );
    }

    #[test]
    fn nat_write_tools_enforce_scope_boundaries() {
        // Token scoped to prepare_sdc_nat_write only
        let prepare_only = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(vec!["prepare_sdc_nat_write".to_owned()]),
        );

        // Can prepare but not apply
        assert!(
            authorize_request(
                Some(&prepare_only),
                "prepare_sdc_nat_write",
                "tenant-a",
                "tenant-a"
            )
            .is_ok(),
            "prepare_sdc_nat_write with correct scope must succeed"
        );
        assert!(
            authorize_request(
                Some(&prepare_only),
                "apply_sdc_nat_write",
                "tenant-a",
                "tenant-a"
            )
            .is_err(),
            "apply_sdc_nat_write without correct scope must fail"
        );

        // Token scoped to apply_sdc_nat_write only
        let apply_only = caller(
            ScopeSet::Allowlist(vec!["tenant-a".to_owned()]),
            ScopeSet::Allowlist(vec!["apply_sdc_nat_write".to_owned()]),
        );

        // Can apply but not prepare
        assert!(
            authorize_request(
                Some(&apply_only),
                "apply_sdc_nat_write",
                "tenant-a",
                "tenant-a"
            )
            .is_ok(),
            "apply_sdc_nat_write with correct scope must succeed"
        );
        assert!(
            authorize_request(
                Some(&apply_only),
                "prepare_sdc_nat_write",
                "tenant-a",
                "tenant-a"
            )
            .is_err(),
            "prepare_sdc_nat_write without correct scope must fail"
        );

        // Wrong tenant must fail
        assert!(
            authorize_request(
                Some(&prepare_only),
                "prepare_sdc_nat_write",
                "tenant-b",
                "tenant-a"
            )
            .is_err(),
            "NAT write with wrong tenant must fail"
        );
    }

    /// Spin up a one-route mock SDC backend and an `SdcHandler` pointed at
    /// it, so a test can drive a real tool method end to end rather than
    /// calling `page_list`/`page_paired_lists` directly with a key the test
    /// chose. That shortcut is exactly what let MEC-2062's F1-F3 regressions
    /// (wrong envelope key, empty-tenant error, dropped upstream count)
    /// through CI green.
    async fn handler_against_mock(
        route: &'static str,
        body: Value,
    ) -> (SdcHandler, tokio::task::JoinHandle<()>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("test listener address");
        let app = axum::Router::new().route(
            route,
            axum::routing::get(move || async move { axum::Json(body.clone()) }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve mock SDC backend");
        });
        let base_url = format!("http://{address}/");
        let client = SdcClient::from_test_parts(&base_url, "test-secret".to_owned(), 65_536, 100);
        let changes = Arc::new(
            ChangeManager::load(
                client.clone(),
                "test",
                "https://api.sdcloud.juniperclouds.net/",
                None,
                std::time::Duration::from_secs(60),
                false,
                None,
                None,
            )
            .expect("changes"),
        );
        (
            SdcHandler::new(Arc::<str>::from("test"), client, changes),
            server,
        )
    }

    /// Parse a successful tool result's first text block back into [`Value`]
    /// so assertions check structure, not `PrettyJson`'s exact whitespace.
    fn result_body(result: &CallToolResult) -> Value {
        let rmcp::model::ContentBlock::Text(text) =
            result.content.first().expect("tool result has content")
        else {
            panic!("tool result's first content block is not text: {result:?}");
        };
        serde_json::from_str(&text.text).expect("tool result text is JSON")
    }

    /// F1: `/api/v2/tunnels` keys its collection `tunnels`, not `items`. Before
    /// the fix, `paginate_list` always paged `items`, so this call errored on
    /// every tenant, healthy or not; CI stayed green because no test drove
    /// the handler against a spec-shaped body.
    #[tokio::test]
    async fn list_sdc_tunnels_pages_the_v2_envelope_key_not_items() {
        let (handler, _server) = handler_against_mock(
            "/api/v2/tunnels",
            serde_json::json!({"tunnels": [{"tunnel_id": "t1"}], "total": 1}),
        )
        .await;
        let args = TunnelListArgs {
            tenant: "test".to_owned(),
            from: 0,
            size: 10,
            continuation_token: None,
        };
        let result = handler
            .list_sdc_tunnels(
                Parameters(args),
                Extensions::new(),
                CancellationToken::new(),
            )
            .await
            .expect("tool dispatch succeeds");
        assert_ne!(
            result.is_error,
            Some(true),
            "list_sdc_tunnels must not error on a spec-shaped tunnels envelope: {result:?}"
        );
        let body = result_body(&result);
        assert_eq!(
            body["items"],
            serde_json::json!([{"tunnel_id": "t1"}]),
            "tunnel item must survive paging: {body}"
        );
    }

    /// F2: an empty tenant's bare `{}` (SDC's documented shape for "nothing
    /// here") must page as an empty list, not a `NotAList` tool error. "No CA
    /// certificates" is a common, legitimate fleet state.
    #[tokio::test]
    async fn list_sdc_ca_certificates_treats_an_empty_tenant_as_an_empty_list() {
        let (handler, _server) =
            handler_against_mock("/api/v1/devices/ca_certificates", serde_json::json!({})).await;
        let args = CertificateListArgs {
            tenant: "test".to_owned(),
            from: 0,
            size: 10,
            continuation_token: None,
        };
        let result = handler
            .list_sdc_ca_certificates(
                Parameters(args),
                Extensions::new(),
                CancellationToken::new(),
            )
            .await
            .expect("tool dispatch succeeds");
        assert_ne!(
            result.is_error,
            Some(true),
            "an empty tenant must page as an empty list, not a tool error: {result:?}"
        );
        let serialized = serde_json::to_string(&result).expect("result serializes");
        assert!(
            serialized.contains("page_item_count\\\": 0"),
            "empty tenant must yield a zero-item page: {serialized}"
        );
    }

    /// F3: SDC's own `count` must survive paging. Before the fix, `ListPage`
    /// serialized only `items`/`page_item_count`/`total_item_count`/
    /// `continuation_token`, so a partial `from`/`size` page of a 10,000-rule
    /// tenant looked like the complete list once `count` was dropped.
    #[tokio::test]
    async fn list_sdc_nat_pools_keeps_sdcs_upstream_count() {
        let (handler, _server) = handler_against_mock(
            "/api/v1/nat_pools",
            serde_json::json!({"items": [{"uuid": "pool-1"}, {"uuid": "pool-2"}], "count": 10_000}),
        )
        .await;
        let args = ListArgs {
            tenant: "test".to_owned(),
            from: 0,
            size: 2,
            continuation_token: None,
        };
        let result = handler
            .list_sdc_nat_pools(
                Parameters(args),
                Extensions::new(),
                CancellationToken::new(),
            )
            .await
            .expect("tool dispatch succeeds");
        let serialized = serde_json::to_string(&result).expect("result serializes");
        assert!(
            serialized.contains("count\\\": 10000"),
            "SDC's own count must survive paging so a partial page is not read as complete: \
             {serialized}"
        );
    }
}

#[cfg(test)]
mod tools_list_cache_tests {
    use super::listed_tools;

    /// mecmcp: a 2026-07-28 client rejects a tools/list without these, and the
    /// failure reads as an unreachable server rather than a malformed reply.
    #[test]
    fn a_modern_client_gets_a_private_cache_descriptor() {
        let listed = listed_tools(Vec::new(), true);
        assert_eq!(
            listed.ttl_ms,
            Some(0),
            "a 2026-07-28 client rejects a tools/list without ttlMs"
        );
        assert_eq!(
            listed.cache_scope,
            Some(rmcp::model::CacheScope::Private),
            "the list is filtered per token, so it must not be shared"
        );
    }

    /// The fields are not part of the older result shape, and a strict legacy
    /// client rejects what it did not negotiate.
    #[test]
    fn a_legacy_client_gets_no_cache_descriptor() {
        let listed = listed_tools(Vec::new(), false);
        assert_eq!(listed.ttl_ms, None);
        assert_eq!(listed.cache_scope, None);
    }
}
