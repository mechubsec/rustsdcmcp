//! Security Director Cloud domain client and change-control adapter.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod catalog;
mod change;
mod client;
mod config;
mod device_sync;
mod firewall_write;
mod ips_write;
mod license_write;
mod models;
mod nat_write;
mod object_write;
mod paging;
mod prepared;
mod projection;
mod redact;
mod rule_layout;
mod rule_write;
mod template_check;
mod warnings;
#[cfg(test)]
mod write_outcome_tests;

pub use catalog::{ResourceKind, WritableResource};
pub use change::{
    ApplyResult, ChangeKind, ChangeManager, NatApplyResult, NatPrepareResult, ObjectApplyResult,
    ObjectPrepareResult, PrepareResult, SdcTransaction, ValidationReport,
    require_human_approval_for_oob,
};
pub use client::{SdcClient, SdcError};
pub use config::{AuthScheme, SdcConfig};
pub use device_sync::{
    DeviceSyncApplyResult, DeviceSyncEntry, DeviceSyncFailure, DeviceSyncJob,
    DeviceSyncPrepareResult, DeviceSyncStatus, DeviceSyncValidationReport,
    SdcDeviceSyncTransaction, SdcPreparedDeviceSync,
};
pub use firewall_write::{
    FirewallApplyResult, FirewallPrepareResult, FirewallValidationReport, FirewallWriteOperation,
    SdcFirewallTransaction, SdcPreparedFirewallWrite,
};
pub use ips_write::{
    IpsApplyResult, IpsBatchPrepareResult, IpsPrepareResult, IpsRuleBatchWrite, IpsRuleFamily,
    IpsValidationReport, IpsWriteAction, IpsWriteFamily, IpsWriteOutcome, IpsWriteStatus,
    MAX_IPS_BATCH_SIGNATURES, MAX_IPS_BATCH_WRITES, SdcIpsTransaction, SdcPreparedIpsWrite,
    ensure_batch_signature_budget, ensure_unreferenced, find_profile_references,
    find_signature_references, ips_change_set_digest, ips_change_set_plan, rule_signature_uuids,
    validate_ips_change_set,
};
pub use license_write::{
    LicenseApplyResult, LicensePrepareResult, LicenseValidationReport, LicenseWriteOperation,
    SdcLicenseTransaction, SdcPreparedLicenseWrite,
};
pub use models::{
    DeployRequest, DeploymentStatus, DeviceConfigSection, DeviceDeploymentStatus,
    DeviceStatusEntry, ImageJob, JobStatus, ListRequest, ListRequestError, NatWriteOperation,
    PolicyOperation, PolicyType, PreviewRequest, Target, TargetType, TenantScope,
    target_device_ids, validate_deploy_targets,
};
pub use nat_write::{NatValidationReport, SdcNatTransaction, SdcPreparedNatWrite};
pub use object_write::{
    ObjectValidationReport, ObjectWriteAction, SdcObjectTransaction, SdcPreparedObjectWrite,
};
pub use paging::{ListPage, PageError, page_list, page_paired_lists};
pub use prepared::{SdcPreparedChange, SdcPreparedTarget};
pub use projection::{
    project_ca_certificates, project_license, project_licenses, project_local_certificates,
    project_users_and_roles,
};
pub use redact::{
    REDACTED, apply_oob_drift, contains_redaction_marker, redact_rma_state, redact_secrets,
    redact_secrets_keeping_ips_patterns, redact_secrets_keeping_ips_signature_names,
    redact_secrets_keeping_object_names,
};
pub use rule_layout::{
    FirewallLayoutChange, FirewallLayoutRequest, FirewallRuleLayoutApplyResult,
    FirewallRuleLayoutOperation, FirewallRuleLayoutPrepareResult,
    FirewallRuleLayoutValidationReport, SdcFirewallRuleLayoutTransaction,
    SdcPreparedFirewallRuleLayout,
};
pub use rule_write::{
    FirewallRuleApplyResult, FirewallRuleLocation, FirewallRulePrepareResult, FirewallRuleScope,
    FirewallRuleValidationReport, FirewallRuleWriteOperation, SdcFirewallRuleTransaction,
    SdcPreparedFirewallRuleWrite,
};
pub use template_check::{TemplateTarget, check_template_set_lines};
