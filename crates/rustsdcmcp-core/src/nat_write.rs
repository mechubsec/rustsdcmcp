//! Change-controlled writes to SDC NAT policies, rules, and rule groups.
//!
//! NAT writes have no SDC-side preview endpoint, so the plan artifact is
//! built locally: it records the exact request together with the object's
//! observed state beforehand. Apply refuses if that state has since moved,
//! which is the NAT-write analogue of binding a deploy to its preview.

use crate::{NatWriteOperation, SdcClient, SdcError, prepared::canonical_digest};
use async_trait::async_trait;
use mecmcp_audit::Attribution;
use mecmcp_changeset::{
    CommitOptions, CommitOutcome, DeviceTransaction, RollbackOutcome, RollbackRef, UnlockOutcome,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio_util::sync::CancellationToken;

/// Hard cap on one serialized NAT-write envelope.
const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;

/// Exact NAT write bound into a change-set action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdcPreparedNatWrite {
    operation: String,
    action: NatWriteOperation,
    policy_id: Option<String>,
    rule_id: Option<String>,
    group_id: Option<String>,
    request: Value,
    before: Value,
    plan_digest: String,
}

impl SdcPreparedNatWrite {
    /// Build a canonical, digest-bound NAT write.
    ///
    /// `before` is the object's observed state for update and delete, the
    /// policy's ordering for a rule or group create with a `position`, and
    /// `Value::Null` otherwise.
    ///
    /// # Errors
    ///
    /// Refuses shapes that do not match the action, and oversized envelopes.
    pub fn new(
        action: NatWriteOperation,
        policy_id: Option<String>,
        rule_id: Option<String>,
        group_id: Option<String>,
        request: Value,
        before: Value,
    ) -> Result<Self, SdcError> {
        // The spec says `position` is ignored on update. Dropping it keeps the
        // plan from showing a move that will not happen.
        let mut request = request;
        if matches!(
            action,
            NatWriteOperation::UpdateRule | NatWriteOperation::UpdateRuleGroup
        ) && let Some(fields) = request.as_object_mut()
        {
            fields.remove("position");
        }
        let plan = plan_artifact(
            action,
            policy_id.as_deref(),
            rule_id.as_deref(),
            group_id.as_deref(),
            &request,
            &before,
        );
        let prepared = Self {
            operation: "nat_write".to_owned(),
            action,
            policy_id,
            rule_id,
            group_id,
            request,
            before,
            plan_digest: canonical_digest(&plan)
                .map_err(|error| SdcError::PreparedChange(error.to_string()))?,
        };
        prepared.validate()?;
        Ok(prepared)
    }

    /// Product operation discriminator.
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Which mutation this write performs.
    #[must_use]
    pub const fn action(&self) -> NatWriteOperation {
        self.action
    }

    /// Target policy ID.
    #[must_use]
    pub fn policy_id(&self) -> Option<&str> {
        self.policy_id.as_deref()
    }

    /// Target rule ID, for rule operations.
    #[must_use]
    pub fn rule_id(&self) -> Option<&str> {
        self.rule_id.as_deref()
    }

    /// Target rule group ID, for group operations.
    #[must_use]
    pub fn group_id(&self) -> Option<&str> {
        self.group_id.as_deref()
    }

    /// Exact request body, `Null` for delete.
    #[must_use]
    pub const fn request(&self) -> &Value {
        &self.request
    }

    /// State observed at prepare time, `Null` for a create with no position.
    #[must_use]
    pub const fn before(&self) -> &Value {
        &self.before
    }

    /// Canonical SHA-256 digest binding this plan.
    #[must_use]
    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    /// Human-readable plan showing what this write would change.
    #[must_use]
    pub fn plan(&self) -> Value {
        plan_artifact(
            self.action,
            self.policy_id.as_deref(),
            self.rule_id.as_deref(),
            self.group_id.as_deref(),
            &self.request,
            &self.before,
        )
    }

    /// Each action takes exactly the identifiers, body and prior state it
    /// uses, so the plan never shows something apply will not send.
    fn check_shape(&self) -> Result<(), SdcError> {
        use NatWriteOperation::*;
        let (policy, rule, group) = match self.action {
            CreatePolicy => (false, false, false),
            UpdatePolicy | DeletePolicy | CreateRule | CreateRuleGroup => (true, false, false),
            UpdateRule | DeleteRule => (true, true, false),
            UpdateRuleGroup => (true, false, true),
        };
        if self.policy_id.is_some() != policy
            || self.rule_id.is_some() != rule
            || self.group_id.is_some() != group
        {
            return Err(SdcError::InvalidInput(
                "NAT write identifiers do not match the action: every action but create_policy \
                 takes policy_id, update_rule and delete_rule take rule_id, and only \
                 update_rule_group takes group_id (rules inside a group are not supported)",
            ));
        }
        let (has_body, has_before) = match self.action {
            CreatePolicy => (true, false),
            CreateRule | CreateRuleGroup => (true, crate::rule_write::is_positioned(&self.request)),
            UpdatePolicy | UpdateRule | UpdateRuleGroup => (true, true),
            DeletePolicy | DeleteRule => (false, true),
        };
        if has_body {
            crate::client::validate_object_body(&self.request)?;
        } else if !self.request.is_null() {
            return Err(SdcError::InvalidInput("a NAT delete takes no body"));
        }
        if has_before != self.before.is_object() || (!has_before && !self.before.is_null()) {
            return Err(SdcError::PreparedChange(
                "prepared NAT write has the wrong prior state for its action".to_owned(),
            ));
        }
        Ok(())
    }

    /// Advisory warnings for the approver. They are not part of the digest.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        use NatWriteOperation::*;
        let schema = match self.action {
            CreatePolicy | UpdatePolicy | DeletePolicy => "NatPolicyInput",
            CreateRule | UpdateRule | DeleteRule => "NatRuleInput",
            CreateRuleGroup | UpdateRuleGroup => "NatRuleGroupInput",
        };
        crate::warnings::write_warnings(schema, &self.before, &self.request)
    }

    /// Revalidate shape, bounds, and digest integrity.
    ///
    /// # Errors
    ///
    /// Refuses mismatched digests and oversized envelopes.
    pub fn validate(&self) -> Result<(), SdcError> {
        let plan = plan_artifact(
            self.action,
            self.policy_id.as_deref(),
            self.rule_id.as_deref(),
            self.group_id.as_deref(),
            &self.request,
            &self.before,
        );
        if canonical_digest(&plan).map_err(|error| SdcError::PreparedChange(error.to_string()))?
            != self.plan_digest
        {
            return Err(SdcError::PreparedChange(
                "prepared NAT write does not match its digest".to_owned(),
            ));
        }
        self.check_shape()?;
        if matches!(
            self.action,
            NatWriteOperation::CreateRuleGroup | NatWriteOperation::UpdateRuleGroup
        ) && let Some(description) = self.request.get("description").and_then(Value::as_str)
        {
            if description.len() > 2048
                || description
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(SdcError::InvalidInput(
                    "rule group description must be at most 2048 bytes without control characters",
                ));
            }
            if crate::prepared::description_looks_like_markup(description) {
                return Err(SdcError::InvalidInput(
                    "rule group description must not contain markup or HTML entities",
                ));
            }
        }
        if serde_json::to_vec(self)
            .map_err(|_| SdcError::Serialization)?
            .len()
            > MAX_ENVELOPE_BYTES
        {
            return Err(SdcError::PreparedChange(
                "prepared NAT write exceeds the 2097152-byte limit".to_owned(),
            ));
        }
        Ok(())
    }
}

fn plan_artifact(
    action: NatWriteOperation,
    policy_id: Option<&str>,
    rule_id: Option<&str>,
    group_id: Option<&str>,
    request: &Value,
    before: &Value,
) -> Value {
    json!({
        "action": action,
        "policy_id": policy_id,
        "rule_id": rule_id,
        "group_id": group_id,
        "before": before,
        "after": request,
    })
}

/// Outcome of revalidating a NAT write immediately before commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatValidationReport {
    /// Whether the envelope is intact and the target has not drifted.
    pub valid: bool,
    /// Which mutation was validated.
    pub action: NatWriteOperation,
    /// Whether the live object still matched its prepared `before` state.
    pub target_unchanged: bool,
}

/// SDC implementation of the shared transaction contract for NAT writes.
#[derive(Clone)]
pub struct SdcNatTransaction {
    client: SdcClient,
    expected_plan_digest: String,
    cancellation: CancellationToken,
    refused_before_write: Arc<AtomicBool>,
}

impl SdcNatTransaction {
    /// Bind a transaction to one exact plan digest.
    #[must_use]
    pub fn new(
        client: SdcClient,
        expected_plan_digest: impl Into<String>,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            client,
            expected_plan_digest: expected_plan_digest.into(),
            cancellation,
            refused_before_write: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Whether commit refused before issuing any request to SDC.
    ///
    /// The coordinator flattens a transaction error into a string, so this is
    /// how the caller distinguishes "nothing was written, safe to discard" from
    /// "the write may have landed".
    #[must_use]
    pub fn refused_before_write(&self) -> bool {
        self.refused_before_write.load(Ordering::SeqCst)
    }

    /// Re-read the target and report whether it still matches its plan.
    ///
    /// A positioned rule or group create is compared against the policy's
    /// ordering. Other creates have no prior state.
    async fn target_unchanged(&self, staged: &SdcPreparedNatWrite) -> Result<bool, SdcError> {
        use NatWriteOperation::*;

        let before_digest = |value: &Value| {
            canonical_digest(value).map_err(|error| SdcError::PreparedChange(error.to_string()))
        };

        match staged.action() {
            CreateRule | CreateRuleGroup if !staged.before().is_null() => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for rule operations",
                    ));
                };
                let current = self
                    .client
                    .get_nat_layout(policy_id, &self.cancellation)
                    .await?;
                Ok(before_digest(&current)? == before_digest(staged.before())?)
            }
            CreatePolicy | CreateRule | CreateRuleGroup => Ok(true),
            UpdatePolicy | DeletePolicy => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for policy operations",
                    ));
                };
                let current = self
                    .client
                    .get_nat_policy(policy_id, &self.cancellation)
                    .await?;
                Ok(before_digest(&current)? == before_digest(staged.before())?)
            }
            UpdateRule | DeleteRule => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for rule operations",
                    ));
                };
                let Some(rule_id) = staged.rule_id() else {
                    return Err(SdcError::InvalidInput(
                        "rule_id required for rule operations",
                    ));
                };
                let current = self
                    .client
                    .get_nat_rule(policy_id, rule_id, &self.cancellation)
                    .await?;
                Ok(before_digest(&current)? == before_digest(staged.before())?)
            }
            UpdateRuleGroup => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::InvalidInput(
                        "policy_id required for rule group operations",
                    ));
                };
                let Some(group_id) = staged.group_id() else {
                    return Err(SdcError::InvalidInput(
                        "group_id required for rule group operations",
                    ));
                };
                let current = self
                    .client
                    .get_nat_rule_group(policy_id, group_id, &self.cancellation)
                    .await?;
                Ok(before_digest(&current)? == before_digest(staged.before())?)
            }
        }
    }
}

#[async_trait]
impl DeviceTransaction for SdcNatTransaction {
    type Action = SdcPreparedNatWrite;
    type Staged = SdcPreparedNatWrite;
    type Diff = Value;
    type Validation = NatValidationReport;
    type Error = SdcError;

    async fn fingerprint(&self) -> Result<String, Self::Error> {
        Ok(self.expected_plan_digest.clone())
    }

    /// Sole validation point for the envelope, mirroring `SdcTransaction`.
    async fn stage(&self, actions: &[Self::Action]) -> Result<Self::Staged, Self::Error> {
        let [prepared] = actions else {
            return Err(SdcError::InvalidInput(
                "an SDC NAT write requires exactly one prepared change",
            ));
        };
        prepared.validate()?;
        if prepared.operation() != "nat_write"
            || prepared.plan_digest() != self.expected_plan_digest
        {
            return Err(SdcError::PreparedChange(
                "prepared action does not match the approved plan digest".to_owned(),
            ));
        }
        Ok(prepared.clone())
    }

    async fn diff(&self, staged: &Self::Staged) -> Result<Self::Diff, Self::Error> {
        // Validated in `stage`.
        Ok(staged.plan())
    }

    /// Refuse the write if the target object moved since it was prepared.
    ///
    /// A NAT write has no SDC preview to bind, so this drift check is what
    /// makes the approved digest meaningful at apply time.
    async fn validate(&self, staged: &Self::Staged) -> Result<Self::Validation, Self::Error> {
        let target_unchanged = self.target_unchanged(staged).await?;
        if !target_unchanged {
            return Err(SdcError::TargetDrifted);
        }
        Ok(NatValidationReport {
            valid: true,
            action: staged.action(),
            target_unchanged,
        })
    }

    async fn commit(
        &self,
        staged: &Self::Staged,
        _attribution: &Attribution,
        options: &CommitOptions,
    ) -> Result<CommitOutcome, Self::Error> {
        use NatWriteOperation::*;

        // Every exit path until the request is issued is a pre-write refusal
        self.refused_before_write.store(true, Ordering::SeqCst);

        if options.confirm_timeout.is_some() {
            return Err(SdcError::InvalidInput(
                "SDC does not support confirmed NAT writes",
            ));
        }

        // Re-check drift immediately before writing
        if !self.target_unchanged(staged).await? {
            return Err(SdcError::TargetDrifted);
        }

        // The mutation is about to go out
        self.refused_before_write.store(false, Ordering::SeqCst);

        let result = match staged.action() {
            CreatePolicy => {
                self.client
                    .create_nat_policy(staged.request(), &self.cancellation)
                    .await
            }
            UpdatePolicy => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                self.client
                    .update_nat_policy(policy_id, staged.request(), &self.cancellation)
                    .await
            }
            DeletePolicy => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                self.client
                    .delete_nat_policy(policy_id, &self.cancellation)
                    .await
            }
            CreateRule => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                self.client
                    .create_nat_rule(policy_id, staged.request(), &self.cancellation)
                    .await
            }
            UpdateRule => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                let Some(rule_id) = staged.rule_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its rule_id".to_owned(),
                    ));
                };
                self.client
                    .update_nat_rule(policy_id, rule_id, staged.request(), &self.cancellation)
                    .await
            }
            DeleteRule => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                let Some(rule_id) = staged.rule_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its rule_id".to_owned(),
                    ));
                };
                self.client
                    .delete_nat_rule(policy_id, rule_id, &self.cancellation)
                    .await
            }
            CreateRuleGroup => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                self.client
                    .create_nat_rule_group(policy_id, staged.request(), &self.cancellation)
                    .await
            }
            UpdateRuleGroup => {
                let Some(policy_id) = staged.policy_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its policy_id".to_owned(),
                    ));
                };
                let Some(group_id) = staged.group_id() else {
                    return Err(SdcError::PreparedChange(
                        "prepared NAT write is missing its group_id".to_owned(),
                    ));
                };
                self.client
                    .update_nat_rule_group(
                        policy_id,
                        group_id,
                        staged.request(),
                        &self.cancellation,
                    )
                    .await
            }
        };

        match result {
            Ok(_) => Ok(CommitOutcome::Reconciled {
                succeeded: true,
                job_id: None,
                details: Some(format!(
                    "SDC {} completed",
                    match staged.action() {
                        CreatePolicy => "create_nat_policy",
                        UpdatePolicy => "update_nat_policy",
                        DeletePolicy => "delete_nat_policy",
                        CreateRule => "create_nat_rule",
                        UpdateRule => "update_nat_rule",
                        DeleteRule => "delete_nat_rule",
                        CreateRuleGroup => "create_nat_rule_group",
                        UpdateRuleGroup => "update_nat_rule_group",
                    }
                )),
            }),
            // Anything that may have landed is indeterminate; only an error that
            // proves nothing was sent, or a definitive rejection, fails the write
            // and leaves it discardable.
            Err(error) => error.settle_failed_write("SDC NAT write", &self.refused_before_write),
        }
    }

    async fn rollback(&self, to: RollbackRef) -> Result<RollbackOutcome, Self::Error> {
        match to {
            RollbackRef::CandidateRevert => Ok(RollbackOutcome {
                succeeded: true,
                details: Some(
                    "no remote candidate exists; SDC NAT writes are not staged".to_owned(),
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
            "SDC does not support confirmed NAT writes",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NatWriteOperation;

    /// Percy F2 (MEC-973): a model that echoes back a redacted read must not
    /// be able to write the literal marker over a real field.
    #[test]
    fn a_request_body_carrying_the_redaction_marker_is_refused() {
        let error = SdcPreparedNatWrite::new(
            NatWriteOperation::CreatePolicy,
            None,
            None,
            None,
            json!({"name": crate::REDACTED}),
            Value::Null,
        )
        .expect_err("a redaction marker in the request body must be refused");
        assert!(matches!(error, SdcError::InvalidInput(_)), "{error:?}");
    }

    #[test]
    fn a_markup_like_group_description_is_refused_at_prepare() {
        let build = |action, description: &str| {
            SdcPreparedNatWrite::new(
                action,
                Some("p".to_owned()),
                None,
                (action == NatWriteOperation::UpdateRuleGroup).then(|| "g".to_owned()),
                json!({"name": "g", "description": description}),
                if action == NatWriteOperation::UpdateRuleGroup {
                    json!({"name": "g"})
                } else {
                    Value::Null
                },
            )
        };
        for action in [
            NatWriteOperation::CreateRuleGroup,
            NatWriteOperation::UpdateRuleGroup,
        ] {
            assert!(matches!(
                build(action, "<b>x</b>"),
                Err(SdcError::InvalidInput(_))
            ));
            assert!(matches!(
                build(action, "&lt;b&gt;"),
                Err(SdcError::InvalidInput(_))
            ));
            assert!(build(action, "a < b").is_ok());
        }
    }

    #[test]
    fn an_oversized_group_description_is_refused_quickly() {
        let started = std::time::Instant::now();
        let huge = "<".repeat(1 << 20);
        let result = SdcPreparedNatWrite::new(
            NatWriteOperation::CreateRuleGroup,
            Some("p".to_owned()),
            None,
            None,
            json!({"name": "g", "description": huge}),
            Value::Null,
        );
        assert!(matches!(result, Err(SdcError::InvalidInput(_))));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn newline_and_tab_remain_allowed_in_group_descriptions() {
        let result = SdcPreparedNatWrite::new(
            NatWriteOperation::CreateRuleGroup,
            Some("p".to_owned()),
            None,
            None,
            json!({"name": "g", "description": "a\nb\tc"}),
            Value::Null,
        );
        assert!(result.is_ok());
    }

    fn build(
        action: NatWriteOperation,
        ids: [bool; 3],
        request: Value,
        before: Value,
    ) -> Result<SdcPreparedNatWrite, SdcError> {
        let [policy, rule, group] = ids.map(|present| present.then(|| "id-1".to_owned()));
        SdcPreparedNatWrite::new(action, policy, rule, group, request, before)
    }

    #[test]
    fn each_action_accepts_only_its_own_shape() {
        use NatWriteOperation::*;
        let body = || json!({"name": "n"});
        let seen = || json!({"name": "old"});
        let cases = [
            (CreatePolicy, [false, false, false], body(), Value::Null),
            (UpdatePolicy, [true, false, false], body(), seen()),
            (DeletePolicy, [true, false, false], Value::Null, seen()),
            (CreateRule, [true, false, false], body(), Value::Null),
            (UpdateRule, [true, true, false], body(), seen()),
            (DeleteRule, [true, true, false], Value::Null, seen()),
            (CreateRuleGroup, [true, false, false], body(), Value::Null),
            (UpdateRuleGroup, [true, false, true], body(), seen()),
        ];
        for (action, ids, request, before) in cases {
            build(action, ids, request.clone(), before.clone()).expect("the proper shape");
            // Every identifier is required when used and refused when not.
            for index in 0..3 {
                let mut wrong = ids;
                wrong[index] = !wrong[index];
                assert!(
                    build(action, wrong, request.clone(), before.clone()).is_err(),
                    "{action:?} accepted identifiers {wrong:?}"
                );
            }
            let wrong_request = if request.is_null() {
                body()
            } else {
                Value::Null
            };
            assert!(
                build(action, ids, wrong_request, before.clone()).is_err(),
                "{action:?} accepted the wrong kind of body"
            );
        }
    }

    #[test]
    fn an_update_plan_drops_the_position_sdc_ignores() {
        for (action, ids) in [
            (NatWriteOperation::UpdateRule, [true, true, false]),
            (NatWriteOperation::UpdateRuleGroup, [true, false, true]),
        ] {
            let prepared = build(
                action,
                ids,
                json!({"name": "n", "position": 4}),
                json!({"name": "n"}),
            )
            .expect("position is allowed by the spec on update");
            assert_eq!(prepared.request(), &json!({"name": "n"}));
            assert_eq!(prepared.plan()["after"], json!({"name": "n"}));
        }
    }

    #[test]
    fn a_body_the_client_would_not_send_is_refused_at_prepare() {
        let huge = json!({"name": "x".repeat(1 << 20)});
        assert!(
            build(
                NatWriteOperation::CreatePolicy,
                [false; 3],
                huge,
                Value::Null
            )
            .is_err()
        );
    }
}
