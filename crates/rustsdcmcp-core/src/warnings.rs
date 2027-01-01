//! Advisory warnings shown to whoever approves a write.
//!
//! Nothing here refuses a request or changes a plan digest.

use serde_json::Value;

/// Request-body fields per schema, extracted from the vendored API specification.
const FIELDS: &str = include_str!("write_fields.json");
const MAX_LISTED: usize = 20;

/// Warnings about `after`, a request body for `schema`, given the observed
/// `before` state (`Null` on create). A delete (`after` is `Null`) has none.
pub(crate) fn write_warnings(schema: &str, before: &Value, after: &Value) -> Vec<String> {
    let mut warnings = Vec::new();
    if after.is_null() {
        return warnings;
    }
    let table: Value = serde_json::from_str(FIELDS).unwrap_or_default();
    let fields = &table[schema];

    let mut unknown = Vec::new();
    unknown_fields(fields, after, "", &mut unknown);
    list(&mut warnings, "field not in the API schema", unknown);
    let mut dropped = Vec::new();
    // A create's `before` can be the policy ordering, which is not this object.
    if before["uuid"].is_string() || before["name"].is_string() {
        dropped_fields(fields, before, after, "", &mut dropped);
    }
    list(
        &mut warnings,
        "currently set field left out or emptied",
        dropped,
    );

    let permits = after["action"]
        .as_str()
        .is_some_and(|action| action.eq_ignore_ascii_case("permit"));
    if schema == "FirewallPolicyRuleInput" && permits {
        if is_any(&after["sources"]) && is_any(&after["destinations"]) {
            warnings.push("permits from any source address to any destination address".to_owned());
        }
        let logging = &after["options"]["logging"];
        if logging["session_initiate_log"] != true && logging["session_close_log"] != true {
            warnings.push("permit rule with logging off".to_owned());
        }
    }
    warnings
}

// shortcut: a reference sent by UUID alone cannot be recognised as "any";
// resolve the address objects if approvers need that.
fn is_any(endpoint: &Value) -> bool {
    if endpoint["address_excluded"] == true {
        return false;
    }
    endpoint["addresses"].as_array().is_none_or(|addresses| {
        addresses.is_empty()
            || addresses.iter().any(|address| {
                address["name"].as_str().is_some_and(|name| {
                    ["any", "any-ipv4", "any-ipv6", "any_ipv4", "any_ipv6"]
                        .iter()
                        .any(|any| name.eq_ignore_ascii_case(any))
                })
            })
    })
}

fn unknown_fields(fields: &Value, body: &Value, path: &str, found: &mut Vec<String>) {
    if let Value::Array(items) = body {
        for item in items {
            unknown_fields(fields, item, &format!("{path}[]"), found);
        }
        return;
    }
    let (Some(fields), Some(body)) = (fields.as_object(), body.as_object()) else {
        return;
    };
    for (name, value) in body {
        let path = join(path, name);
        match fields.get(name) {
            Some(child) => unknown_fields(child, value, &path, found),
            None => found.push(path),
        }
    }
}

// Lists are compared as a whole, not element by element.
fn dropped_fields(
    fields: &Value,
    before: &Value,
    after: &Value,
    path: &str,
    found: &mut Vec<String>,
) {
    let Some(fields) = fields.as_object() else {
        return;
    };
    for (name, child) in fields {
        let old = &before[name.as_str()];
        // `position` is ignored on update.
        if name == "position" || *old == false || is_empty(old) {
            continue;
        }
        let path = join(path, name);
        match after.get(name) {
            Some(new) if !is_empty(new) => dropped_fields(child, old, new, &path, found),
            _ => found.push(path),
        }
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

/// One warning per path, path last: the response redactor masks whatever
/// follows a word such as `session_close_log`.
fn list(warnings: &mut Vec<String>, what: &str, mut paths: Vec<String>) {
    paths.sort();
    paths.dedup();
    let more = paths.len().saturating_sub(MAX_LISTED);
    warnings.extend(
        paths
            .iter()
            .take(MAX_LISTED)
            .map(|path| format!("{what} `{}`", path.chars().take(80).collect::<String>())),
    );
    if more > 0 {
        warnings.push(format!("{more} more {what}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const RULE: &str = "FirewallPolicyRuleInput";

    fn rule() -> Value {
        json!({
            "name": "r", "action": "PERMIT",
            "sources": {"zones": [], "addresses": [{"uuid": "a1"}]},
            "destinations": {"zones": [], "addresses": [{"uuid": "a2"}]},
            "applications": [{"object_type": "SERVICE", "object_uuid": "s"}],
            "options": {"logging": {"session_close_log": true}},
            "advanced_security": {"ips_profile": {"uuid": "p"}}
        })
    }

    /// The response redactor must leave warning text alone.
    fn assert_readable(warnings: &[String]) {
        let shown = crate::redact_secrets_keeping_object_names(
            json!({ "plan_digest": "d", "warnings": warnings }),
        );
        assert_eq!(shown["warnings"], json!(warnings));
        // Anywhere else a `warnings` field is ordinary data.
        let other = crate::redact_secrets_keeping_object_names(json!({ "warnings": warnings }));
        assert_ne!(other["warnings"], json!(warnings));
    }

    #[test]
    fn warnings_survive_the_response_redactor() {
        let mut warnings = Vec::new();
        list(
            &mut warnings,
            "currently set field left out or emptied",
            [
                "options.logging.session_initiate_log",
                "options.logging.session_close_log",
                "password",
                "token",
                "secret",
            ]
            .map(str::to_owned)
            .to_vec(),
        );
        assert_readable(&warnings);
        let mut after = rule();
        after["sources"]["addresses"] = json!([]);
        after["destinations"]["addresses"] = json!([]);
        after["options"] = json!({});
        let warnings = write_warnings(RULE, &Value::Null, &after);
        let shown = crate::redact_secrets_keeping_object_names(
            json!({ "prepared_change": {}, "warnings": warnings }),
        );
        assert_eq!(shown["warnings"], json!(warnings));
    }

    #[test]
    fn a_complete_rule_raises_nothing() {
        let mut before = rule();
        before["uuid"] = json!("server-only");
        assert_eq!(write_warnings(RULE, &before, &rule()), Vec::<String>::new());
        assert!(write_warnings(RULE, &Value::Null, &Value::Null).is_empty());
    }

    #[test]
    fn unknown_fields_are_named_at_any_depth() {
        let mut after = rule();
        after["enabled"] = json!(false);
        after["sources"]["addresses"][0]["cidr"] = json!("secret-value");
        let warnings = write_warnings(RULE, &Value::Null, &after).join("\n");
        assert!(warnings.contains("`enabled`"), "{warnings}");
        assert!(
            warnings.contains("`sources.addresses[].cidr`"),
            "{warnings}"
        );
        assert!(!warnings.contains("secret-value"), "{warnings}");
    }

    #[test]
    fn fields_an_update_leaves_out_or_empties_are_named() {
        let mut after = rule();
        after
            .as_object_mut()
            .expect("object")
            .remove("advanced_security");
        after["applications"] = json!([]);
        let mut before = rule();
        before["name"] = json!("r");
        let warnings = write_warnings(RULE, &before, &after).join("\n");
        assert!(warnings.contains("`advanced_security`"), "{warnings}");
        assert!(warnings.contains("`applications`"), "{warnings}");
    }

    #[test]
    fn permit_from_any_to_any_without_logging_is_flagged() {
        let mut after = rule();
        after["sources"]["addresses"] = json!([]);
        after["destinations"]["addresses"] = json!([{"uuid": "x", "name": "Any"}]);
        after["options"] = json!({"logging": {"session_close_log": false}});
        let warnings = write_warnings(RULE, &Value::Null, &after).join("\n");
        assert!(warnings.contains("any source"), "{warnings}");
        assert!(warnings.contains("logging"), "{warnings}");

        after["action"] = json!("DENY");
        let warnings = write_warnings(RULE, &Value::Null, &after).join("\n");
        assert!(!warnings.contains("any source"), "{warnings}");
    }

    /// The embedded field table must follow the vendored API specification.
    #[test]
    fn field_table_matches_the_vendored_spec() {
        fn tree(spec: &Value, schema: &Value, seen: &mut Vec<String>) -> Value {
            if let Some(reference) = schema["$ref"].as_str() {
                let name = reference.rsplit('/').next().unwrap_or_default().to_owned();
                if seen.contains(&name) {
                    return Value::Null;
                }
                seen.push(name.clone());
                let found = tree(spec, &spec["components"]["schemas"][&name], seen);
                seen.pop();
                return found;
            }
            if let Some(parts) = schema["allOf"].as_array() {
                let mut merged = serde_json::Map::new();
                for part in parts {
                    if let Value::Object(fields) = tree(spec, part, seen) {
                        merged.extend(fields);
                    }
                }
                return if merged.is_empty() {
                    Value::Null
                } else {
                    Value::Object(merged)
                };
            }
            if !schema["items"].is_null() {
                return tree(spec, &schema["items"], seen);
            }
            schema["properties"]
                .as_object()
                .map_or(Value::Null, |fields| {
                    Value::Object(
                        fields
                            .iter()
                            .map(|(name, child)| (name.clone(), tree(spec, child, seen)))
                            .collect(),
                    )
                })
        }

        let spec: Value = serde_json::from_str(include_str!(
            "../../../docs/sdc-api/security-director-cloud-apis-openapi3.json"
        ))
        .expect("spec");
        let table: Value = serde_json::from_str(FIELDS).expect("table");
        for (name, fields) in table.as_object().expect("object") {
            let expected = tree(
                &spec,
                &spec["components"]["schemas"][name],
                &mut vec![name.clone()],
            );
            assert_eq!(*fields, expected, "write_fields.json is stale for {name}");
        }
    }
}
