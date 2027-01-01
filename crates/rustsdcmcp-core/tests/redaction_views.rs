//! Redaction of approval views and rendered configuration fields.

use rustsdcmcp_core::{REDACTED, redact_secrets, redact_secrets_keeping_object_names};
use serde_json::json;

#[test]
fn approval_view_shows_object_names_and_keeps_secrets_masked() {
    let out = redact_secrets_keeping_object_names(json!({
        "prepared_change": {
            "request": {
                "name": "allow-session-mgmt",
                "sources": {"addresses": [{"uuid": "a-1", "name": "guest-community"}]},
                "password": "FAKE-password-value",
                "community": {"name": "FAKE-community-value"},
                "secrets": [{"rule_name": "FAKE-nested-value"}],
                "description": "password FAKE-description-value"
            },
            "targets": [{"device_name": "token-ring-fw"}]
        },
        "name": "ENC FAKE-encoded-value"
    }));
    let request = &out["prepared_change"]["request"];
    assert_eq!(request["name"], "allow-session-mgmt");
    assert_eq!(
        request["sources"]["addresses"][0]["name"],
        "guest-community"
    );
    assert_eq!(
        out["prepared_change"]["targets"][0]["device_name"],
        "token-ring-fw"
    );
    assert_eq!(out["name"], REDACTED);
    let rendered = out.to_string();
    for secret in [
        "FAKE-password-value",
        "FAKE-community-value",
        "FAKE-nested-value",
        "FAKE-description-value",
        "ENC FAKE",
    ] {
        assert!(!rendered.contains(secret), "a masked value was shown");
    }
}

#[test]
fn approval_view_shows_names_in_xml_preview() {
    let out = redact_secrets_keeping_object_names(json!({
        "config_diff": "<configuration><policy><name>allow-session-mgmt</name></policy></configuration>"
    }));
    assert!(
        out["config_diff"]
            .as_str()
            .is_some_and(|d| d.contains("allow-session-mgmt")),
        "{out}"
    );
}

#[test]
fn approval_view_xml_still_masks_secrets_held_in_name_elements() {
    let out = redact_secrets_keeping_object_names(json!({
        "config_diff": "<configuration><snmp><community><name>FAKE-community-value</name>\
            </community></snmp><password><name>FAKE-nested-value</name></password>\
            <policy operation=\"delete\"><name operation=\"x\">guest-community</name></policy>\
            <host><name>token=FAKE-pair-value</name></host><name/></configuration>"
    }));
    let diff = out["config_diff"].as_str().unwrap_or_default();
    assert!(diff.contains("guest-community"), "{diff}");
    assert!(
        !diff.contains("FAKE-") && !diff.contains('\u{E001}'),
        "{diff}"
    );
}

#[test]
fn rendered_config_fields_share_the_diff_redactor() {
    let body = "set security policies global policy p then log session-init \
                set snmp v3 usm local-engine user u authentication-sha \
                authentication-password FAKE-snmp-value";
    let xml = "<configuration><snmp><password>FAKE-xml-value</password></snmp>\
               <host-name>fw1</host-name></configuration>";
    for raw in [body, xml] {
        let expected = redact_secrets(json!({"config_diff": raw}))["config_diff"].clone();
        for field in ["deployed_config", "validated_config", "template"] {
            let out = redact_secrets(json!({"device_results": [{field: raw}]}));
            assert_eq!(out["device_results"][0][field], expected, "{field}");
            assert!(!out.to_string().contains("FAKE-"), "{out}");
        }
    }
}
