//! Credential redaction and device oob_drift computation for tool output.
//!
//! Applied at the MCP tool boundary only, never inside [`crate::SdcClient`],
//! for the reason `projection.rs` gives: change-control reads the same
//! endpoints to capture before-state, and redacting there would hide drift.
//!
//! Generic key- and value-shape redaction (`secret`, `token`, `password`,
//! `psk`, `private_key`, `community`, `api_key`, crypt hashes, PEM blocks,
//! ...) is delegated to the shared [`mecmcp_redact`] crate, which every
//! mechub MCP server uses so a new denylist entry or value shape lands once,
//! not per server (MEC-345's shared-crate migration; MEC-14 H1b).
//!
//! Two things are real SDC-specific policy the generic scan cannot infer on
//! its own, declared here as a [`mecmcp_redact::Profile`] (MEC-1244) and
//! applied through [`mecmcp_redact::redact_json_value_with_profile`]:
//!
//! - `site_config` and `cpe_config` are withheld **as a whole**, not
//!   key-scanned. They are rendered device configuration bodies in a format
//!   SDC does not document, and SDC-generated IPsec config carries the IKE
//!   pre-shared key inline; there is no guarantee the generic line-oriented
//!   scan recognizes every secret shape SDC's CPE templates can produce, so
//!   the whole body is dropped rather than trusted to a best-effort scan.
//!   This runs *before* the generic scan.
//! - [`KEY_EXEMPTIONS`] exempts specific upstream field names that collide
//!   with the denylist substring but are not secrets: our own opaque paging
//!   cursors (`continuation_token`, and the upstream `nextPageToken` it
//!   mirrors — redacting them breaks paging, MEC-440 B1), and a set of SDC
//!   `session*`/`*session*` fields that are not credentials (session-logging
//!   flags, session counters, an SSL session cache toggle — over-redacting
//!   them can hide a policy rule's real logging state from the model
//!   reviewing a write, MEC-973 F1).
//!
//! A third thing is handled outside the generic scan entirely, not through
//! the `Profile`: `config_diff` and the other rendered configuration bodies
//! (`deployed_config`, `validated_config`, `template`) are pulled out of the tree, redacted by [`redact_config_diff`], and
//! spliced back in — see that function's doc comment for why the generic
//! scan must never see its raw *or* its redacted form.
//!
//! ## Redaction policy
//!
//! `finish_redacted` is used for every read tool; see `REDACTED_TOOLS` in
//! `tests/tool_contract.rs` for the enforced, exhaustive list. The one
//! field-level exemption is IPS: detection patterns in IPS write results
//! ([`redact_secrets_keeping_ips_patterns`]) and signature names in IPS reads
//! and write results ([`redact_secrets_keeping_ips_signature_names`]) are
//! identifiers the generic scan mistakes for `key: value` secrets. Approval
//! views (`prepare_*`, `get_sdc_change_set_details`,
//! `get_sdc_preview_device_result`) also show object names
//! ([`redact_secrets_keeping_object_names`]). Write tools (`prepare_*`/`apply_*`/
//! `approve_*`/`discard_*`) go through `finish_redacted` too: `prepare_*`
//! results echo the raw upstream before-state in `prepared_change`, and
//! `apply_*` results return a `plan: {before, after}`, so they carry the same
//! upstream fields the read path redacts. Only the tool output is redacted —
//! the stored action, the plan digest and the change-set id are untouched, so
//! approve/apply work unchanged.

use mecmcp_redact::Profile;
use serde_json::Value;

/// Marker substituted for a redacted value. Re-exported so callers building
/// their own fixtures can assert against it without duplicating the string.
pub const REDACTED: &str = "[REDACTED]";

/// Upstream field names that match the shared crate's denylist substring by
/// coincidence, not because they carry a secret. Exact match after
/// normalization, at any depth. Every SDC OpenAPI property name the shared
/// crate's denylist matches must be either an intentional secret or listed
/// here — see `spec_property_names_matching_the_denylist_are_accounted_for`
/// below, which fails if a spec refresh adds a new false positive silently.
///
/// - `continuationtoken` / `nextpagetoken`: opaque paging cursors the caller
///   must echo back to page past the first page (MEC-440 B1).
/// - The `session`-substring group (`sessioninitiatelog`, `sessioncloselog`,
///   `maxsessionnumber`, `noofsessions`, `disablesessionresumption`,
///   `sessionignoredlog`, `sessionsallowedlog`, `sessionsdroppedlog`,
///   `sessionswhitelistedlog`, `sslsessioncache`, `closesessionaction`,
///   `maxsessions`, `sessiontype`): firewall-rule logging flags, NAT/SSL/ICAP
///   session settings and BFD session types, not credentials. Over-redacting
///   them can hide a policy rule's
///   real session-logging state from the model reviewing a write (MEC-973
///   F1).
const KEY_EXEMPTIONS: &[&str] = &[
    "continuationtoken",
    "nextpagetoken",
    "sessioninitiatelog",
    "sessioncloselog",
    "maxsessionnumber",
    "noofsessions",
    "disablesessionresumption",
    "sessionignoredlog",
    "sessionsallowedlog",
    "sessionsdroppedlog",
    "sessionswhitelistedlog",
    "sslsessioncache",
    "closesessionaction",
    "maxsessions",
    "sessiontype",
];

/// SDC's declared extensions to the shared crate's generic denylist-and-shape
/// scan: `site_config` and `cpe_config` withheld wholesale, and
/// [`KEY_EXEMPTIONS`] carved out of the denylist. See the module docs for why
/// each needs to be declared rather than handled generically.
const PROFILE: Profile = Profile::new(&["siteconfig", "cpeconfig"], KEY_EXEMPTIONS);

/// Normalize a key for comparison: lowercase and remove `_` and `-`.
///
/// Matches [`mecmcp_redact::Profile`]'s own normalization, so a key
/// comparison made locally (in
/// `spec_property_names_matching_the_denylist_are_accounted_for`) agrees with
/// how the shared crate matches [`PROFILE`]'s entries.
#[cfg(test)]
fn normalize_key(key: &str) -> String {
    key.to_ascii_lowercase()
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect()
}

/// Replace every credential-bearing value in `value`, at any depth.
///
/// `null` stays `null`: it carries no secret, and rewriting it would claim
/// one existed.
///
/// `RENDERED_CONFIG_KEYS` fields are pulled out before the generic scan runs
/// and spliced back in afterward, redacted by `redact_config_diff` instead —
/// see that function's doc comment for why.
#[must_use]
pub fn redact_secrets(mut value: Value) -> Value {
    let mut configs = Vec::new();
    walk_objects(&mut value, &mut String::new(), &mut |map, pointer| {
        take_string_fields(map, pointer, RENDERED_CONFIG_KEYS, &mut configs);
    });
    mecmcp_redact::redact_json_value_with_profile(&mut value, &PROFILE);
    for (_, _, raw) in &mut configs {
        *raw = redact_config_diff(raw);
    }
    restore_kept(value, configs)
}

/// Fields holding a rendered configuration body (policy preview, deploy and
/// template results).
const RENDERED_CONFIG_KEYS: &[&str] = &[
    "config_diff",
    "deployed_config",
    "validated_config",
    "template",
];

/// Fields that name an object rather than hold a value.
const OBJECT_NAME_KEYS: &[&str] = &[
    "name",
    "device_name",
    "policy_name",
    "rule_name",
    "profile_name",
];

/// Wraps the placeholder for a lifted name. Private Use Area, so real input
/// never carries it; not the marker [`mask_session_tokens`] uses.
const NAME_MARKER: char = '\u{E001}';

/// [`redact_secrets`] for approval views: object names, in
/// `OBJECT_NAME_KEYS` fields and XML `<name>` elements, are shown verbatim
/// so an approver can tell which objects a change touches.
///
/// Each name is swapped for an inert placeholder before the normal scan and
/// swapped back afterwards. A name the scan withholds because of where it sits
/// (under a `community` key or element, say) takes its placeholder with it and
/// stays withheld. A name shaped like a secret value is never lifted.
#[must_use]
pub fn redact_secrets_keeping_object_names(mut value: Value) -> Value {
    if value.to_string().contains(NAME_MARKER) {
        return redact_secrets(value);
    }
    let mut names = Vec::new();
    lift_warnings(&mut value, &mut names);
    walk_objects(&mut value, &mut String::new(), &mut |map, _| {
        for (key, field) in map.iter_mut() {
            let Value::String(text) = field else {
                continue;
            };
            if OBJECT_NAME_KEYS.contains(&key.as_str()) {
                if is_showable_name(text) {
                    *text = lift_name(text, &mut names);
                }
            } else if RENDERED_CONFIG_KEYS.contains(&key.as_str()) && looks_like_xml_shaped(text) {
                *text = lift_xml_names(text, &mut names);
            }
        }
    });
    let mut value = redact_secrets(value);
    restore_names(&mut value, &names);
    value
}

/// Lift the server's own write warnings, which name fields and hold no values.
/// Only at the root of an approval envelope, so a `warnings` field in SDC data
/// is scanned like any other.
fn lift_warnings(value: &mut Value, names: &mut Vec<String>) {
    if value.get("prepared_change").is_none() && value.get("plan_digest").is_none() {
        return;
    }
    let Some(Value::Array(warnings)) = value.get_mut("warnings") else {
        return;
    };
    for warning in warnings {
        if let Value::String(text) = warning
            && is_showable_name(text)
        {
            *text = lift_name(text, names);
        }
    }
}

/// A `key=value` or `key: value` string is not a plain name, whatever field
/// it sits in.
fn is_showable_name(name: &str) -> bool {
    !name.contains('=')
        && !name.contains(": ")
        && !mecmcp_redact::shape::looks_like_secret_value(name)
        && !mecmcp_redact::shape::looks_like_embedded_blob(name)
}

fn name_placeholder(index: usize) -> String {
    format!("{NAME_MARKER}{index}{NAME_MARKER}")
}

fn lift_name(name: &str, names: &mut Vec<String>) -> String {
    names.push(name.to_owned());
    name_placeholder(names.len() - 1)
}

/// Lift the text of every text-only `<name>` element.
fn lift_xml_names(xml: &str, names: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<name") {
        let tag = &rest[start + "<name".len()..];
        let text_start = tag
            .starts_with(|c: char| c == '>' || c.is_ascii_whitespace())
            .then(|| tag.find('>'))
            .flatten()
            .filter(|&end| !tag[..end].ends_with('/'))
            .map(|end| start + "<name".len() + end + 1);
        let Some(text_start) = text_start else {
            out.push_str(&rest[..start + "<name".len()]);
            rest = tag;
            continue;
        };
        out.push_str(&rest[..text_start]);
        rest = &rest[text_start..];
        if let Some(end) = rest.find('<')
            && rest[end..].starts_with("</name>")
            && is_showable_name(&rest[..end])
        {
            out.push_str(&lift_name(&rest[..end], names));
            rest = &rest[end..];
        }
    }
    out.push_str(rest);
    out
}

fn restore_names(value: &mut Value, names: &[String]) {
    match value {
        Value::String(text) if text.contains(NAME_MARKER) => {
            // One pass over the marker-delimited pieces: odd pieces are indexes.
            *text = text
                .split(NAME_MARKER)
                .enumerate()
                .map(|(piece_index, piece)| match piece_index % 2 {
                    0 => piece,
                    _ => piece
                        .parse::<usize>()
                        .ok()
                        .and_then(|index| names.get(index))
                        .map_or(REDACTED, String::as_str),
                })
                .collect();
        }
        Value::Object(map) => map.values_mut().for_each(|v| restore_names(v, names)),
        Value::Array(items) => items.iter_mut().for_each(|v| restore_names(v, names)),
        _ => {}
    }
}

/// Redact one `config_diff` body (the rendered firewall-policy preview or
/// deploy diff `prepare_sdc_policy_deploy`, `get_sdc_preview_device_result`,
/// and `get_sdc_deploy_device_result` return).
///
/// SDC renders this field as a *single line*, in one of two vendor shapes
/// depending on which endpoint produced it: `preview_device_result` always
/// requests `format=XML` (Junos NETCONF-style XML); `deploy_device_result`
/// always requests `format=CLI` (Junos `set`-command text). [`mecmcp_redact`]'s
/// generic, line-oriented scan is not shape-aware and is not safe to run
/// directly over a document rendered as a single line, so this dispatches on
/// `config_diff`'s own shape to a matching structure- or vocabulary-aware
/// redactor instead, each of which distinguishes a real secret from Junos
/// syntax that merely shares a keyword with the shared denylist:
/// - XML-shaped: [`mecmcp_redact::redact_xml_str`], which redacts only the
///   text/attributes under a denylisted *element*, not an entire sibling
///   subtree. Fails closed to [`REDACTED`] wholesale if the body does not
///   parse — this crate never guesses at malformed XML.
/// - Otherwise (Junos CLI `set`-command text): [`redact_cli_text`]. See that
///   function's doc comment for how it combines the shared crate's generic
///   scan with its Junos-specific keyword vocabulary.
///
/// The shape check happens *before* either redactor runs, never by trying
/// one and falling back on a parse error: picking the path by parse outcome
/// is a parser differential (two diffs of the same kind could take
/// different redaction paths over incidental byte content), the same
/// reasoning `mecmcp_redact::junos`'s own shape-based dispatch uses.
fn redact_config_diff(raw: &str) -> String {
    if looks_like_xml_shaped(raw) {
        if contains_doctype(raw) {
            return REDACTED.to_owned();
        }
        let scrubbed = redact_xml_comments_and_pis(raw);
        mecmcp_redact::redact_xml_str(&scrubbed).unwrap_or_else(|_| REDACTED.to_owned())
    } else {
        redact_cli_text(raw)
    }
}

/// Whether `input` contains a `<!DOCTYPE` markup declaration, ASCII
/// case-insensitive. Real SDC diffs never carry one, so its mere presence
/// fails the whole body closed rather than being scanned itself.
fn contains_doctype(input: &str) -> bool {
    input
        .as_bytes()
        .windows(9)
        .any(|w| w.eq_ignore_ascii_case(b"<!doctype"))
}

/// Blank the body of every XML comment and processing instruction before
/// the shape-aware redactor runs.
///
/// A deploy diff never legitimately carries operator content in a comment
/// or PI — Junos/SDC annotate via `<junos:comment>` elements instead — so
/// this fails closed by blanking every comment/PI body unconditionally
/// rather than trying to tell a real secret apart from a note. The sole
/// exemption is a well-formed `<?xml version="..." ...?>` declaration, and
/// only when it is the first thing in the document: see
/// [`is_xml_declaration`].
fn redact_xml_comments_and_pis(input: &str) -> String {
    redact_xml_pis(&redact_xml_comments(input))
}

fn redact_xml_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(start) = rest.find("<!--") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        let Some(end) = after.find("-->") else {
            // Unterminated comment: leave as-is, the XML parser will reject it.
            out.push_str(&rest[start..]);
            break;
        };
        out.push_str("<!--");
        out.push_str(REDACTED);
        out.push_str("-->");
        rest = &after[end + 3..];
    }
    out
}

fn redact_xml_pis(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    // Only the very first processing instruction in the document can ever
    // be the leading declaration; every later one is exempted from nothing.
    let mut can_be_declaration = true;
    loop {
        let Some(start) = rest.find("<?") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let before = &rest[..start];
        let at_document_start = can_be_declaration
            && before
                .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
                .is_empty();
        let after_marker = &rest[start + 2..];
        let Some(end) = after_marker.find("?>") else {
            // Unterminated PI: leave as-is, the XML parser will reject it.
            out.push_str(&rest[start..]);
            break;
        };
        let pi_body = &after_marker[..end];
        if at_document_start && is_xml_declaration(pi_body) {
            out.push_str(&rest[start..start + 2 + end + 2]);
        } else {
            out.push_str("<?");
            out.push_str(REDACTED);
            out.push_str("?>");
        }
        can_be_declaration = false;
        rest = &after_marker[end + 2..];
    }
    out
}

/// Whether `pi_body` (a processing instruction's content, without the
/// surrounding `<?`/`?>`) is a well-formed XML declaration: target `xml`
/// (case-insensitive), then `version="..."`, then an optional
/// `encoding="..."`, then an optional `standalone="yes"` or `standalone="no"`,
/// in that order, and nothing else. Attribute values must not themselves
/// contain whitespace, which real version/encoding/standalone values never
/// do; anything that doesn't fit this exact shape is rejected rather than
/// guessed at.
fn is_xml_declaration(pi_body: &str) -> bool {
    if pi_body.len() < 4
        || !pi_body.as_bytes()[..3].eq_ignore_ascii_case(b"xml")
        || !pi_body.as_bytes()[3].is_ascii_whitespace()
    {
        return false;
    }
    let mut tokens = pi_body[3..].split_ascii_whitespace();
    if !tokens
        .next()
        .and_then(|tok| xml_decl_attr(tok, "version"))
        .is_some_and(is_xml_decl_version)
    {
        return false;
    }
    let mut tok = tokens.next();
    if let Some(t) = tok
        && xml_decl_attr(t, "encoding").is_some_and(is_xml_decl_encoding)
    {
        tok = tokens.next();
    }
    if let Some(t) = tok {
        match xml_decl_attr(t, "standalone") {
            Some(v) if v == "yes" || v == "no" => tok = tokens.next(),
            _ => return false,
        }
    }
    tok.is_none()
}

/// Whether `tok` is exactly `name="value"` (no surrounding whitespace), and
/// if so, its value. The value itself is not validated here — each caller
/// checks the value against the attribute's own grammar
/// ([`is_xml_decl_version`], [`is_xml_decl_encoding`], or the literal
/// `"yes"`/`"no"` check for `standalone`).
fn xml_decl_attr<'a>(tok: &'a str, name: &str) -> Option<&'a str> {
    tok.strip_prefix(name)?
        .strip_prefix('=')?
        .strip_prefix('"')?
        .strip_suffix('"')
}

/// Whether `value` matches the XML declaration `VersionNum` production,
/// length-bounded: `1.` followed by 1-3 ASCII digits. Rejects anything
/// else, including a value that embeds a stray `"` from an adjacent,
/// unseparated attribute.
fn is_xml_decl_version(value: &str) -> bool {
    value.strip_prefix("1.").is_some_and(|digits| {
        !digits.is_empty() && digits.len() <= 3 && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Whether `value` matches the XML declaration `EncName` production,
/// length-bounded: an ASCII letter followed by up to 39 ASCII letters,
/// digits, `.`, `_`, or `-`. Rejects anything else, including a value that
/// embeds a stray `"` from an adjacent, unseparated attribute.
fn is_xml_decl_encoding(value: &str) -> bool {
    value.len() <= 40
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Redact a Junos CLI `set`-command `config_diff` body.
///
/// Combines two passes so that neither one's blind spot is load-bearing on
/// its own: [`mecmcp_redact::junos::redact_log_text`]'s closed, Junos-aware
/// keyword vocabulary, and the shared crate's generic denylist/shape scan as
/// a floor underneath it, the same layering
/// [`mecmcp_redact::junos::redact_log_artefact`] uses elsewhere in the
/// shared crate.
///
/// The floor's own denylist substring-matches `session`, so it cannot
/// simply run over a Junos session-logging statement like
/// `session-init`/`session-close`/`limit-session`/`session-timeout`: its
/// line-oriented scan would treat the keyword as a denylisted key and
/// redact the rest of that line, which on SDC's single-line CLI rendering
/// (see [`redact_config_diff`]'s doc comment) is the entire body.
///
/// This masks only the closed [`SESSION_TOKENS`] vocabulary with an inert
/// placeholder before the floor runs over the *whole*, unsplit body, then
/// swaps the placeholders back — everything else on a session-statement
/// line, including a real secret, still goes through the floor.
fn redact_cli_text(raw: &str) -> String {
    let (masked, originals) = mask_session_tokens(raw);
    let redacted = floor_then_junos(&masked);
    unmask_session_tokens(&redacted, &originals)
}

/// The generic denylist/shape floor, then the Junos vocabulary pass on top.
fn floor_then_junos(run: &str) -> String {
    mecmcp_redact::junos::redact_log_text(&mecmcp_redact::redact_text(run))
}

/// Closed vocabulary of Junos CLI session-logging keywords that are not
/// credentials (firewall-rule logging flags, not secrets — the CLI
/// counterpart of the JSON field names in [`KEY_EXEMPTIONS`]) but that
/// substring-match the shared crate's `session` denylist entry. Whole-word,
/// ASCII case-insensitive (see [`mask_session_tokens`]).
const SESSION_TOKENS: &[&str] = &[
    "session-init",
    "session-close",
    "limit-session",
    "session-timeout",
];

/// Marker character wrapping each placeholder [`mask_session_tokens`]
/// substitutes. Chosen from the Unicode Private Use Area, which Junos CLI
/// text never legitimately contains, so it cannot collide with real input
/// and is not itself mistaken for a secret shape by the floor.
const SESSION_TOKEN_MARKER: char = '\u{E000}';

/// Whether `c` can be part of a Junos CLI keyword, for the whole-word
/// boundary check in [`mask_session_tokens`]: letters, digits, and `-` (the
/// character Junos uses to join compound keywords like `session-init`).
fn is_keyword_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-'
}

/// Replace every whole-word, case-insensitive occurrence of a
/// [`SESSION_TOKENS`] entry in `input` with an inert placeholder
/// (`SESSION_TOKEN_MARKER`, an index, `SESSION_TOKEN_MARKER`), returning the
/// masked text and the exact original (case-preserved) substring for each
/// placeholder in order, for [`unmask_session_tokens`] to restore.
///
/// A whole-word match requires a non-keyword character (or start/end of
/// input) on both sides, so `session-init` does not match inside a longer
/// compound like `session-initiate-log` — the character following the
/// match there is `-`, which [`is_keyword_char`] counts as part of the word.
fn mask_session_tokens(input: &str) -> (String, Vec<String>) {
    let chars: Vec<char> = input.chars().collect();
    let lower: Vec<char> = input.to_ascii_lowercase().chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut originals = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let left_ok = i == 0 || !is_keyword_char(chars[i - 1]);
        let matched = left_ok.then(|| {
            SESSION_TOKENS.iter().find_map(|token| {
                let token_chars: Vec<char> = token.chars().collect();
                let end = i + token_chars.len();
                if end > lower.len() || lower[i..end] != token_chars[..] {
                    return None;
                }
                let right_ok = end == chars.len() || !is_keyword_char(chars[end]);
                right_ok.then_some(end)
            })
        });
        if let Some(Some(end)) = matched {
            originals.push(chars[i..end].iter().collect());
            out.push(SESSION_TOKEN_MARKER);
            out.push_str(&(originals.len() - 1).to_string());
            out.push(SESSION_TOKEN_MARKER);
            i = end;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    (out, originals)
}

/// Restore each placeholder [`mask_session_tokens`] substituted, from
/// `originals`, into `input`.
///
/// A placeholder that the floor's own redaction swallowed (for example a
/// real secret earlier on the same line caused the rest of the line to be
/// replaced with [`REDACTED`]) is simply absent from `input` by the time
/// this runs — there is nothing to restore, and the surrounding
/// `[REDACTED]` already covers it, so that is not a bug, just a stricter
/// redaction than the vocabulary token alone needed.
fn unmask_session_tokens(input: &str, originals: &[String]) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != SESSION_TOKEN_MARKER {
            out.push(c);
            continue;
        }
        let mut digits = String::new();
        while let Some(&d) = chars.peek() {
            if d == SESSION_TOKEN_MARKER {
                break;
            }
            digits.push(d);
            chars.next();
        }
        match (
            chars.next(),
            digits.parse::<usize>().ok().and_then(|i| originals.get(i)),
        ) {
            (Some(SESSION_TOKEN_MARKER), Some(original)) => out.push_str(original),
            _ => {
                // Malformed marker: not produced by `mask_session_tokens`,
                // so fail closed rather than guess at its meaning.
                out.push_str(REDACTED);
            }
        }
    }
    out
}

/// Whether `input` is shaped like XML: trimmed of leading whitespace and a
/// leading UTF-8 BOM (`U+FEFF`), it starts with `<` followed by an XML
/// name-start character, a `?` (`<?xml ...?>`), or a `!`
/// (`<!--`/`<!DOCTYPE`). A shape test only, not a parse — see
/// [`redact_config_diff`] for why the dispatch must not be
/// parse-outcome-based.
fn looks_like_xml_shaped(input: &str) -> bool {
    let mut chars = input
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .chars();
    chars.next() == Some('<')
        && matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || matches!(c, '_' | ':' | '?' | '!'))
}

/// IPS signature fields that hold detection patterns, not secrets.
///
/// `pattern_sets[].expression` and `pattern_sets[].pattern_members[].pattern`
/// / `.regex` are attack-matching expressions, and the useful ones are exactly
/// the strings the generic scan treats as credentials: a signature that detects
/// cleartext logins matches `password=`, one that detects key exfiltration
/// matches `-----BEGIN RSA PRIVATE KEY-----`. Measured against the generic scan
/// (#266): `.*password=.*` became `.*password=[REDACTED]`, and a private-key
/// header pattern became `[REDACTED]` outright.
const IPS_SET_PATTERN_KEYS: &[&str] = &["expression"];
const IPS_MEMBER_PATTERN_KEYS: &[&str] = &["pattern", "regex"];

/// [`redact_secrets`], except IPS detection patterns and IPS signature names
/// are returned verbatim.
///
/// Used only for IPS write results and IPS change-set details, where an
/// approver must read the exact pattern being approved: a redacted rendering
/// would show something other than what apply sends. The stored action and
/// the plan digest are never redacted either way. Every other field, including
/// a secret sitting next to a pattern, is still redacted as usual. Signature
/// names are kept for the reason [`redact_secrets_keeping_ips_signature_names`]
/// gives: the name of the signature being written (`request`, `before` and
/// `after` under `family: "signature"`) and every `ips_signature[].name`
/// reference a rule or exempt-rule write carries.
#[must_use]
pub fn redact_secrets_keeping_ips_patterns(mut value: Value) -> Value {
    let mut kept = Vec::new();
    take_ips_patterns(&mut value, &mut String::new(), &mut kept);
    take_signature_references(&mut value, &mut String::new(), &mut kept);
    take_written_signature_names(&mut value, &mut String::new(), &mut kept);
    restore_kept(redact_secrets_keeping_object_names(value), kept)
}

/// [`redact_secrets`], except IPS signature names are returned verbatim.
///
/// An IPS signature name is an identifier, not a credential field, but
/// Juniper's attack names are exactly the strings the generic line-oriented
/// scan reads as `key: value`: `SNMP:COMMUNITY:…` became
/// `SNMP:COMMUNITY[REDACTED]`, and `HTTP:STC:PASSWORD-…` became
/// `HTTP:[REDACTED]`, so distinct signatures collapsed to one string and an
/// IDP log could not be matched to its signature (#277).
///
/// `signature_objects` says whether the response *is* IPS signatures (a
/// `get_sdc_resource` object, or the `items` of a `list_sdc_resources` page,
/// for `ips_signatures`): their own top-level `name` is kept. Either way, every
/// `ips_signature[].name` reference (IPS rules and exempt rules) is kept.
/// Nothing else is exempt: a signature's `description`, a rule's own `name`,
/// and every other field are scanned as usual.
#[must_use]
pub fn redact_secrets_keeping_ips_signature_names(
    mut value: Value,
    signature_objects: bool,
) -> Value {
    let mut kept = Vec::new();
    if signature_objects {
        take_signature_object_names(&mut value, &mut kept);
    }
    take_signature_references(&mut value, &mut String::new(), &mut kept);
    restore_kept(redact_secrets(value), kept)
}

/// Splice fields lifted out by the `take_*` helpers back in after the generic
/// scan, so it never saw them.
fn restore_kept(mut value: Value, kept: Vec<(String, String, String)>) -> Value {
    for (parent, key, field) in kept {
        if let Some(Value::Object(map)) = value.pointer_mut(&parent) {
            map.insert(key, Value::String(field));
        }
    }
    value
}

/// Lift the `name` of a signature object, or of each signature in a list
/// page's `items`.
fn take_signature_object_names(value: &mut Value, out: &mut Vec<(String, String, String)>) {
    let Value::Object(map) = value else {
        return;
    };
    if let Some(Value::Array(items)) = map.get_mut("items") {
        for (index, item) in items.iter_mut().enumerate() {
            if let Value::Object(item_map) = item {
                take_string_fields(item_map, &format!("/items/{index}"), &["name"], out);
            }
        }
    } else {
        take_string_fields(map, "", &["name"], out);
    }
}

/// Lift `name` from every `ips_signature[]` entry at any depth: the
/// `{uuid, name}` signature references IPS rules and exempt rules carry.
fn take_signature_references(
    value: &mut Value,
    pointer: &mut String,
    out: &mut Vec<(String, String, String)>,
) {
    walk_objects(value, pointer, &mut |map, pointer| {
        if let Some(Value::Array(references)) = map.get_mut("ips_signature") {
            for (index, reference) in references.iter_mut().enumerate() {
                if let Value::Object(reference_map) = reference {
                    let parent = format!("{pointer}/ips_signature/{index}");
                    take_string_fields(reference_map, &parent, &["name"], out);
                }
            }
        }
    });
}

/// Lift the `name` of the signature an IPS write targets: `request`, `before`
/// and `after` of any object marked `family: "signature"` (the prepared
/// change, and an apply result's `plan`).
fn take_written_signature_names(
    value: &mut Value,
    pointer: &mut String,
    out: &mut Vec<(String, String, String)>,
) {
    walk_objects(value, pointer, &mut |map, pointer| {
        if map.get("family").and_then(Value::as_str) != Some("signature") {
            return;
        }
        for side in ["request", "before", "after"] {
            if let Some(Value::Object(signature)) = map.get_mut(side) {
                take_string_fields(signature, &format!("{pointer}/{side}"), &["name"], out);
            }
        }
    });
}

/// Call `visit` on every object in `value`, depth first, with its JSON
/// Pointer. `visit` runs before the object's children are walked.
fn walk_objects(
    value: &mut Value,
    pointer: &mut String,
    visit: &mut dyn FnMut(&mut serde_json::Map<String, Value>, &str),
) {
    match value {
        Value::Object(map) => {
            visit(map, pointer);
            for (key, child) in map.iter_mut() {
                let mark = pointer.len();
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                walk_objects(child, pointer, visit);
                pointer.truncate(mark);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                let mark = pointer.len();
                pointer.push('/');
                pointer.push_str(&index.to_string());
                walk_objects(item, pointer, visit);
                pointer.truncate(mark);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Remove every string IPS pattern field under any `pattern_sets` array,
/// recording `(parent pointer, key, value)` so it can be restored after the
/// generic scan has run without ever seeing it.
fn take_ips_patterns(
    value: &mut Value,
    pointer: &mut String,
    out: &mut Vec<(String, String, String)>,
) {
    walk_objects(value, pointer, &mut |map, pointer| {
        let Some(Value::Array(sets)) = map.get_mut("pattern_sets") else {
            return;
        };
        for (set_index, set) in sets.iter_mut().enumerate() {
            let Value::Object(set_map) = set else {
                continue;
            };
            let set_pointer = format!("{pointer}/pattern_sets/{set_index}");
            take_string_fields(set_map, &set_pointer, IPS_SET_PATTERN_KEYS, out);
            if let Some(Value::Array(members)) = set_map.get_mut("pattern_members") {
                for (member_index, member) in members.iter_mut().enumerate() {
                    if let Value::Object(member_map) = member {
                        let member_pointer =
                            format!("{set_pointer}/pattern_members/{member_index}");
                        take_string_fields(
                            member_map,
                            &member_pointer,
                            IPS_MEMBER_PATTERN_KEYS,
                            out,
                        );
                    }
                }
            }
        }
    });
}

fn take_string_fields(
    map: &mut serde_json::Map<String, Value>,
    parent: &str,
    keys: &[&str],
    out: &mut Vec<(String, String, String)>,
) {
    for key in keys {
        if matches!(map.get(*key), Some(Value::String(_)))
            && let Some(Value::String(pattern)) = map.remove(*key)
        {
            out.push((parent.to_owned(), (*key).to_owned(), pattern));
        }
    }
}

/// Whether `value` carries the [`REDACTED`] marker in any string, at any depth.
///
/// The shared crate's free-text scan can rewrite only part of a string (for
/// example `"... token rotation owner=netops"` becomes `"... token
/// [REDACTED]"`), so this checks for the marker as a substring rather than
/// requiring the whole string to equal it. Every write path must call this on
/// the caller-supplied request body and refuse the write if it returns
/// `true`: a model that echoes back a value it read through
/// [`redact_secrets`] without re-reading it out-of-band would otherwise write
/// the literal placeholder over the real field.
#[must_use]
pub fn contains_redaction_marker(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains(REDACTED),
        Value::Object(map) => map.values().any(contains_redaction_marker),
        Value::Array(items) => items.iter().any(contains_redaction_marker),
        _ => false,
    }
}

/// Redact license keys in an RMA state response.
///
/// Replaces each element of the top-level `missing_licenses` array with the
/// REDACTED marker, preserving array length so the count stays visible. The
/// spec describes `missing_licenses` as "Array of license keys that are missing",
/// so the keys are the array VALUES, not object keys.
///
/// Fails closed: if `missing_licenses` is present but not an array (API
/// regression), the entire value is replaced with REDACTED. `null` stays `null`.
///
/// Other fields are left untouched. This is SDC-specific business logic
/// (license keys, not credentials), so it stays local rather than moving to
/// the shared crate.
#[must_use]
pub fn redact_rma_state(mut value: Value) -> Value {
    if let Some(obj) = value.as_object_mut()
        && let Some(licenses) = obj.get_mut("missing_licenses")
    {
        if let Some(arr) = licenses.as_array_mut() {
            for item in arr.iter_mut() {
                *item = Value::String(REDACTED.to_owned());
            }
        } else if !licenses.is_null() {
            // Fail closed: non-array, non-null → replace wholesale
            *licenses = Value::String(REDACTED.to_owned());
        }
    }
    value
}

/// Clamp a string to a maximum length (in bytes), keeping only ASCII
/// printable graphic characters and spaces.
///
/// This is an allowlist, not a control-character blacklist: the upstream
/// value is an enum-like token, so dropping everything outside
/// `is_ascii_graphic() || ' '` also removes bidi/format characters (for
/// example U+202E RIGHT-TO-LEFT OVERRIDE, Unicode category Cf, which
/// `char::is_control` does not flag) and ANSI escape sequences, not just
/// C0/C1 control bytes.
fn clamp_and_sanitize(s: &str, max_len: usize) -> String {
    let mut result = String::new();
    let mut len = 0;
    for c in s.chars() {
        if !(c.is_ascii_graphic() || c == ' ') {
            continue;
        }
        if len + c.len_utf8() > max_len {
            break;
        }
        len += c.len_utf8();
        result.push(c);
    }
    result
}

/// Raw `device_config_state` tokens the vendored SDC spec documents as
/// in-sync. `Device.device_config_state` is an unconstrained string and
/// names no in-sync token, so this list is empty and [`apply_oob_drift`]
/// does not emit `state: "none"`. Add a token here only after the spec
/// documents it.
const DOCUMENTED_IN_SYNC_DEVICE_CONFIG_STATE: &[&str] = &[];

/// Static limit carried on every `oob_drift` block. No device data.
const OOB_DRIFT_ADVISORY: &str = "state \"none\" is reserved for a documented in-sync device_config_state value. The vendored spec names no such token. \"not_reported\" means the field was absent. An absent field does not prove the device matches SDC, and neither does device_sync_status IN_SYNC. Compare the device's committed configuration with SDC's policy.";

fn is_documented_in_sync_device_config_state(raw: &str) -> bool {
    DOCUMENTED_IN_SYNC_DEVICE_CONFIG_STATE.contains(&raw)
}

/// Apply oob_drift computation to a device value.
///
/// Computes an advisory oob_drift block based on the device_config_state field:
/// - absent -> state: "not_reported"
/// - a documented in-sync token -> state: "none" (raw value preserved).
///   No such token is documented yet, so this state is not emitted.
/// - `"OUT_OF_BAND_CHANGED"` -> state: "out_of_band_changed" (raw value preserved)
/// - any other string -> state: "unknown" (raw value preserved)
/// - present but not a string -> state: "unknown" (no raw value to report)
///
/// `"none"` is never the default. The block contains only advisory text; no
/// device configuration.
#[must_use]
pub fn apply_oob_drift(mut value: Value) -> Value {
    use serde_json::Map;

    if let Some(obj) = value.as_object_mut() {
        // Matched against the field's `Value`, not a `&str` projection, so a
        // present-but-non-string field stays distinct from an absent field.
        let (state, safe_raw) = match obj.get("device_config_state") {
            None => ("not_reported", None),
            Some(Value::String(s)) if s == "OUT_OF_BAND_CHANGED" => {
                ("out_of_band_changed", Some(clamp_and_sanitize(s, 256)))
            }
            Some(Value::String(s)) if is_documented_in_sync_device_config_state(s) => {
                ("none", Some(clamp_and_sanitize(s, 256)))
            }
            Some(Value::String(s)) => ("unknown", Some(clamp_and_sanitize(s, 256))),
            Some(_) => ("unknown", None),
        };

        // Build the oob_drift block
        let mut oob_drift = Map::new();

        oob_drift.insert("state".to_string(), Value::String(state.to_string()));
        oob_drift.insert(
            "raw_device_config_state".to_string(),
            safe_raw.map_or(Value::Null, Value::String),
        );
        oob_drift.insert("resolution_available_here".to_string(), Value::Bool(false));
        oob_drift.insert(
            "advisory".to_string(),
            Value::String(OOB_DRIFT_ADVISORY.to_string()),
        );

        // resolution_paths - always the portal action
        let mut portal_path = Map::new();
        portal_path.insert("action".to_string(), Value::String("portal".to_string()));
        portal_path.insert(
            "where".to_string(),
            Value::String("SDC portal → Devices → Resolve out-of-band changes".to_string()),
        );
        portal_path.insert(
            "accept_means".to_string(),
            Value::String(
                "SDC imports the device's change; the device is not modified".to_string(),
            ),
        );
        portal_path.insert(
            "reject_means".to_string(),
            Value::String(
                "the change is DELETED from the device; SDC never held a copy".to_string(),
            ),
        );
        let resolution_paths = vec![Value::Object(portal_path)];
        oob_drift.insert(
            "resolution_paths".to_string(),
            Value::Array(resolution_paths),
        );

        // not_a_remedy - list actions that don't resolve this
        let not_a_remedy = vec![Value::String(
            "apply_sdc_device_inventory_sync — inventory only, leaves this state untouched"
                .to_string(),
        )];
        oob_drift.insert("not_a_remedy".to_string(), Value::Array(not_a_remedy));

        obj.insert("oob_drift".to_string(), Value::Object(oob_drift));
    }
    value
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #[test]
    fn paging_tokens_survive_redaction() {
        // Percy B1 (MEC-440): the compound `*token` match redacted #172's
        // ListPage.continuation_token, breaking paging past page 1. The
        // shared mecmcp-redact crate has the identical `token` substring on
        // its denylist, so the key exemption must still hold.
        let items: Vec<Value> = (0..2)
            .map(|i| serde_json::json!({ "id": i, "blob": "x".repeat(40 * 1024) }))
            .collect();
        let page = crate::paging::page_list(
            &serde_json::json!({ "versions": items }),
            "versions",
            None,
            None,
            64 * 1024,
        )
        .expect("page");
        let token = page.continuation_token.clone().expect("a next page");
        let redacted = redact_secrets(serde_json::to_value(&page).expect("serialize"));
        assert_eq!(redacted["continuation_token"], Value::String(token));

        let upstream = redact_secrets(serde_json::json!({
            "nextPageToken": "abc", "accessToken": "QQsecret"
        }));
        assert_eq!(upstream["nextPageToken"], "abc");
        assert_eq!(upstream["accessToken"], REDACTED);
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn icap_server_passwords_are_redacted_in_a_list_envelope() {
        let listed = json!({"items": [{
            "uuid": "u1", "name": "icap", "host": "10.0.0.1",
            "password_ascii": "hunter2", "password_base64": "aHVudGVyMg=="
        }], "count": 1});
        let out = redact_secrets(listed);
        assert_eq!(out["items"][0]["password_ascii"], REDACTED);
        assert_eq!(out["items"][0]["password_base64"], REDACTED);
        assert_eq!(out["items"][0]["host"], "10.0.0.1");
        assert_eq!(out["count"], 1);
    }

    #[test]
    fn nested_site_psk_and_config_body_are_redacted() {
        let site = json!({"site": {"site_name": "s1", "cpe_devices": [{
            "name": "cpe",
            "cpe_config": {"body": "...pre-shared-key...", "format": "set"},
            "mist_config": {"pre_shared_key": "k"},
            "cpe_interfaces": [{
                "psk": "shared", "ike_id": "id",
                "site_config": {"body": "set security ike ... pre-shared-key", "format": "set"}
            }]
        }]}});
        let out = redact_secrets(site);
        let device = &out["site"]["cpe_devices"][0];
        assert_eq!(device["cpe_config"], REDACTED);
        assert_eq!(device["mist_config"]["pre_shared_key"], REDACTED);
        let iface = &device["cpe_interfaces"][0];
        assert_eq!(iface["psk"], REDACTED);
        assert_eq!(iface["site_config"], REDACTED);
        assert_eq!(iface["ike_id"], "id");
    }

    /// A one-line XML `config_diff` with a `<session-init/>` element must
    /// not lose everything after it, including a later `operation="delete"`
    /// entry — the preview exists to show deletes. A `create` policy whose
    /// `then log` clause uses `session-init`, followed by a `delete` policy.
    #[test]
    fn config_diff_xml_session_init_does_not_swallow_a_later_delete() {
        let config_diff = concat!(
            "<policy operation=\"create\"><name>BLOCK-SHOPPING-KALI</name>",
            "<then><log><session-init/><session-close/></log><deny/></then></policy>",
            "<policy operation=\"delete\"><name>OLD-RULE</name></policy>",
        );
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(
            redacted.contains(r#"operation="delete""#),
            "the delete entry after session-init must survive: {redacted}"
        );
        assert!(
            redacted.contains("OLD-RULE"),
            "the deleted rule's name must survive: {redacted}"
        );
        assert!(
            redacted.contains("session-init") && redacted.contains("session-close"),
            "session-init/session-close are not secrets and must survive: {redacted}"
        );
    }

    /// The same XML `config_diff` shape, but with a real secret
    /// (`pre-shared-key`) alongside the non-secret `session-init` element:
    /// the secret must still be redacted structurally.
    #[test]
    fn config_diff_xml_still_redacts_a_real_secret_alongside_session_init() {
        let config_diff = concat!(
            "<policy operation=\"create\"><name>P1</name>",
            "<then><log><session-init/></log></then></policy>",
            "<ike><pre-shared-key><ascii-text>QQsupersecret1</ascii-text></pre-shared-key></ike>",
        );
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(
            !redacted.contains("QQsupersecret1"),
            "the real secret must be redacted: {redacted}"
        );
        assert!(
            redacted.contains("session-init"),
            "session-init must survive: {redacted}"
        );
    }

    /// Comment bodies are blanked: a secret hidden inside one must not
    /// survive.
    #[test]
    fn config_diff_xml_comment_body_is_redacted() {
        let config_diff = "<configuration><!-- password: QQsupersecret1 --><a/></configuration>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(
            !redacted.contains("QQsupersecret1"),
            "a secret inside a comment must be redacted: {redacted}"
        );
        assert!(
            redacted.contains("<a/>"),
            "content outside the comment must survive: {redacted}"
        );
    }

    /// A secret hidden in a non-declaration processing instruction must not
    /// survive.
    #[test]
    fn config_diff_xml_processing_instruction_body_is_redacted() {
        let config_diff = "<configuration><?note password: QQsupersecret2?><a/></configuration>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(
            !redacted.contains("QQsupersecret2"),
            "a secret inside a PI must be redacted: {redacted}"
        );
        assert!(
            redacted.contains("<a/>"),
            "content outside the PI must survive: {redacted}"
        );
    }

    /// The leading `<?xml ...?>` declaration must survive untouched — it
    /// never carries operator content.
    #[test]
    fn config_diff_xml_declaration_survives_comment_and_pi_scrubbing() {
        let config_diff =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><configuration><a/></configuration>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(
            redacted.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
            "the xml declaration must survive unchanged: {redacted}"
        );
    }

    /// The declaration exemption requires the PI body to match the
    /// declaration shape exactly (`version="..."`, optional
    /// `encoding`/`standalone`, and nothing else). A leading `<?xml ...?>`
    /// PI with an extra attribute does not match that shape and must be
    /// blanked, even though it is first in the document.
    #[test]
    fn config_diff_xml_declaration_exemption_rejects_extra_attributes() {
        let config_diff =
            "<?xml version=\"1.0\" note=\"password: PWZZ30\"?><configuration><a/></configuration>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PWZZ30"), "got: {redacted}");
    }

    /// A PI naming the `xml` target that appears after other content is not
    /// the leading declaration and must be blanked, regardless of its body.
    #[test]
    fn config_diff_xml_pi_naming_xml_target_mid_document_is_redacted() {
        let config_diff = "<configuration><a/><?xml password: PWZZ31?></configuration>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PWZZ31"), "got: {redacted}");
    }

    /// The `xml` target match is case-insensitive for the exemption check,
    /// same as the shape it must still satisfy.
    #[test]
    fn config_diff_xml_declaration_target_match_is_case_insensitive_but_still_shape_checked() {
        let config_diff = "<?XML version=\"1.0\" note=\"password: PWZZ32\"?><configuration/>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PWZZ32"), "got: {redacted}");
    }

    /// An unseparated extra attribute that runs into `version`'s closing
    /// quote must not smuggle a value through the exemption: the merged
    /// token's value doesn't match the version grammar, so it is blanked.
    #[test]
    fn config_diff_xml_declaration_version_rejects_unseparated_attribute() {
        let config_diff = "<?xml version=\"1.0\"password=\"PWZZ51\"?><configuration/>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PWZZ51"), "got: {redacted}");
    }

    /// `encoding`'s value must match the XML `EncName` shape; a value that
    /// doesn't must not survive just because it sits inside an otherwise
    /// well-formed declaration.
    #[test]
    fn config_diff_xml_declaration_encoding_value_is_shape_checked() {
        let config_diff = "<?xml version=\"1.0\" encoding=\"password:PWZZ52\"?><configuration/>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PWZZ52"), "got: {redacted}");
    }

    /// `version`'s value must match the `VersionNum` shape; an opaque value
    /// that happens to be attached to an otherwise well-formed declaration
    /// must not survive.
    #[test]
    fn config_diff_xml_declaration_version_value_is_shape_checked() {
        let config_diff = "<?xml version=\"PWZZ50\"?><configuration/>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PWZZ50"), "got: {redacted}");
    }

    /// A `<!DOCTYPE` anywhere in the body fails the whole `config_diff`
    /// closed: its internal subset can carry arbitrary text that neither
    /// the comment/PI scrubbing pass nor the shared crate's element/
    /// attribute scan covers, and real SDC diffs never carry one.
    #[test]
    fn config_diff_xml_doctype_fails_closed_to_wholesale_redaction() {
        let config_diff =
            "<!DOCTYPE a [<!ENTITY n \"password: PWZZ54\">]><configuration><a/></configuration>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        assert_eq!(out["config_diff"], REDACTED);
    }

    /// Same as above, but after a valid leading declaration — the DOCTYPE
    /// check must not be skipped just because the declaration exemption
    /// already matched.
    #[test]
    fn config_diff_xml_doctype_after_declaration_fails_closed() {
        let config_diff = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY n \"password: PWZZ54\">]><configuration/>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        assert_eq!(out["config_diff"], REDACTED);
    }

    /// Malformed XML fails closed: the whole `config_diff` body is withheld
    /// rather than guessed at or passed through unredacted.
    #[test]
    fn config_diff_malformed_xml_fails_closed_to_wholesale_redaction() {
        let out = redact_secrets(json!({ "config_diff": "<policy><unclosed>" }));
        assert_eq!(out["config_diff"], REDACTED);
    }

    /// `config_diff` nested under `device_results[*]` — the shape
    /// `prepare_sdc_policy_deploy`'s batch preview returns — must be found
    /// and redacted the same way as the top-level, single-device shape.
    #[test]
    fn config_diff_nested_under_device_results_array_is_redacted() {
        let config_diff = concat!(
            "<policy operation=\"create\"><then><log><session-init/></log></then></policy>",
            "<policy operation=\"delete\"><name>OLD</name></policy>",
        );
        let out = redact_secrets(json!({
            "device_results": [
                { "device_id": "d1", "config_diff": config_diff },
                { "device_id": "d2", "config_diff": "<policy/>" },
            ]
        }));
        let first = out["device_results"][0]["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(first.contains(r#"operation="delete""#), "got: {first}");
        assert!(first.contains("session-init"), "got: {first}");
        assert_eq!(out["device_results"][0]["device_id"], "d1");
        assert_eq!(out["device_results"][1]["config_diff"], "<policy/>");
    }

    /// The CLI-text counterpart: `deploy_device_result` always requests
    /// `format=CLI`, so its `config_diff` is Junos `set`-command text, not
    /// XML. `then log session-init;`/`limit-session X` must survive; a real
    /// secret statement must not.
    #[test]
    fn config_diff_cli_text_session_words_survive_but_a_real_secret_is_redacted() {
        let config_diff = "set security policies ... then log session-init session-close\n\
             set security screen ids-option X limit-session destination-ip-based 1000\n\
             set security flow session-timeout 60\n\
             set system root-authentication encrypted-password \"$9$QQfakehash\""; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(redacted.contains("session-init"), "got: {redacted}");
        assert!(redacted.contains("session-close"), "got: {redacted}");
        assert!(redacted.contains("limit-session"), "got: {redacted}");
        assert!(redacted.contains("session-timeout"), "got: {redacted}");
        assert!(
            !redacted.contains("QQfakehash"),
            "the real secret must still be redacted: {redacted}"
        );
    }

    /// The generic floor's PEM-block handling must still run on a CLI-text
    /// `config_diff`, not just the closed Junos vocabulary — a PEM body is
    /// not a shape `redact_log_text` alone knows about.
    ///
    /// The PEM header/footer are assembled from two fragments at runtime
    /// (`pem_header`), not written as one literal: a literal
    /// `-----BEGIN ... PRIVATE KEY-----` line, even with a fabricated body,
    /// trips static secret scanners (Trivy's filesystem scan) that match on
    /// the marker text alone — the same reason `private_key_is_redacted`
    /// below uses a non-PEM-shaped placeholder instead of a real PEM body.
    #[test]
    fn config_diff_cli_text_pem_block_is_redacted() {
        fn pem_header(kind: &str, end: bool) -> String {
            format!("-----{} {kind}-----", if end { "END" } else { "BEGIN" })
        }
        let config_diff = format!(
            "set security ike policy IKE-1 proposal-set basic\n{}\n\
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n{}\n\
             set security ike policy IKE-1 mode main",
            pem_header("RSA PRIVATE KEY", false),
            pem_header("RSA PRIVATE KEY", true),
        );
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(
            !redacted.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "the PEM key body must be redacted: {redacted}"
        );
        assert!(
            redacted.contains(&pem_header("RSA PRIVATE KEY", false)),
            "the PEM header is not secret and must survive: {redacted}"
        );
    }

    /// A Junos secret statement outside the closed `redact_log_text`
    /// vocabulary must still be caught by the generic floor.
    #[test]
    fn config_diff_cli_text_non_vocabulary_secret_keywords_are_redacted() {
        let config_diff = "set services ssl initiation-profile p1 passphrase PASSZZ1\n\
             set system services rest api-token TOKZZ1\n\
             SET SECURITY IKE PROPOSAL P1 PRE-SHARED-KEY ASCII-TEXT PSKZZ3";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PASSZZ1"), "got: {redacted}");
        assert!(!redacted.contains("TOKZZ1"), "got: {redacted}");
        assert!(!redacted.contains("PSKZZ3"), "got: {redacted}");
    }

    /// A URL-embedded credential and a `password:`/JSON-style key-value pair
    /// are shapes the closed Junos vocabulary does not look for at all, but
    /// the generic floor does.
    #[test]
    fn config_diff_cli_text_url_and_keyvalue_credentials_are_redacted() {
        let config_diff = "set system syslog host x structured-data\n\
             # upstream source url https://user:URLPWZZ1@host/x\n\
             password: PWZZ1";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("URLPWZZ1"), "got: {redacted}");
        assert!(!redacted.contains("PWZZ1"), "got: {redacted}");
    }

    /// A single-line CLI `config_diff` (SDC's declared `format=CLI`
    /// deploy-diff rendering) carrying a session-logging statement alongside
    /// several non-vocabulary secrets must still have every secret redacted.
    #[test]
    fn config_diff_cli_single_line_session_token_does_not_disable_the_floor() {
        let config_diff = "set security policies p1 then log session-init \
             set services ssl initiation-profile p1 passphrase PASSZZ10 \
             set system services rest api-token TOKZZ10 \
             source url https://user:URLPWZZ10@host/x \
             password: PWZZ10";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(redacted.contains("session-init"), "got: {redacted}");
        assert!(!redacted.contains("PASSZZ10"), "got: {redacted}");
        assert!(!redacted.contains("TOKZZ10"), "got: {redacted}");
        assert!(!redacted.contains("URLPWZZ10"), "got: {redacted}");
        assert!(!redacted.contains("PWZZ10"), "got: {redacted}");
    }

    /// A multi-line body where only an *object name* contains `session` —
    /// not a session-logging statement at all — must not shield a real
    /// secret sitting on that same line.
    #[test]
    fn config_diff_cli_session_named_object_does_not_shield_a_passphrase_on_the_same_line() {
        let config_diff = "set services ssl initiation-profile session-prof passphrase PASSZZ11\n\
             set system root-authentication encrypted-password \"$9$QQfakehash2\""; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PASSZZ11"), "got: {redacted}");
        assert!(!redacted.contains("QQfakehash2"), "got: {redacted}");
    }

    /// A leading UTF-8 BOM (`U+FEFF`) must not stop malformed XML from
    /// taking this crate's fail-closed XML policy.
    #[test]
    fn config_diff_bom_prefixed_malformed_xml_fails_closed_to_wholesale_redaction() {
        let out = redact_secrets(json!({ "config_diff": "\u{feff}<policy><unclosed>" }));
        assert_eq!(out["config_diff"], REDACTED);
    }

    /// A `config_diff` that is not XML-shaped by [`looks_like_xml_shaped`]
    /// (it does not start with `<`) but still carries an embedded XML secret
    /// element later on must not have that element pass through just
    /// because it took the CLI path.
    #[test]
    fn config_diff_non_xml_shaped_body_with_embedded_secret_element_is_redacted() {
        let config_diff = "Warning: preview truncated\n\
             <a><pre-shared-key><ascii-text>PSKZZW</ascii-text></pre-shared-key></a>";
        let out = redact_secrets(json!({ "config_diff": config_diff }));
        let redacted = out["config_diff"]
            .as_str()
            .expect("config_diff is a string");
        assert!(!redacted.contains("PSKZZW"), "got: {redacted}");
    }

    #[test]
    fn key_match_is_case_insensitive_and_null_is_left_alone() {
        let out = redact_secrets(json!({"PSK": "x", "password": null}));
        assert_eq!(out["PSK"], REDACTED);
        assert!(out["password"].is_null());
    }

    #[test]
    fn a_value_without_credentials_is_unchanged() {
        let original = json!({"items": [{"name": "a", "keysize": "2048"}]});
        assert_eq!(redact_secrets(original.clone()), original);
    }

    #[test]
    fn camel_case_and_hyphenated_keys_are_redacted() {
        let out = redact_secrets(json!({
            "preSharedKey": "secret1",
            "cpeConfig": {"body": "config"},
            "siteConfig": {"format": "set"},
            "passwordBase64": "c2VjcmV0",
            "keysize": "2048",
            "pskHint": "over-redacted-on-purpose"
        }));
        assert_eq!(out["preSharedKey"], REDACTED);
        assert_eq!(out["cpeConfig"], REDACTED);
        assert_eq!(out["siteConfig"], REDACTED);
        assert_eq!(out["passwordBase64"], REDACTED);
        // Unrelated to any denylisted term: survives.
        assert_eq!(out["keysize"], "2048");
        // Unlike the old hand-rolled denylist (which deliberately excluded
        // `psk` from compound matching), the shared crate's `psk` denylist
        // entry substring-matches `pskHint` too. Over-redaction is the
        // shared crate's documented, accepted direction to be wrong in.
        assert_eq!(out["pskHint"], REDACTED);
    }

    #[test]
    fn secret_key_is_redacted() {
        let out = redact_secrets(json!({"secret": "hunter2", "name": "a"}));
        assert_eq!(out["secret"], REDACTED);
        assert_eq!(out["name"], "a");
    }

    #[test]
    fn token_key_is_redacted() {
        let out = redact_secrets(json!({"token": "abc123", "name": "a"}));
        assert_eq!(out["token"], REDACTED);
        assert_eq!(out["name"], "a");
    }

    #[test]
    fn api_key_is_redacted() {
        let out = redact_secrets(json!({"api_key": "abc123", "apiKey": "def456", "name": "a"}));
        assert_eq!(out["api_key"], REDACTED);
        assert_eq!(out["apiKey"], REDACTED);
        assert_eq!(out["name"], "a");
    }

    #[test]
    fn private_key_is_redacted() {
        // A synthetic, non-PEM-shaped placeholder: a real PEM body here trips
        // the full-history Gitleaks scan on every future squash merge (a new
        // commit SHA needs a new `.gitleaksignore` entry each time).
        let out = redact_secrets(json!({
            "private_key": "synthetic-private-key-material",
            "public_key_algorithm": "rsa"
        }));
        assert_eq!(out["private_key"], REDACTED);
        // Public key metadata is not a secret and must survive.
        assert_eq!(out["public_key_algorithm"], "rsa");
    }

    #[test]
    fn community_string_is_redacted() {
        let out = redact_secrets(json!({"community": "public", "name": "a"}));
        assert_eq!(out["community"], REDACTED);
        assert_eq!(out["name"], "a");
    }

    /// Compound key names, which never equal a shared-crate denylist entry
    /// exactly, are still caught by its prefix/suffix substring match.
    #[test]
    fn compound_credential_key_names_are_redacted() {
        let out = redact_secrets(json!({
            "accessToken": "a",
            "authToken": "b",
            "apiToken": "c",
            "clientSecret": "d",
            "snmpCommunity": "e",
            "communityString": "f",
            "privateKeyPem": "g",
            "current_password": "h",
            "name": "unaffected",
        }));
        for key in [
            "accessToken",
            "authToken",
            "apiToken",
            "clientSecret",
            "snmpCommunity",
            "communityString",
            "privateKeyPem",
            "current_password",
        ] {
            assert_eq!(out[key], REDACTED, "{key} should be redacted");
        }
        assert_eq!(out["name"], "unaffected");
    }

    /// Proves IPS/ECF-shaped output is still redacted after the shared-crate
    /// migration (MEC-345 closed the local gap; MEC-14 H1b swapped the
    /// backend). Before MEC-345, IPS/ECF handlers called plain `finish` and
    /// skipped redaction entirely.
    #[test]
    fn ips_and_ecf_shaped_responses_are_redacted() {
        let ips_rule = json!({
            "uuid": "r1",
            "name": "block-scan",
            "community": "public",
            "action": "drop"
        });
        let out = redact_secrets(ips_rule);
        assert_eq!(out["community"], REDACTED);
        assert_eq!(out["action"], "drop");

        let ecf_rule_set = json!({
            "items": [{"uuid": "s1", "name": "blocklist", "token": "ecf-abc123"}],
            "count": 1
        });
        let out = redact_secrets(ecf_rule_set);
        assert_eq!(out["items"][0]["token"], REDACTED);
        assert_eq!(out["items"][0]["name"], "blocklist");
        assert_eq!(out["count"], 1);
    }

    #[test]
    fn rma_state_missing_licenses_are_redacted() {
        let state = json!({
            "device_id": "dev1",
            "rma_state": "ACTIVE",
            "missing_licenses": ["LIC-KEY-123", "LIC-KEY-456", "LIC-KEY-789"],
            "other_field": "untouched"
        });
        let out = redact_rma_state(state);
        assert_eq!(
            out["missing_licenses"]
                .as_array()
                .expect("missing_licenses should be an array")
                .len(),
            3
        );
        assert_eq!(out["missing_licenses"][0], REDACTED);
        assert_eq!(out["missing_licenses"][1], REDACTED);
        assert_eq!(out["missing_licenses"][2], REDACTED);
        assert_eq!(out["device_id"], "dev1");
        assert_eq!(out["other_field"], "untouched");
    }

    #[test]
    fn rma_state_without_missing_licenses_is_unchanged() {
        let state = json!({"device_id": "dev1", "rma_state": "ACTIVE"});
        let out = redact_rma_state(state.clone());
        assert_eq!(out, state);
    }

    #[test]
    fn rma_state_empty_missing_licenses_stays_empty() {
        let state = json!({"missing_licenses": []});
        let out = redact_rma_state(state);
        assert_eq!(
            out["missing_licenses"]
                .as_array()
                .expect("missing_licenses should be an array")
                .len(),
            0
        );
    }

    #[test]
    fn rma_state_non_array_missing_licenses_is_redacted() {
        // Fail closed: if missing_licenses is a string (API regression), redact it
        let state = json!({"device_id": "dev1", "missing_licenses": "LIC-KEY-MALFORMED"});
        let out = redact_rma_state(state);
        assert_eq!(out["missing_licenses"], REDACTED);
        assert_eq!(out["device_id"], "dev1");
    }

    #[test]
    fn rma_state_null_missing_licenses_stays_null() {
        // null carries no secret, so leave it alone
        let state = json!({"device_id": "dev1", "missing_licenses": null});
        let out = redact_rma_state(state);
        assert!(out["missing_licenses"].is_null());
        assert_eq!(out["device_id"], "dev1");
    }

    /// Percy F1 (MEC-973): the shared denylist's `session` substring caught
    /// firewall-rule logging flags and NAT/SSL/ICAP session settings that are
    /// not credentials. Over-redacting them hides a policy rule's real
    /// logging state from the model reviewing a write.
    #[test]
    fn session_logging_and_related_fields_survive_redaction() {
        let out = redact_secrets(json!({
            "session_initiate_log": true,
            "session_close_log": false,
            "max_session_number": 12,
            "no_of_sessions": 3,
            "disable_session_resumption": false,
            "session_ignored_log": true,
            "sessions_allowed_log": true,
            "sessions_dropped_log": true,
            "sessions_white_listed_log": true,
            "ssl_session_cache": "enabled",
            "close_session_action": "drop",
            "max_sessions": 100,
            "session_id": "still-a-secret"
        }));
        for key in [
            "session_initiate_log",
            "session_close_log",
            "max_session_number",
            "no_of_sessions",
            "disable_session_resumption",
            "session_ignored_log",
            "sessions_allowed_log",
            "sessions_dropped_log",
            "sessions_white_listed_log",
            "ssl_session_cache",
            "close_session_action",
            "max_sessions",
        ] {
            assert_ne!(
                out[key],
                Value::String(REDACTED.to_owned()),
                "{key} should not be redacted"
            );
        }
        // Only the exempted names above survive; an unlisted `session*` field
        // must still be caught by the shared crate's denylist.
        assert_eq!(out["session_id"], REDACTED);
    }

    /// Percy F1 (MEC-973): every SDC OpenAPI property name the shared crate's
    /// denylist matches must be either an intentional secret or on
    /// [`KEY_EXEMPTIONS`], so a spec refresh that adds a new
    /// denylist-colliding field name cannot silently over-redact it again.
    #[test]
    fn spec_property_names_matching_the_denylist_are_accounted_for() {
        const INTENTIONAL_SECRETS: &[&str] = &[
            "current_password",
            "new_password",
            "pass_phrase",
            "passphrase",
            "password",
            "password_ascii",
            "password_base64",
            "pre_shared_key",
            "psk",
            "root_pwd",
            "skip_password_from_config",
        ];

        let spec_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/sdc-api/security-director-cloud-apis-openapi3.json"
        );
        let spec: Value = serde_json::from_str(
            &std::fs::read_to_string(spec_path).expect("SDC OpenAPI spec must be readable"),
        )
        .expect("SDC OpenAPI spec must be valid JSON");

        let mut property_names = std::collections::BTreeSet::new();
        collect_property_names(&spec, &mut property_names);
        assert!(
            property_names.len() > 100,
            "sanity check: the spec walk should find far more than {} properties",
            property_names.len()
        );

        for name in property_names {
            if !mecmcp_redact::denylist::is_denylisted_key(&name) {
                continue;
            }
            let normalized = normalize_key(&name);
            let is_intentional_secret = INTENTIONAL_SECRETS
                .iter()
                .any(|secret| normalize_key(secret) == normalized);
            let is_exempted = KEY_EXEMPTIONS.contains(&normalized.as_str());
            assert!(
                is_intentional_secret || is_exempted,
                "spec property {name:?} is newly caught by the shared denylist; \
                 add it to INTENTIONAL_SECRETS in this test if it is a real \
                 secret, or to KEY_EXEMPTIONS in redact.rs if it is not"
            );
        }
    }

    /// Percy's MEC-1244 design review (F4): a vendor profile's own test
    /// suite must assert its exemption list doesn't carve out a whole
    /// denylist term.
    #[test]
    fn profile_exemptions_do_not_carve_out_a_denylist_term() {
        PROFILE
            .check_exemptions()
            .expect("no exemption should exactly match a denylist term");
    }

    /// Collect every key of every JSON object nested under a `"properties"`
    /// object, anywhere in `value`.
    fn collect_property_names(value: &Value, names: &mut std::collections::BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                if let Some(Value::Object(properties)) = map.get("properties") {
                    names.extend(properties.keys().cloned());
                }
                for child in map.values() {
                    collect_property_names(child, names);
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect_property_names(item, names);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn apply_oob_drift_adds_block_to_device_with_no_state() {
        let device = serde_json::json!({
            "uuid": "12345678-1234-1234-1234-123456789abc"
        });

        let result = apply_oob_drift(device);

        assert!(result.get("oob_drift").is_some());
        let drift = result
            .get("oob_drift")
            .expect("oob_drift field should be present");
        assert_eq!(
            drift
                .get("state")
                .expect("state field should be present")
                .as_str()
                .expect("state should be a string"),
            "not_reported"
        );
        assert!(drift.get("raw_device_config_state").unwrap().is_null());
        assert_eq!(
            drift.get("advisory").and_then(Value::as_str),
            Some(OOB_DRIFT_ADVISORY)
        );
    }

    #[test]
    fn apply_oob_drift_adds_block_to_device_with_out_of_band_state() {
        let device = serde_json::json!({
            "uuid": "12345678-1234-1234-1234-123456789abc",
            "device_config_state": "OUT_OF_BAND_CHANGED"
        });

        let result = apply_oob_drift(device);

        let drift = result
            .get("oob_drift")
            .expect("oob_drift field should be present");
        assert_eq!(
            drift
                .get("state")
                .expect("state field should be present")
                .as_str()
                .expect("state should be a string"),
            "out_of_band_changed"
        );
        assert_eq!(
            drift
                .get("raw_device_config_state")
                .unwrap()
                .as_str()
                .unwrap(),
            "OUT_OF_BAND_CHANGED"
        );
    }

    #[test]
    fn apply_oob_drift_adds_block_to_device_with_other_state() {
        let device = serde_json::json!({
            "uuid": "12345678-1234-1234-1234-123456789abc",
            "device_config_state": "some_other_value"
        });

        let result = apply_oob_drift(device);

        let drift = result
            .get("oob_drift")
            .expect("oob_drift field should be present");
        assert_eq!(
            drift
                .get("state")
                .expect("state field should be present")
                .as_str()
                .expect("state should be a string"),
            "unknown"
        );
        assert_eq!(
            drift
                .get("raw_device_config_state")
                .unwrap()
                .as_str()
                .unwrap(),
            "some_other_value"
        );
    }

    #[test]
    fn apply_oob_drift_preserves_other_fields() {
        let device = serde_json::json!({
            "uuid": "12345678-1234-1234-1234-123456789abc",
            "name": "test-device",
            "device_config_state": "OUT_OF_BAND_CHANGED",
            "status": "connected"
        });

        let result = apply_oob_drift(device);

        assert_eq!(
            result
                .get("name")
                .expect("name field should be present")
                .as_str()
                .expect("should be string"),
            "test-device"
        );
        assert_eq!(
            result
                .get("status")
                .expect("status field should be present")
                .as_str()
                .expect("should be string"),
            "connected"
        );
    }

    /// A present-but-non-string `device_config_state` is `"unknown"`, never
    /// `"none"`. `"none"` is reserved for a documented in-sync token.
    #[test]
    fn apply_oob_drift_non_string_state_is_unknown_not_none() {
        for raw in [json!(null), json!(7), json!({"x": 1}), json!([1, 2])] {
            let device = json!({"device_config_state": raw.clone()});
            let result = apply_oob_drift(device);
            let drift = result.get("oob_drift").expect("oob_drift present");
            assert_eq!(
                drift.get("state").unwrap().as_str().unwrap(),
                "unknown",
                "raw value {raw:?} must not collapse to \"none\""
            );
            assert!(drift.get("raw_device_config_state").unwrap().is_null());
        }
    }

    /// Absent field, documented in-sync token, exact drift token, and
    /// unrecognized value. Only the documented in-sync allowlist may read
    /// `"none"`.
    #[test]
    fn apply_oob_drift_state_matrix() {
        let absent = apply_oob_drift(json!({"uuid": "x"}));
        assert_eq!(absent["oob_drift"]["state"], "not_reported");
        assert!(absent["oob_drift"]["raw_device_config_state"].is_null());

        for raw in DOCUMENTED_IN_SYNC_DEVICE_CONFIG_STATE {
            let drift = apply_oob_drift(json!({"device_config_state": raw}));
            assert_eq!(drift["oob_drift"]["state"], "none", "raw {raw}");
            assert_eq!(drift["oob_drift"]["raw_device_config_state"], *raw);
        }

        let drifted = apply_oob_drift(json!({"device_config_state": "OUT_OF_BAND_CHANGED"}));
        assert_eq!(drifted["oob_drift"]["state"], "out_of_band_changed");

        // Lookalikes and garbage are not the reserved in-sync result. The
        // sibling status token `IN_SYNC` is not a documented value of this
        // field, and the spec names no in-sync token at all.
        for raw in [
            "IN_SYNC",
            "NONE",
            "none",
            "NO_CHANGE",
            "SYNCHRONIZED",
            "",
            "some_other_value",
        ] {
            assert!(
                !is_documented_in_sync_device_config_state(raw),
                "{raw} must not be treated as documented in-sync"
            );
            let drift = apply_oob_drift(json!({"device_config_state": raw}));
            assert_ne!(
                drift["oob_drift"]["state"], "none",
                "raw {raw:?} must not read as none"
            );
            assert_eq!(drift["oob_drift"]["state"], "unknown", "raw {raw:?}");
        }
    }

    /// Spoofing check: a pre-existing upstream `oob_drift` key must be
    /// overwritten with the computed block, never trusted as-is.
    #[test]
    fn apply_oob_drift_overwrites_a_preexisting_upstream_block() {
        let device = json!({
            "device_config_state": "OUT_OF_BAND_CHANGED",
            "oob_drift": {"state": "none"}
        });
        let result = apply_oob_drift(device);
        let drift = result.get("oob_drift").expect("oob_drift present");
        assert_eq!(
            drift.get("state").unwrap().as_str().unwrap(),
            "out_of_band_changed"
        );
    }

    /// F2 (MEC-1995 review of #216): bidi/format characters must not survive
    /// the sanitizer. U+202E is Unicode category Cf (format), which
    /// `char::is_control` does not flag, so the old control-char blacklist
    /// let it through.
    #[test]
    fn clamp_and_sanitize_strips_bidi_override_characters() {
        let out = clamp_and_sanitize("A\u{202E}B", 256);
        assert_eq!(out, "AB");
    }

    /// F2: newlines and tabs were explicitly kept by the old blacklist;
    /// the allowlist drops them too, since the field is a single enum-like
    /// token, not a text block.
    #[test]
    fn clamp_and_sanitize_strips_newlines_and_tabs() {
        let out = clamp_and_sanitize("A\nB\tC", 256);
        assert_eq!(out, "ABC");
    }

    /// F2: an ANSI escape sequence is only partially removed by a
    /// control-char blacklist (the ESC byte is a control character, but the
    /// `[31m` that follows it is plain printable text).
    #[test]
    fn clamp_and_sanitize_strips_the_esc_control_byte() {
        let out = clamp_and_sanitize("A\u{1b}[31mB", 256);
        // The allowlist drops the ESC control byte. `[31m` is plain ASCII
        // graphic text, so it is not an escape sequence once ESC is gone —
        // the allowlist does not parse ANSI sequences as a unit.
        assert_eq!(out, "A[31mB");
    }

    /// F2: the length check used to run *before* the push, so a multi-byte
    /// character straddling the cap could leave the result up to
    /// `max_len + char_len - 1` bytes long. Confirm the cap is now a hard
    /// byte-length ceiling.
    #[test]
    fn clamp_and_sanitize_enforces_a_hard_byte_length_cap() {
        let input = "x".repeat(300);
        let out = clamp_and_sanitize(&input, 256);
        assert_eq!(out.len(), 256);
    }

    #[test]
    fn clamp_and_sanitize_keeps_plain_ascii_text() {
        let out = clamp_and_sanitize("OUT_OF_BAND_CHANGED", 256);
        assert_eq!(out, "OUT_OF_BAND_CHANGED");
    }

    /// Detection patterns the generic scan mangles, measured on this crate
    /// (#266). Each is a legitimate IPS signature pattern.
    const MANGLED_BY_GENERIC_SCAN: &[&str] = &[
        r".*password=.*",
        r".*token=[a-f0-9]{32}.*",
        r".*Authorization: Bearer .*",
        r".*-----BEGIN RSA PRIVATE KEY-----.*",
        "line1\nline2 secret=x",
    ];

    fn ips_write_result(pattern: &str) -> Value {
        // The shapes an IPS prepare/apply result and change-set details carry:
        // the request, the observed before-state, and the plan's after.
        let signature = serde_json::json!({
            "name": "CUSTOM-X",
            "pattern_sets": [{
                "expression": pattern,
                "pattern_members": [{ "pattern": pattern, "regex": pattern, "context": "http-header" }]
            }]
        });
        serde_json::json!({
            "prepared_change": { "request": signature.clone(), "before": signature.clone() },
            "plan": { "after": signature },
            "password": "hunter2-real-secret"
        })
    }

    #[test]
    fn the_generic_scan_really_does_mangle_ips_patterns() {
        // Guards the test below against passing vacuously: if the shared crate
        // ever stops mangling these, the special case can be reconsidered.
        for pattern in MANGLED_BY_GENERIC_SCAN {
            let out = redact_secrets(ips_write_result(pattern));
            assert_ne!(
                out["plan"]["after"]["pattern_sets"][0]["pattern_members"][0]["pattern"],
                Value::String((*pattern).to_owned()),
                "{pattern:?} is no longer mangled by redact_secrets"
            );
        }
    }

    #[test]
    fn ips_patterns_survive_while_everything_else_is_still_redacted() {
        for pattern in MANGLED_BY_GENERIC_SCAN {
            let out = redact_secrets_keeping_ips_patterns(ips_write_result(pattern));
            for root in [
                "/prepared_change/request",
                "/prepared_change/before",
                "/plan/after",
            ] {
                let set = out.pointer(&format!("{root}/pattern_sets/0")).expect("set");
                assert_eq!(set["expression"], *pattern, "{root} expression");
                assert_eq!(
                    set["pattern_members"][0]["pattern"], *pattern,
                    "{root} pattern"
                );
                assert_eq!(set["pattern_members"][0]["regex"], *pattern, "{root} regex");
                assert_eq!(set["pattern_members"][0]["context"], "http-header");
            }
            assert_eq!(
                out["password"], REDACTED,
                "a real secret next to a pattern must still be redacted"
            );
        }
    }

    #[test]
    fn only_pattern_fields_under_pattern_sets_are_kept() {
        // The same strings anywhere else are scanned as usual.
        let out = redact_secrets_keeping_ips_patterns(serde_json::json!({
            "pattern": ".*password=.*",
            "description": "matches password=hunter2",
            "pattern_sets": [{ "pattern_members": [{ "pattern": 42, "notes": "secret=x" }] }]
        }));
        assert_ne!(out["pattern"], ".*password=.*");
        assert_ne!(out["description"], "matches password=hunter2");
        assert_eq!(out["pattern_sets"][0]["pattern_members"][0]["pattern"], 42);
        assert_ne!(
            out["pattern_sets"][0]["pattern_members"][0]["notes"],
            "secret=x"
        );
    }

    /// Juniper-style attack names the generic scan mangles (#277). The first
    /// reproduces the live `import_id` 6371 rendering,
    /// `SNMP:COMMUNITY[REDACTED]`.
    const NAMES_MANGLED_BY_GENERIC_SCAN: &[&str] = &[
        "SNMP:COMMUNITY:LONG-STRING",
        "SNMP:COMMUNITY-OVERFLOW",
        "HTTP:STC:PASSWORD-LEAK",
        "HTTP:INFO-LEAK:TOKEN-DISCLOSURE",
        "HTTP:CISCO:SNMP-COMMUNITY",
        "APP:SECRET:FOO",
        "SSH:PRIVATE-KEY:BAR",
    ];

    fn signature(name: &str) -> Value {
        serde_json::json!({
            "uuid": "sig-1",
            "name": name,
            "description": "detects password=hunter2 in a login form",
            "import_id": "6371",
            "password": "hunter2-real-secret"
        })
    }

    fn rule(name: &str) -> Value {
        serde_json::json!({
            "uuid": "rule-1",
            "name": "token=rule-secret",
            "ips_signature": [{ "uuid": "sig-1", "name": name }],
            "then": { "action": "no-action" }
        })
    }

    fn assert_still_redacted(object: &Value, context: &str) {
        assert_eq!(object["password"], REDACTED, "{context} password key");
        assert_ne!(
            object["description"], "detects password=hunter2 in a login form",
            "{context} description"
        );
    }

    #[test]
    fn the_generic_scan_really_does_mangle_signature_names() {
        // Guards the tests below against passing vacuously.
        for name in NAMES_MANGLED_BY_GENERIC_SCAN {
            let out = redact_secrets(signature(name));
            assert_ne!(out["name"], *name, "{name:?} is no longer mangled");
            let out = redact_secrets(rule(name));
            assert_ne!(out["ips_signature"][0]["name"], *name, "{name:?} reference");
        }
    }

    #[test]
    fn signature_names_survive_a_get_and_a_list_page() {
        for name in NAMES_MANGLED_BY_GENERIC_SCAN {
            let out = redact_secrets_keeping_ips_signature_names(signature(name), true);
            assert_eq!(out["name"], *name, "get");
            assert_still_redacted(&out, "get");

            let page = serde_json::json!({
                "items": [signature(name), signature("PLAIN-NAME")],
                "continuation_token": null
            });
            let out = redact_secrets_keeping_ips_signature_names(page, true);
            assert_eq!(out["items"][0]["name"], *name, "list");
            assert_eq!(out["items"][1]["name"], "PLAIN-NAME", "list");
            assert_still_redacted(&out["items"][0], "list");
        }
    }

    #[test]
    fn signature_references_survive_but_a_rule_name_is_still_scanned() {
        for name in NAMES_MANGLED_BY_GENERIC_SCAN {
            let page = serde_json::json!({ "items": [rule(name)] });
            let out = redact_secrets_keeping_ips_signature_names(page, false);
            let rule = &out["items"][0];
            assert_eq!(rule["ips_signature"][0]["name"], *name);
            assert_eq!(rule["ips_signature"][0]["uuid"], "sig-1");
            assert_ne!(
                rule["name"], "token=rule-secret",
                "a rule's own name is not a signature name"
            );
        }
    }

    #[test]
    fn a_top_level_name_is_kept_only_for_signature_objects() {
        let out = redact_secrets_keeping_ips_signature_names(
            serde_json::json!({ "name": "token=not-a-signature" }),
            false,
        );
        assert_ne!(out["name"], "token=not-a-signature");
        let out = redact_secrets_keeping_ips_signature_names(
            serde_json::json!({ "name": 42, "items": "not-an-array" }),
            true,
        );
        assert_eq!(out["name"], 42);
    }

    #[test]
    fn ips_write_results_keep_the_written_signature_name_and_references() {
        for name in NAMES_MANGLED_BY_GENERIC_SCAN {
            let signature_write = serde_json::json!({
                "prepared_change": {
                    "family": "signature",
                    "request": signature(name),
                    "before": signature(name)
                },
                "plan": { "family": "signature", "after": signature(name) }
            });
            let out = redact_secrets_keeping_ips_patterns(signature_write);
            for pointer in [
                "/prepared_change/request",
                "/prepared_change/before",
                "/plan/after",
            ] {
                let object = out.pointer(pointer).expect("object");
                assert_eq!(object["name"], *name, "{pointer}");
                assert_still_redacted(object, pointer);
            }

            let rule_write = serde_json::json!({
                "family": "rule",
                "request": rule(name),
                "before": null
            });
            let out = redact_secrets_keeping_ips_patterns(rule_write);
            assert_eq!(out["request"]["ips_signature"][0]["name"], *name);
            assert_ne!(out["request"]["name"], "token=rule-secret");
        }
    }

    #[test]
    fn a_profile_write_name_is_still_scanned() {
        let out = redact_secrets_keeping_ips_patterns(serde_json::json!({
            "family": "profile",
            "request": { "name": "token=profile-secret" }
        }));
        assert_ne!(out["request"]["name"], "token=profile-secret");
    }
}
