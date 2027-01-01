//! What every SDC write family records once its request may have gone out.
//!
//! One mock answers each family's write with a chosen status, so a family that
//! maps an error differently from the others fails the same table.

use crate::{
    FirewallRuleLocation, FirewallRuleScope, FirewallRuleWriteOperation, FirewallWriteOperation,
    IpsWriteAction, IpsWriteFamily, LicenseWriteOperation, NatWriteOperation, ObjectWriteAction,
    SdcClient, SdcDeviceSyncTransaction, SdcError, SdcFirewallRuleLayoutTransaction,
    SdcFirewallRuleTransaction, SdcFirewallTransaction, SdcIpsTransaction, SdcLicenseTransaction,
    SdcNatTransaction, SdcObjectTransaction, SdcPreparedDeviceSync, SdcPreparedFirewallRuleLayout,
    SdcPreparedFirewallRuleWrite, SdcPreparedFirewallWrite, SdcPreparedIpsWrite,
    SdcPreparedLicenseWrite, SdcPreparedNatWrite, SdcPreparedObjectWrite, WritableResource,
};
use axum::{
    Json, Router,
    http::{HeaderMap, Method, StatusCode, Uri},
};
use mecmcp_audit::Attribution;
use mecmcp_changeset::{CommitOptions, CommitOutcome, DeviceTransaction};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

/// Statuses that do not prove nothing landed. SDC also answers 429 when its own
/// response is too large, so a 429 can follow a write that worked.
const NOT_DEFINITIVE: [u16; 4] = [429, 500, 502, 503];
/// Ordinary refusals, such as a missing permission or a name in use.
const REFUSED: [u16; 4] = [401, 403, 404, 409];
/// Statuses after which nothing landed.
const DEFINITIVE: [u16; 2] = [400, 422];

/// How one family's commit ended.
struct Run {
    family: &'static str,
    result: Result<CommitOutcome, SdcError>,
    refused_before_write: bool,
}

fn empty_list() -> Value {
    json!({"items": [], "count": 0})
}

/// A fake SDC: reads answer an empty list, every write answers `status`/`body`
/// and is counted.
async fn mock(status: u16, body: &'static str) -> (String, Arc<AtomicUsize>) {
    let writes = Arc::new(AtomicUsize::new(0));
    let counted = writes.clone();
    let app = Router::new().fallback(move |method: Method| {
        let counted = counted.clone();
        async move {
            if method == Method::GET {
                return (StatusCode::OK, Json(empty_list())).into_response_pair();
            }
            counted.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::from_u16(status).expect("status"),
                body.to_owned(),
            )
                .into_response_pair()
        }
    });
    (serve(app).await, writes)
}

/// Axum needs one concrete reply type for both arms of the mock.
trait IntoPair {
    fn into_response_pair(self) -> (StatusCode, String);
}
impl IntoPair for (StatusCode, Json<Value>) {
    fn into_response_pair(self) -> (StatusCode, String) {
        (self.0, self.1.0.to_string())
    }
}
impl IntoPair for (StatusCode, String) {
    fn into_response_pair(self) -> (StatusCode, String) {
        self
    }
}

async fn serve(app: Router) -> String {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{address}/")
}

/// A server that closes every connection without answering.
async fn dropping_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    format!("http://{address}/")
}

fn client(base_url: &str) -> SdcClient {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    SdcClient::from_test_parts(base_url, "test-secret".to_owned(), 64 * 1024, 100)
}

macro_rules! commit {
    ($family:expr, $transaction:ty, $base_url:expr, $prepared:expr, $staged:expr) => {{
        let prepared = $prepared;
        let transaction = <$transaction>::new(
            client($base_url),
            prepared.plan_digest().to_owned(),
            CancellationToken::new(),
        );
        let result = transaction
            .commit(
                &$staged(prepared),
                &Attribution::stdio(),
                &CommitOptions::default(),
            )
            .await;
        Run {
            family: $family,
            result,
            refused_before_write: transaction.refused_before_write(),
        }
    }};
}

/// Every family that can be driven from a create with no pre-read.
async fn commit_creates(base_url: &str) -> Vec<Run> {
    vec![
        commit!(
            "firewall",
            SdcFirewallTransaction,
            base_url,
            SdcPreparedFirewallWrite::new(
                FirewallWriteOperation::CreatePolicy,
                None,
                json!({"name": "p", "order": 1}),
                Value::Null
            )
            .expect("prepared"),
            |prepared| prepared
        ),
        commit!(
            "object",
            SdcObjectTransaction,
            base_url,
            SdcPreparedObjectWrite::new(
                ObjectWriteAction::Create,
                WritableResource::Addresses,
                None,
                json!({"name": "lab-net", "address_type": "IPV4"}),
                Value::Null
            )
            .expect("prepared"),
            |prepared| prepared
        ),
        commit!(
            "nat",
            SdcNatTransaction,
            base_url,
            SdcPreparedNatWrite::new(
                NatWriteOperation::CreatePolicy,
                None,
                None,
                None,
                json!({"name": "n"}),
                Value::Null
            )
            .expect("prepared"),
            |prepared| prepared
        ),
        commit!(
            "firewall rule",
            SdcFirewallRuleTransaction,
            base_url,
            SdcPreparedFirewallRuleWrite::new(
                FirewallRuleWriteOperation::Create,
                FirewallRuleLocation {
                    policy_uuid: "policy-1".to_owned(),
                    scope: FirewallRuleScope::Zone,
                    group_uuid: None,
                    rule_uuid: None,
                },
                json!({"name": "r"}),
                Value::Null
            )
            .expect("prepared"),
            |prepared| prepared
        ),
        commit!(
            "ips",
            SdcIpsTransaction,
            base_url,
            SdcPreparedIpsWrite::new(
                IpsWriteAction::Create,
                IpsWriteFamily::Signature,
                None,
                json!({"name": "CUSTOM-X"}),
                Value::Null
            )
            .expect("prepared"),
            |prepared| vec![prepared]
        ),
    ]
}

/// The families whose commit reads the target first, so the mock's empty list
/// is their recorded state.
async fn commit_with_reads(base_url: &str) -> Vec<Run> {
    vec![
        commit!(
            "firewall rule layout",
            SdcFirewallRuleLayoutTransaction,
            base_url,
            SdcPreparedFirewallRuleLayout::create_group(
                "policy-1".to_owned(),
                FirewallRuleScope::Zone,
                "group".to_owned(),
                None,
                None,
                empty_list()
            )
            .expect("prepared"),
            |prepared| prepared
        ),
        commit!(
            "license",
            SdcLicenseTransaction,
            base_url,
            SdcPreparedLicenseWrite::new(
                LicenseWriteOperation::InstallLicense,
                "00000000-0000-4000-8000-000000001123".to_owned(),
                json!({"license_file": "TEST-KEY-123"}),
                empty_list()
            )
            .expect("prepared"),
            |prepared| prepared
        ),
        commit!(
            "device sync",
            SdcDeviceSyncTransaction,
            base_url,
            SdcPreparedDeviceSync::new(
                vec!["00000000-0000-4000-8000-000000000001".to_owned()],
                json!({})
            )
            .expect("prepared"),
            |prepared| prepared
        ),
    ]
}

async fn every_family(base_url: &str) -> Vec<Run> {
    let mut runs = commit_creates(base_url).await;
    runs.extend(commit_with_reads(base_url).await);
    runs
}

/// What is wrong with `run` if it should be indeterminate, for every family at once.
fn indeterminate_problem(run: &Run, detail: &str) -> Option<String> {
    if !matches!(run.result, Ok(CommitOutcome::Indeterminate { .. })) {
        return Some(format!(
            "{} ({detail}) must be indeterminate, got {:?}",
            run.family, run.result
        ));
    }
    run.refused_before_write.then(|| {
        format!(
            "{} ({detail}) may have written, so it must not be discardable",
            run.family
        )
    })
}

/// What is wrong with `run` if it should be a plain, discardable failure.
fn plain_failure_problem(run: &Run, detail: &str) -> Option<String> {
    if run.result.is_ok() {
        return Some(format!(
            "{} ({detail}) must be a plain failure, got {:?}",
            run.family, run.result
        ));
    }
    (!run.refused_before_write).then(|| {
        format!(
            "{} ({detail}) was refused outright, so it must stay discardable",
            run.family
        )
    })
}

fn assert_indeterminate(run: &Run, detail: &str) {
    assert_no_problems(indeterminate_problem(run, detail));
}

fn assert_no_problems(problems: impl IntoIterator<Item = String>) {
    let problems: Vec<String> = problems.into_iter().collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[tokio::test]
async fn an_error_status_that_does_not_prove_nothing_landed_is_indeterminate() {
    for status in NOT_DEFINITIVE {
        let (base_url, writes) = mock(status, r#"{"message":"no"}"#).await;
        let runs = every_family(&base_url).await;
        assert_no_problems(
            runs.iter()
                .filter_map(|run| indeterminate_problem(run, &status.to_string())),
        );
        assert_eq!(writes.load(Ordering::SeqCst), runs.len(), "never resent");
    }
}

#[tokio::test]
async fn an_unreadable_success_reply_is_indeterminate() {
    let (base_url, _) = mock(200, "<html>not json").await;
    assert_no_problems(
        (every_family(&base_url).await.iter()).filter_map(|run| indeterminate_problem(run, "200")),
    );
}

#[tokio::test]
async fn a_dropped_connection_is_indeterminate() {
    let base_url = dropping_server().await;
    assert_no_problems(
        (commit_creates(&base_url).await.iter())
            .filter_map(|run| indeterminate_problem(run, "dropped connection")),
    );
}

/// Control: a definitive rejection is still a plain, discardable failure.
#[tokio::test]
async fn a_definitive_rejection_is_still_a_discardable_failure() {
    for status in DEFINITIVE {
        let (base_url, _) = mock(status, r#"{"code":"invalid","message":"bad"}"#).await;
        assert_no_problems(
            (every_family(&base_url).await.iter())
                .filter_map(|run| plain_failure_problem(run, &status.to_string())),
        );
    }
}

/// A refusal fails the operation, so the operator can discard it with a tool, but
/// it is not released automatically.
#[tokio::test]
async fn an_ordinary_refusal_is_a_failure_the_operator_can_discard() {
    for status in REFUSED {
        let (base_url, writes) = mock(status, r#"{"message":"no"}"#).await;
        let runs = every_family(&base_url).await;
        assert_no_problems(
            runs.iter()
                .filter(|run| run.result.is_ok() || run.refused_before_write)
                .map(|run| format!("{} ({status}) got {:?}", run.family, run.result)),
        );
        assert_eq!(writes.load(Ordering::SeqCst), runs.len(), "never resent");
    }
}

/// Control: a write that is refused before it is sent stays a failure.
#[tokio::test]
async fn a_pre_write_read_failure_stays_a_discardable_failure() {
    let app = Router::new().fallback(|| async { (StatusCode::NOT_FOUND, "{}".to_owned()) });
    let base_url = serve(app).await;
    assert_no_problems(
        (commit_with_reads(&base_url).await.iter())
            .filter_map(|run| plain_failure_problem(run, "drift read failed")),
    );
}

/// The job-based writes: what happens once SDC has handed back a job ID.
async fn license_job(post: (u16, &'static str), poll: (u16, &'static str)) -> Run {
    let app = Router::new().fallback(move |method: Method, uri: Uri| async move {
        if method == Method::GET && uri.path().ends_with("/licenses") {
            return (StatusCode::OK, empty_list().to_string());
        }
        let (status, body) = if method == Method::GET { poll } else { post };
        (
            StatusCode::from_u16(status).expect("status"),
            body.to_owned(),
        )
    });
    let base_url = serve(app).await;
    commit!(
        "license",
        SdcLicenseTransaction,
        &base_url,
        SdcPreparedLicenseWrite::new(
            LicenseWriteOperation::InstallLicense,
            "00000000-0000-4000-8000-000000001123".to_owned(),
            json!({"license_file": "TEST-KEY-123"}),
            empty_list()
        )
        .expect("prepared"),
        |prepared| prepared
    )
}

fn reason_of(run: &Run) -> &str {
    match &run.result {
        Ok(CommitOutcome::Indeterminate { reason }) => reason,
        other => panic!("expected an indeterminate outcome, got {other:?}"),
    }
}

#[tokio::test]
async fn a_failed_poll_after_a_job_was_accepted_keeps_the_job_id() {
    let run = license_job((200, r#"{"install_license_id":"job-9"}"#), (500, "{}")).await;
    assert_indeterminate(&run, "poll error");
    assert!(reason_of(&run).contains("job-9"), "{}", reason_of(&run));
}

#[tokio::test]
async fn a_job_that_never_finishes_keeps_the_job_id() {
    let run = license_job(
        (200, r#"{"install_license_id":"job-9"}"#),
        (200, r#"{"status":"INPROGRESS"}"#),
    )
    .await;
    assert_indeterminate(&run, "deadline");
    assert!(reason_of(&run).contains("job-9"), "{}", reason_of(&run));
}

#[tokio::test]
async fn an_accepted_job_without_an_id_is_indeterminate() {
    let run = license_job((200, "{}"), (200, "{}")).await;
    assert_indeterminate(&run, "no job id");
}

/// Control: a job that ends in a known failure is still reported as one.
#[tokio::test]
async fn a_job_that_ends_failed_is_a_known_failure() {
    let run = license_job(
        (200, r#"{"install_license_id":"job-9"}"#),
        (200, r#"{"status":"FAILURE"}"#),
    )
    .await;
    assert!(
        matches!(
            run.result,
            Ok(CommitOutcome::Reconciled {
                succeeded: false,
                job_id: Some(ref job_id),
                ..
            }) if job_id == "job-9"
        ),
        "{:?}",
        run.result
    );
}

/// Each license and certificate job, with the replies and request encoding in
/// the vendored spec.
#[tokio::test]
async fn license_and_certificate_jobs_follow_the_spec() {
    use LicenseWriteOperation::{
        DeleteCertificate, InstallCaCertificate, InstallLicense, InstallLocalCertificate,
    };
    let cases = [
        (
            InstallLicense,
            "install_license",
            json!({"license_file": "L", "secondary_license_file": "S"}),
        ),
        (
            InstallCaCertificate,
            "install_ca_certificate",
            json!({"ca_certificate": "C", "ca_profile_id": "p"}),
        ),
        (
            InstallLocalCertificate,
            "install_local_certificate",
            json!({"certificate_id": "c", "local_certificate": "C",
                   "local_certificate_key_file": "K", "pass_phrase": "P"}),
        ),
        (
            DeleteCertificate,
            "delete_certificate",
            json!({"name": "n", "type": "CA"}),
        ),
    ];
    for (action, endpoint, request) in cases {
        let sent = Arc::new(Mutex::new((String::new(), String::new())));
        let seen = Arc::clone(&sent);
        let app = Router::new().fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, body: String| async move {
                if method == Method::POST {
                    let content_type = headers["content-type"].to_str().expect("ascii");
                    *seen.lock().expect("lock") = (content_type.to_owned(), body);
                    return format!(r#"{{"{endpoint}_id":"job-9"}}"#);
                }
                if uri.path().ends_with("/job-9") {
                    return r#"{"status":"SUCCESS","message":""}"#.to_owned();
                }
                empty_list().to_string()
            },
        );
        let base_url = serve(app).await;
        let before = if action == DeleteCertificate {
            json!({"ca_certificates": empty_list(), "local_certificates": empty_list()})
        } else {
            empty_list()
        };
        let run = commit!(
            endpoint,
            SdcLicenseTransaction,
            &base_url,
            SdcPreparedLicenseWrite::new(
                action,
                "00000000-0000-4000-8000-000000001123".to_owned(),
                request.clone(),
                before
            )
            .expect("prepared"),
            |prepared| prepared
        );
        assert!(
            matches!(
                run.result,
                Ok(CommitOutcome::Reconciled { succeeded: true, job_id: Some(ref id), .. })
                    if id == "job-9"
            ),
            "{endpoint}: {:?}",
            run.result
        );
        let (content_type, body) = sent.lock().expect("lock").clone();
        if action == DeleteCertificate {
            assert_eq!(content_type, "application/json");
            continue;
        }
        assert!(
            content_type.starts_with("multipart/form-data; boundary="),
            "{endpoint}: {content_type}"
        );
        for (name, value) in request.as_object().expect("object") {
            let value = value.as_str().expect("string");
            let part = body
                .split("\r\n--")
                .find(|part| part.contains(&format!("name=\"{name}\"")))
                .unwrap_or_else(|| panic!("{endpoint}: no part {name}: {body}"));
            assert!(part.ends_with(&format!("\r\n\r\n{value}")), "{part}");
        }
    }
}

/// An install body that cannot be encoded as the spec's form is refused at plan
/// time, before anything is sent.
#[test]
fn an_install_body_outside_the_spec_is_refused() {
    use LicenseWriteOperation::{InstallCaCertificate, InstallLicense};
    for (action, request) in [
        (InstallLicense, json!({"license_key": "x"})),
        (InstallLicense, json!({"license_file": 1})),
        (InstallCaCertificate, json!({"ca_certificate": "C"})),
    ] {
        let result = SdcPreparedLicenseWrite::new(
            action,
            "00000000-0000-4000-8000-000000001123".to_owned(),
            request.clone(),
            empty_list(),
        );
        assert!(
            matches!(result, Err(SdcError::InvalidInput(_))),
            "{request}: {result:?}"
        );
    }
}

/// Errors raised before anything was sent must never read as "may have landed",
/// or an operator is left with an operation that cannot be discarded.
#[test]
fn errors_that_prove_nothing_was_sent_are_not_indeterminate() {
    for error in [
        SdcError::InvalidIdentifier {
            field: "device_uuid",
        },
        SdcError::InvalidInput("bad body"),
        SdcError::PreparedChange("bad envelope".to_owned()),
        SdcError::Serialization,
        SdcError::UrlConstruction,
        SdcError::InvalidCredentialHeader,
        SdcError::TargetDrifted,
    ] {
        assert!(!error.write_may_have_landed(), "{error}");
    }
    for status in DEFINITIVE {
        let rejection = SdcError::Api {
            status,
            code: "invalid".to_owned(),
            message: "bad".to_owned(),
        };
        assert!(!rejection.write_may_have_landed(), "{status}");
    }
}
