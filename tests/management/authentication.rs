use crate::LoginParts;
use crate::{AccountCommand, AccountCommands, AccountRequest};
use axum::{
    Router,
    body::{Body, to_bytes},
};
use hmac::{Hmac, Mac};
use http::{Request, StatusCode, header};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tower::ServiceExt;
use waymark::management::{
    Core, CoreConfig, CoreOptions, Error, Kind,
    authentication::{AuthenticationPolicy, BootstrapAccount, EncryptionKey, Proof},
};
use zeroize::Zeroizing;

fn config() -> CoreConfig {
    CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    }
}
fn key() -> EncryptionKey {
    EncryptionKey::new([91; 32])
}
fn policy() -> AuthenticationPolicy {
    AuthenticationPolicy::default()
}
fn options(path: Option<&Path>) -> CoreOptions {
    CoreOptions {
        policy: policy(),
        database: path.map(Path::to_path_buf),
        clock: crate::test_clock(),
        ..CoreOptions::new(config(), key())
    }
}
async fn service(path: Option<&Path>) -> (Core, Option<BootstrapAccount>) {
    Core::start(options(path)).await.unwrap()
}
fn directory() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/auth-implementation/scratch");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root).unwrap()
}
struct Fixture {
    s: Core,
    password: Zeroizing<String>,
    token: Zeroizing<String>,
}
impl Fixture {
    async fn new() -> Self {
        let (s, account) = service(None).await;
        let password = account.unwrap().password;
        let token = s
            .sign_in("admin", &password, None)
            .await
            .unwrap()
            .dashboard_token();
        Self { s, password, token }
    }
    /// Execute an account command as the administrator.
    async fn try_execute(
        &self,
        command: AccountCommand,
        proof: impl Into<Option<Proof>>,
    ) -> waymark::management::error::Result<Value> {
        self.s
            .execute_account_command(&self.token, account_request(command, proof))
            .await
    }
    async fn execute(&self, command: AccountCommand, proof: impl Into<Option<Proof>>) -> Value {
        self.try_execute(command, proof).await.unwrap()
    }
    /// The administrator's password proof.
    fn proof(&self) -> Proof {
        proof(&self.password)
    }
    /// The administrator's password proof with the first recovery code of `codes`.
    fn recovery_proof(&self, codes: &Value) -> Proof {
        let mut proof = self.proof();
        proof.recovery_code = Some(codes["codes"][0]["code"].as_str().unwrap().into());
        proof
    }
    async fn create(&self, name: &str, admin: bool) -> Value {
        self.execute(enroll_user(name, admin), self.proof()).await
    }
    async fn enroll(&self) -> Value {
        self.execute(AccountCommand::EnrollTotp { digits: 6 }, self.proof())
            .await
    }
    async fn enable_totp(&self) -> Value {
        let enrollment = self.enroll().await;
        let command = confirm_totp(&enrollment, &current_totp(&enrollment));
        self.execute(command, self.proof()).await
    }
}
fn account_request(command: AccountCommand, proof: impl Into<Option<Proof>>) -> AccountRequest {
    AccountRequest {
        proof: proof.into(),
        command,
    }
}
/// A password-only proof.
fn proof(password: &str) -> Proof {
    Proof {
        password: password.into(),
        totp: None,
        recovery_code: None,
    }
}
fn enroll_user(name: &str, admin: bool) -> AccountCommand {
    AccountCommand::EnrollUser {
        name: name.into(),
        password: "A private password!".into(),
        admin,
    }
}
fn change_password(new_password: &str) -> AccountCommand {
    AccountCommand::ChangePassword {
        new_password: new_password.into(),
    }
}
fn confirm_totp(enrollment: &Value, code: &str) -> AccountCommand {
    AccountCommand::ConfirmTotp {
        enrollment_id: enrollment["id"].as_str().unwrap().into(),
        totp: code.into(),
    }
}
/// The current TOTP code for the secret of a TOTP enrollment result.
fn current_totp(enrollment: &Value) -> String {
    totp(enrollment["secret"].as_str().unwrap(), epoch())
}
fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn totp(secret: &str, at: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap();
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&secret).unwrap();
    mac.update(&(at / 30).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 15) as usize;
    let n = u32::from_be_bytes(h[o..o + 4].try_into().unwrap()) & 0x7fffffff;
    format!("{:06}", n % 1_000_000)
}

#[tokio::test]
async fn bootstrap_is_durable_and_never_replaces_an_existing_password() {
    let dir = directory();
    let path = dir.path().join("state.db");
    // Two Cores cannot migrate a new database at once; the Core binary holds a lock.
    let (first, a) = service(Some(&path)).await;
    let (second, b) = service(Some(&path)).await;
    assert!(b.is_none());
    let password = a.unwrap().password;
    first.sign_in("admin", &password, None).await.unwrap();
    second.sign_in("admin", &password, None).await.unwrap();
    first.shutdown().await.unwrap();
    second.shutdown().await.unwrap();
    drop(first);
    drop(second);
    let (restarted, account) = service(Some(&path)).await;
    assert!(account.is_none());
    restarted.sign_in("admin", &password, None).await.unwrap();
    let wrong_key = Core::start(CoreOptions {
        key: EncryptionKey::new([19; 32]),
        ..options(Some(&path))
    })
    .await;
    assert_eq!(wrong_key.err().unwrap(), Error::EncryptionFailed);
}
#[tokio::test]
async fn passwords_preserve_sessions_and_void_the_old_proof() {
    let f = Fixture::new().await;
    let new_password = " new exact password ";
    f.execute(change_password(new_password), f.proof()).await;
    assert!(f.s.current_user(&f.token).await.is_ok());
    assert_eq!(
        f.s.sign_in("admin", &f.password, None)
            .await
            .err()
            .unwrap()
            .code(),
        "authentication_failed"
    );
    f.s.sign_in("admin", " new exact password ", None)
        .await
        .unwrap();
    assert_eq!(
        f.s.sign_in("admin", "new exact password", None)
            .await
            .err()
            .unwrap()
            .code(),
        "authentication_failed"
    );
    assert_eq!(
        f.try_execute(change_password("another password"), f.proof())
            .await
            .unwrap_err()
            .code(),
        "proof_failed"
    );
}
#[tokio::test]
async fn totp_consumption_and_recovery_code_races_are_single_use() {
    let f = Fixture::new().await;
    let enrollment = f.enroll().await;
    let code = current_totp(&enrollment);
    let confirm = || confirm_totp(&enrollment, &code);
    let codes = f.execute(confirm(), f.proof()).await;
    let pending = f.s.sign_in("admin", &f.password, None).await.unwrap();
    assert!(pending.is_challenge());
    let wrong =
        f.s.complete_login_challenge(pending.challenge_id(), "wrong-browser", Some(&code), None)
            .await
            .err()
            .unwrap();
    assert_eq!(wrong.code(), "challenge_unavailable");
    let replay =
        f.s.complete_login_challenge(
            pending.challenge_id(),
            pending.challenge_token(),
            Some(&code),
            None,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(replay.code(), "authentication_failed");
    let pending2 = f.s.sign_in("admin", &f.password, None).await.unwrap();
    let recovery = codes["codes"][0]["code"].as_str().unwrap();
    let (a, b) = tokio::join!(
        f.s.complete_login_challenge(
            pending.challenge_id(),
            pending.challenge_token(),
            None,
            Some(recovery)
        ),
        f.s.complete_login_challenge(
            pending2.challenge_id(),
            pending2.challenge_token(),
            None,
            Some(recovery)
        )
    );
    assert_ne!(a.is_ok(), b.is_ok());
}
#[tokio::test]
async fn wrong_totp_codes_delay_every_challenge_but_not_recovery_codes() {
    let f = Fixture::new().await;
    let codes = f.enable_totp().await;
    let recovery = codes["codes"][0]["code"].as_str().unwrap();
    let mut errors = Vec::new();
    // Failures past the free ones only lengthen the delay, so a slow run still reaches it.
    for _ in 0..3 {
        let pending = f.s.sign_in("admin", &f.password, None).await.unwrap();
        for _ in 0..5 {
            let result =
                f.s.complete_login_challenge(
                    pending.challenge_id(),
                    pending.challenge_token(),
                    Some("wrong!"),
                    None,
                )
                .await;
            errors.push(result.err().unwrap());
        }
    }
    assert!(
        errors[..11]
            .iter()
            .all(|e| *e == Error::AuthenticationFailed)
    );
    let limited = errors
        .into_iter()
        .find(|e| matches!(e, Error::TotpLimit { .. }))
        .expect("a delay");
    let response = axum::response::IntoResponse::into_response(limited);
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
    let pending = f.s.sign_in("admin", &f.password, None).await.unwrap();
    f.s.complete_login_challenge(
        pending.challenge_id(),
        pending.challenge_token(),
        None,
        Some(recovery),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn factor_changes_preserve_current_sessions() {
    let f = Fixture::new().await;
    let codes = f.enable_totp().await;
    let new = f
        .execute(
            AccountCommand::ReplaceRecoveryCodes,
            f.recovery_proof(&codes),
        )
        .await;
    f.execute(AccountCommand::DisableTotp, f.recovery_proof(&new))
        .await;
    assert!(!f.s.account_security(&f.token).await.unwrap().totp_enabled);
    assert!(f.s.current_user(&f.token).await.is_ok());
    f.s.sign_in("admin", &f.password, None).await.unwrap();
}
#[tokio::test]
async fn disablement_revokes_access_and_pending_challenges_without_resurrection() {
    let f = Fixture::new().await;
    let user = f.create("user", false).await;
    let id = user["id"].as_str().unwrap();
    let login =
        f.s.sign_in("user", "A private password!", None)
            .await
            .unwrap();
    let user_token = login.dashboard_token();
    let user_proof = || proof("A private password!");
    let enable = account_request(AccountCommand::EnrollTotp { digits: 6 }, user_proof());
    let enrollment =
        f.s.execute_account_command(&user_token, enable)
            .await
            .unwrap();
    let confirm = confirm_totp(&enrollment, &current_totp(&enrollment));
    f.s.execute_account_command(&user_token, account_request(confirm, user_proof()))
        .await
        .unwrap();
    let challenge =
        f.s.sign_in("user", "A private password!", None)
            .await
            .unwrap();
    let set_disabled = |disabled| AccountCommand::ChangeStatus {
        user_id: id.into(),
        admin: None,
        disabled: Some(disabled),
    };
    f.execute(set_disabled(true), None).await;
    assert_eq!(
        f.s.current_user(&user_token).await.unwrap_err().kind(),
        Kind::Unauthenticated
    );
    f.execute(set_disabled(false), None).await;
    assert_eq!(
        f.s.current_user(&user_token).await.unwrap_err().kind(),
        Kind::Unauthenticated
    );
    assert_eq!(
        f.s.complete_login_challenge(
            challenge.challenge_id(),
            challenge.challenge_token(),
            Some("123456"),
            None
        )
        .await
        .err()
        .unwrap()
        .code(),
        "challenge_unavailable"
    );
}
#[tokio::test]
async fn concurrent_changes_preserve_the_last_enabled_administrator() {
    let f = Fixture::new().await;
    let second = f.create("second", true).await;
    let id = second["id"].as_str().unwrap();
    let login =
        f.s.sign_in("second", "A private password!", None)
            .await
            .unwrap();
    let token = login.dashboard_token();
    let first = f.s.current_user(&f.token).await.unwrap();
    let demote = |user_id: &str| AccountCommand::ChangeStatus {
        user_id: user_id.into(),
        admin: Some(false),
        disabled: None,
    };
    let (a, b) = tokio::join!(
        f.try_execute(demote(&first.id), None),
        f.s.execute_account_command(&token, account_request(demote(id), None))
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code(),
        "last_enabled_administrator"
    );
}
#[tokio::test]
async fn challenge_expiry_attempt_limits_and_logout_are_enforced() {
    let f = Fixture::new().await;
    let codes = f.enable_totp().await;
    let p = f.s.sign_in("admin", &f.password, None).await.unwrap();
    let id = p.challenge_id();
    let binding = p.challenge_token();
    for _ in 0..5 {
        assert_eq!(
            f.s.complete_login_challenge(id, binding, Some("invalid"), None)
                .await
                .err()
                .unwrap()
                .kind(),
            Kind::Unauthenticated
        );
    }
    assert_eq!(
        f.s.complete_login_challenge(
            id,
            binding,
            None,
            Some(codes["codes"][0]["code"].as_str().unwrap())
        )
        .await
        .err()
        .unwrap()
        .kind(),
        Kind::ResourceExhausted
    );
    tokio::time::pause();
    // SQLite uses a worker thread. Keep the runtime runnable so paused time cannot
    // auto-advance through database timeouts while waiting for that worker.
    let keep_running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    tokio::time::advance(Duration::from_secs(301)).await;
    assert_eq!(
        f.s.complete_login_challenge(
            id,
            binding,
            None,
            Some(codes["codes"][0]["code"].as_str().unwrap())
        )
        .await
        .err()
        .unwrap()
        .code(),
        "challenge_unavailable"
    );
    f.s.logout(&f.token).await.unwrap();
    f.s.logout(&f.token).await.unwrap();
    assert_eq!(
        f.s.current_user(&f.token).await.unwrap_err().kind(),
        Kind::Unauthenticated
    );
    keep_running.abort();
}

async fn request(
    router: Router,
    method: &str,
    path: &str,
    body: Value,
    cookie: Option<&str>,
    csrf: bool,
) -> (StatusCode, ::http::HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "login.example.test")
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:12345".parse::<std::net::SocketAddr>().unwrap(),
        ));
    if csrf {
        req = req
            .header(header::ORIGIN, "https://login.example.test")
            .header("x-waymark-csrf", "1");
    }
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let req = if body.is_null() {
        req.body(Body::empty()).unwrap()
    } else {
        req.header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let response = router.oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 100000).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, value)
}
#[tokio::test]
async fn http_cookies_csrf_validation_and_inventory_do_not_expose_secrets() {
    let f = Fixture::new().await;
    let router = waymark::management::http::router(f.s.clone());
    let payload = json!({"name":"admin","password":f.password.as_str()});
    assert_eq!(
        request(
            router.clone(),
            "POST",
            "/web/session",
            payload.clone(),
            None,
            false
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, body) =
        request(router.clone(), "POST", "/web/session", payload, None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let set_cookie = |name: &str| {
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|h| h.to_str().unwrap())
            .find(|v| v.starts_with(&format!("{name}=")))
            .unwrap()
    };
    let cookie = set_cookie("waymark_dashboard");
    let session = set_cookie("waymark_session");
    for flag in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(flag) && session.contains(flag));
    }
    assert!(session.contains("Domain=example.test"));
    assert!(cookie.contains("Domain=login.example.test"));
    assert!(body.get("session_token").is_none());
    let cookie = cookie.split(';').next().unwrap();
    // A proxy sees `waymark_session` on every service request; it must not open the dashboard.
    let zone_cookie = session.split(';').next().unwrap();
    assert_eq!(
        request(
            router.clone(),
            "GET",
            "/web/me",
            Value::Null,
            Some(zone_cookie),
            false
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (_, _, _me) = request(
        router.clone(),
        "GET",
        "/web/me",
        Value::Null,
        Some(cookie),
        false,
    )
    .await;
    let (_, _, sessions) = request(
        router.clone(),
        "GET",
        "/web/sessions",
        Value::Null,
        Some(cookie),
        false,
    )
    .await;
    assert!(!sessions.as_array().unwrap().is_empty());
    assert!(!sessions.to_string().contains("token_hash"));
    let (status, headers, _) = request(
        router.clone(),
        "DELETE",
        "/web/session",
        Value::Null,
        Some(cookie),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        request(
            router.clone(),
            "GET",
            "/web/me",
            Value::Null,
            Some(cookie),
            false
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(router, "DELETE", "/web/session", Value::Null, None, true)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn failed_transaction_cannot_consume_a_factor_or_change_a_password() {
    use sea_orm::{ConnectionTrait, Database};
    let dir = directory();
    let path = dir.path().join("state.db");
    let (s, account) = service(Some(&path)).await;
    let password = account.unwrap().password;
    let token = s
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token();
    let f = Fixture { s, password, token };
    let codes = f.enable_totp().await;
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    db.execute_unprepared("CREATE TRIGGER fail_password_change BEFORE UPDATE ON account_authentication BEGIN SELECT RAISE(ABORT, 'injected'); END").await.unwrap();
    let new_password = || change_password("Another private password!");
    assert_eq!(
        f.try_execute(new_password(), f.recovery_proof(&codes))
            .await
            .unwrap_err(),
        Error::StorageFailure
    );
    assert_eq!(
        f.s.account_security(&f.token)
            .await
            .unwrap()
            .recovery_codes_remaining,
        10
    );
    db.execute_unprepared("DROP TRIGGER fail_password_change")
        .await
        .unwrap();
    f.execute(new_password(), f.recovery_proof(&codes)).await;
    f.s.shutdown().await.unwrap();
    drop(f.s);
    let (restarted, account) = service(Some(&path)).await;
    assert!(account.is_none());
    assert!(restarted.current_user(&f.token).await.is_ok());
    let pending = restarted
        .sign_in("admin", "Another private password!", None)
        .await
        .unwrap();
    assert_eq!(
        restarted
            .complete_login_challenge(
                pending.challenge_id(),
                pending.challenge_token(),
                None,
                Some(codes["codes"][0]["code"].as_str().unwrap())
            )
            .await
            .err()
            .unwrap()
            .code(),
        "authentication_failed"
    );
}
#[tokio::test]
async fn administrator_reset_preserves_mfa_and_sessions_but_invalidates_pending_login() {
    let f = Fixture::new().await;
    let u = f.create("recipient", false).await;
    let id = u["id"].as_str().unwrap();
    let token =
        f.s.sign_in("recipient", "A private password!", None)
            .await
            .unwrap()
            .dashboard_token();
    let recipient_proof = || proof("A private password!");
    let enroll = account_request(AccountCommand::EnrollTotp { digits: 6 }, recipient_proof());
    let enrolled = f.s.execute_account_command(&token, enroll).await.unwrap();
    let confirm = confirm_totp(&enrolled, &current_totp(&enrolled));
    let codes =
        f.s.execute_account_command(&token, account_request(confirm, recipient_proof()))
            .await
            .unwrap();
    let pending =
        f.s.sign_in("recipient", "A private password!", None)
            .await
            .unwrap();
    let reset = AccountCommand::ResetPassword {
        user_id: id.into(),
        password: "New recipient password!".into(),
    };
    f.execute(reset, f.proof()).await;
    assert!(f.s.current_user(&token).await.is_ok());
    assert!(f.s.account_security(&token).await.unwrap().totp_enabled);
    assert_eq!(
        f.s.complete_login_challenge(
            pending.challenge_id(),
            pending.challenge_token(),
            None,
            Some(codes["codes"][0]["code"].as_str().unwrap())
        )
        .await
        .err()
        .unwrap()
        .code(),
        "challenge_unavailable"
    );
    let fresh =
        f.s.sign_in("recipient", "New recipient password!", None)
            .await
            .unwrap();
    assert!(fresh.is_challenge());
    let reset = AccountCommand::ResetMfa { user_id: id.into() };
    f.execute(reset, f.proof()).await;
    assert!(!f.s.account_security(&token).await.unwrap().totp_enabled);
    assert!(
        !f.s.sign_in("recipient", "New recipient password!", None)
            .await
            .unwrap()
            .is_challenge()
    );
}
#[tokio::test]
async fn expired_session_does_not_extend_on_use() {
    let mut options = options(None);
    options.policy.session_lifetime = Duration::from_secs(3 * 86400);
    let (s, account) = Core::start(options).await.unwrap();
    let password = account.unwrap().password;
    let token = s
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .dashboard_token();
    let f = Fixture { s, password, token };
    f.create("once", false).await;
    tokio::time::pause();
    // SQLite uses a worker thread. Keep the runtime runnable so paused time cannot
    // auto-advance through database timeouts while waiting for that worker.
    let keep_running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    tokio::time::advance(Duration::from_secs(86401)).await;
    assert_eq!(
        f.try_execute(enroll_user("once", false), f.proof())
            .await
            .unwrap_err()
            .code(),
        "name_unavailable"
    );
    tokio::time::advance(Duration::from_secs(2 * 86400)).await;
    assert_eq!(
        f.s.current_user(&f.token).await.unwrap_err().kind(),
        Kind::Unauthenticated
    );
    keep_running.abort();
}

#[tokio::test]
async fn http_dashboard_reads_its_cookie_beside_non_ascii_application_cookies() {
    let f = Fixture::new().await;
    let router = waymark::management::http::router(f.s.clone());
    // An application under the zone may set `Domain={zone}` cookies with UTF-8 values.
    let cookie = format!(
        "app=caf\u{e9}; nameless; waymark_dashboard={}",
        f.token.as_str()
    );
    let request = Request::builder()
        .uri("/web/me")
        .header(header::HOST, "login.example.test")
        .header(
            header::COOKIE,
            ::http::HeaderValue::from_bytes(cookie.as_bytes()).unwrap(),
        )
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:12345".parse::<std::net::SocketAddr>().unwrap(),
        ))
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_mfa_flow_requires_the_pending_cookie_and_never_authorizes_with_it() {
    let f = Fixture::new().await;
    let router = waymark::management::http::router(f.s.clone());
    let cookie = format!("waymark_dashboard={}", f.token.as_str());
    let (status, _, enrollment) = request(
        router.clone(),
        "POST",
        "/web/me/totp/enroll",
        json!({"proof":f.proof()}),
        Some(&cookie),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let confirm = format!(
        "/web/me/totp/{}/confirm",
        enrollment["id"].as_str().unwrap()
    );
    let (status, _, codes) = request(
        router.clone(),
        "POST",
        &confirm,
        json!({"totp":totp(enrollment["secret"].as_str().unwrap(),epoch())}),
        Some(&cookie),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, pending) = request(
        router.clone(),
        "POST",
        "/web/session",
        json!({"name":"admin","password":f.password.as_str()}),
        None,
        true,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(pending.get("user").is_none());
    assert!(pending.get("session_id").is_none());
    let challenge_cookie = headers[header::SET_COOKIE].to_str().unwrap();
    assert!(challenge_cookie.contains("Path=/web/session"));
    assert!(challenge_cookie.contains("HttpOnly"));
    let challenge_cookie = challenge_cookie.split(';').next().unwrap();
    assert_eq!(
        request(
            router.clone(),
            "GET",
            "/web/me",
            Value::Null,
            Some(challenge_cookie),
            false
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let proof =
        json!({"challenge_id":pending["challenge_id"],"recovery_code":codes["codes"][0]["code"]});
    assert_eq!(
        request(
            router.clone(),
            "POST",
            "/web/session/challenge",
            proof.clone(),
            None,
            true
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, headers, body) = request(
        router.clone(),
        "POST",
        "/web/session/challenge",
        proof.clone(),
        Some(challenge_cookie),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["name"], "admin");
    assert!(body.get("session_token").is_none());
    assert_eq!(headers.get_all(header::SET_COOKIE).iter().count(), 3);
    assert_eq!(
        request(
            router.clone(),
            "POST",
            "/web/session/challenge",
            proof,
            Some(challenge_cookie),
            true
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, _, body) = request(
        router,
        "POST",
        "/web/me/password",
        json!({"new_password":"A replacement password","proof":f.proof()}),
        Some(&cookie),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "proof_failed");
}

#[tokio::test]
async fn deletion_removes_credentials_factors_and_sessions_atomically() {
    let f = Fixture::new().await;
    let user = f.create("departing-user", false).await;
    let user_id = user["id"].as_str().unwrap();
    let login =
        f.s.sign_in("departing-user", "A private password!", None)
            .await
            .unwrap();
    let token = login.dashboard_token();
    let enrollment =
        f.s.execute_account_command(
            &token,
            account_request(
                AccountCommand::EnrollTotp { digits: 6 },
                proof("A private password!"),
            ),
        )
        .await
        .unwrap();
    f.s.execute_account_command(
        &token,
        account_request(
            confirm_totp(&enrollment, &current_totp(&enrollment)),
            proof("A private password!"),
        ),
    )
    .await
    .unwrap();
    let challenge =
        f.s.sign_in("departing-user", "A private password!", None)
            .await
            .unwrap();
    let command = || AccountCommand::DeleteUser {
        user_id: user_id.into(),
    };
    let denied =
        f.s.execute_account_command(&token, account_request(command(), None))
            .await
            .unwrap_err();
    assert_eq!(denied.code(), "administrator_required");
    let router = waymark::management::http::router(f.s.clone());
    let path = format!("/web/users/{user_id}");
    let cookie = format!("waymark_dashboard={}", f.token.as_str());
    assert_eq!(
        request(
            router.clone(),
            "DELETE",
            &path,
            Value::Null,
            Some(&cookie),
            false
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(f.s.current_user(&token).await.is_ok());
    assert_eq!(
        request(
            router.clone(),
            "DELETE",
            &path,
            Value::Null,
            Some(&cookie),
            true
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(router, "DELETE", &path, Value::Null, Some(&cookie), true)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.s.current_user(&token).await.unwrap_err().code(),
        "session_invalid"
    );
    assert!(
        f.s.list_browser_sessions(&f.token, Some(user_id))
            .await
            .unwrap()
            .is_empty()
    );
    let outcome =
        f.s.complete_login_challenge(
            challenge.challenge_id(),
            challenge.challenge_token(),
            Some(&current_totp(&enrollment)),
            None,
        )
        .await;
    assert!(outcome.is_err());
    let replacement = f.execute(enroll_user("departing-user", false), None).await;
    assert_ne!(replacement["id"], user["id"]);
    f.s.shutdown().await.unwrap();
}

#[tokio::test]
async fn concurrent_deletions_keep_an_enabled_administrator() {
    let f = Fixture::new().await;
    let first = f.s.current_user(&f.token).await.unwrap();
    let second = f.create("second-administrator", true).await;
    let second_id = second["id"].as_str().unwrap();
    let token =
        f.s.sign_in("second-administrator", "A private password!", None)
            .await
            .unwrap()
            .dashboard_token();
    let a = account_request(
        AccountCommand::DeleteUser {
            user_id: second_id.into(),
        },
        None,
    );
    let b = account_request(
        AccountCommand::DeleteUser {
            user_id: first.id.clone(),
        },
        None,
    );
    let (a, b) = tokio::join!(
        f.s.execute_account_command(&f.token, a),
        f.s.execute_account_command(&token, b)
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    let remaining = if a.is_ok() { &f.token } else { &token };
    assert_eq!(
        f.s.list_users(remaining)
            .await
            .unwrap()
            .iter()
            .filter(|u| u.admin && !u.disabled)
            .count(),
        1
    );
    let self_id = f.s.current_user(remaining).await.unwrap().id;
    let request = account_request(AccountCommand::DeleteUser { user_id: self_id }, None);
    assert_eq!(
        f.s.execute_account_command(remaining, request)
            .await
            .unwrap_err()
            .code(),
        "last_enabled_administrator"
    );
    f.s.shutdown().await.unwrap();
}

#[tokio::test]
async fn administrator_can_delete_their_own_account_when_another_remains() {
    let f = Fixture::new().await;
    let own_id = f.s.current_user(&f.token).await.unwrap().id;
    f.create("remaining-administrator", true).await;
    f.execute(AccountCommand::DeleteUser { user_id: own_id }, None)
        .await;
    assert_eq!(
        f.s.current_user(&f.token).await.unwrap_err().code(),
        "session_invalid"
    );
    let token =
        f.s.sign_in("remaining-administrator", "A private password!", None)
            .await
            .unwrap()
            .dashboard_token();
    assert_eq!(f.s.list_users(&token).await.unwrap().len(), 1);
    f.s.shutdown().await.unwrap();
}
