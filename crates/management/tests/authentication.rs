use axum::{
    Router,
    body::{Body, to_bytes},
};
use hmac::{Hmac, Mac};
use http::{Request, StatusCode, header};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tower::ServiceExt;
use waymark_management::{
    Core, CoreConfig,
    authentication::{AccountOperation, AuthenticationConfig, SecurityMutation},
};
use zeroize::Zeroizing;

fn config() -> CoreConfig {
    CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    }
}
fn policy() -> AuthenticationConfig {
    AuthenticationConfig::new([91; 32])
}
async fn service(path: Option<&Path>) -> Core {
    match path {
        Some(p) => Core::open(config(), p).await.unwrap(),
        None => Core::in_memory(config()).await.unwrap(),
    }
}
struct Fixture {
    s: Core,
    password: Zeroizing<String>,
    token: Zeroizing<String>,
}
impl Fixture {
    async fn new() -> Self {
        let s = service(None).await;
        let password = s
            .initialize_authentication(policy())
            .await
            .unwrap()
            .unwrap()
            .password;
        let token = s
            .sign_in("admin", &password, None)
            .await
            .unwrap()
            .session_token
            .unwrap();
        Self { s, password, token }
    }
    async fn mutate(&self, op: AccountOperation, value: Value) -> Value {
        self.s
            .mutate_account(&self.token, op, serde_json::from_value(value).unwrap())
            .await
            .unwrap()
    }
    fn proof(&self) -> Value {
        json!({"password":self.password.as_str()})
    }
    async fn create(&self, name: &str, admin: bool) -> Value {
        self.mutate(AccountOperation::Create,json!({"request_id":format!("create-{name}"),"name":name,"password":"A private password!","admin":admin,"proof":self.proof()})).await
    }
    async fn enroll(&self) -> Value {
        self.mutate(
            AccountOperation::BeginTotp,
            json!({"request_id":"enroll","proof":self.proof()}),
        )
        .await
    }
    async fn enable_totp(&self) -> (Value, Value) {
        let enrollment = self.enroll().await;
        let input = json!({"request_id":"confirm","totp":totp(enrollment["secret"].as_str().unwrap(),epoch()),"proof":self.proof()});
        let codes = self
            .mutate(
                AccountOperation::ConfirmTotp(enrollment["id"].as_str().unwrap().into()),
                input.clone(),
            )
            .await;
        (codes, input)
    }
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
fn mutation(value: Value) -> SecurityMutation {
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn bootstrap_is_durable_and_never_replaces_an_existing_password() {
    let dir = std::env::var("TMPDIR").unwrap_or_else(|_| {
        format!(
            "{}/../../target/auth-implementation/scratch",
            env!("CARGO_MANIFEST_DIR")
        )
    });
    std::fs::create_dir_all(&dir).unwrap();
    let dir = tempfile::tempdir_in(dir).unwrap();
    let path = dir.path().join("state.db");
    let first = service(Some(&path)).await;
    let second = service(Some(&path)).await;
    let (a, b) = tokio::join!(
        first.initialize_authentication(policy()),
        second.initialize_authentication(policy())
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_ne!(a.is_some(), b.is_some());
    let password = a.or(b).unwrap().password;
    first.sign_in("admin", &password, None).await.unwrap();
    second.sign_in("admin", &password, None).await.unwrap();
    first.shutdown().await.unwrap();
    second.shutdown().await.unwrap();
    drop(first);
    drop(second);
    let restarted = service(Some(&path)).await;
    assert!(
        restarted
            .initialize_authentication(policy())
            .await
            .unwrap()
            .is_none()
    );
    restarted.sign_in("admin", &password, None).await.unwrap();
    let wrong_key = service(Some(&path)).await;
    assert_eq!(
        wrong_key
            .initialize_authentication(AuthenticationConfig::new([19; 32]))
            .await
            .err()
            .unwrap()
            .status,
        503
    );
}
#[tokio::test]
async fn passwords_preserve_sessions_and_successful_retry_precedes_old_proof() {
    let f = Fixture::new().await;
    let input =
        json!({"request_id":"password","new_password":" new exact password ","proof":f.proof()});
    let first = f.mutate(AccountOperation::Password, input.clone()).await;
    assert!(f.s.current_user(&f.token).await.is_ok());
    assert_eq!(
        f.mutate(AccountOperation::Password, input.clone()).await,
        first
    );
    assert_eq!(
        f.s.sign_in("admin", &f.password, None)
            .await
            .err()
            .unwrap()
            .code,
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
            .code,
        "authentication_failed"
    );
    let mut changed = input;
    changed["new_password"] = "another password".into();
    assert_eq!(
        f.s.mutate_account(&f.token, AccountOperation::Password, mutation(changed))
            .await
            .unwrap_err()
            .code,
        "request_id_reused"
    );
}
#[tokio::test]
async fn totp_consumption_and_recovery_code_races_are_single_use() {
    let f = Fixture::new().await;
    let enrollment = f.enroll().await;
    let code = totp(enrollment["secret"].as_str().unwrap(), epoch());
    let confirm = json!({"request_id":"confirm","totp":code,"proof":f.proof()});
    let op = AccountOperation::ConfirmTotp(enrollment["id"].as_str().unwrap().into());
    let codes = f.mutate(op.clone(), confirm.clone()).await;
    assert_eq!(f.mutate(op.clone(), confirm.clone()).await, codes);
    let pending = f.s.sign_in("admin", &f.password, None).await.unwrap();
    assert!(pending.session_token.is_none());
    let wrong =
        f.s.complete_login_challenge(
            pending.body["challenge_id"].as_str().unwrap(),
            "wrong-browser",
            Some(&code),
            None,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(wrong.code, "challenge_unavailable");
    let replay =
        f.s.complete_login_challenge(
            pending.body["challenge_id"].as_str().unwrap(),
            pending.challenge_token.as_ref().unwrap(),
            Some(&code),
            None,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(replay.code, "authentication_failed");
    let pending2 = f.s.sign_in("admin", &f.password, None).await.unwrap();
    let recovery = codes["codes"][0]["code"].as_str().unwrap();
    let (a, b) = tokio::join!(
        f.s.complete_login_challenge(
            pending.body["challenge_id"].as_str().unwrap(),
            pending.challenge_token.as_ref().unwrap(),
            None,
            Some(recovery)
        ),
        f.s.complete_login_challenge(
            pending2.body["challenge_id"].as_str().unwrap(),
            pending2.challenge_token.as_ref().unwrap(),
            None,
            Some(recovery)
        )
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let recovered = f.mutate(op, confirm).await;
    assert_eq!(recovered["codes"][0]["used"], true);
    assert!(recovered["codes"][0].get("code").is_none());
}
#[tokio::test]
async fn factor_changes_retire_secret_delivery_and_preserve_current_sessions() {
    let f = Fixture::new().await;
    let (codes, confirm) = f.enable_totp().await;
    let proof = json!({"password":f.password.as_str(),"recovery_code":codes["codes"][0]["code"]});
    let replace = json!({"request_id":"replace","proof":proof});
    let new = f
        .mutate(AccountOperation::ReplaceRecoveryCodes, replace.clone())
        .await;
    // A retired code set cannot be revealed by an old issuance retry.
    let id = match f
        .s
        .mutate_account(
            &f.token,
            AccountOperation::BeginTotp,
            mutation(json!({"request_id":"enroll","proof":f.proof()})),
        )
        .await
    {
        Err(e) => e.code,
        Ok(_) => panic!("retired enrollment exposed"),
    };
    assert_eq!(id, "security_result_unavailable");
    // The old confirmation input still matches, but its returned codes are retired.
    let _ = confirm;
    let repeated = f
        .mutate(AccountOperation::ReplaceRecoveryCodes, replace)
        .await;
    assert_eq!(repeated, new);
    let disable = json!({"request_id":"disable","proof":{"password":f.password.as_str(),"recovery_code":new["codes"][0]["code"]}});
    assert_eq!(
        f.mutate(AccountOperation::DisableTotp, disable.clone())
            .await["totp_enabled"],
        false
    );
    f.mutate(AccountOperation::DisableTotp, disable).await;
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
    let user_token = login.session_token.unwrap();
    let enable =
        mutation(json!({"request_id":"user-enroll","proof":{"password":"A private password!"}}));
    let enrollment =
        f.s.mutate_account(&user_token, AccountOperation::BeginTotp, enable)
            .await
            .unwrap();
    f.s.mutate_account(&user_token,AccountOperation::ConfirmTotp(enrollment["id"].as_str().unwrap().into()),mutation(json!({"request_id":"user-confirm","totp":totp(enrollment["secret"].as_str().unwrap(),epoch()),"proof":{"password":"A private password!"}}))).await.unwrap();
    let challenge =
        f.s.sign_in("user", "A private password!", None)
            .await
            .unwrap();
    f.mutate(
        AccountOperation::Status(id.into()),
        json!({"request_id":"disable-user","disabled":true}),
    )
    .await;
    assert_eq!(f.s.current_user(&user_token).await.unwrap_err().status, 401);
    f.mutate(
        AccountOperation::Status(id.into()),
        json!({"request_id":"enable-user","disabled":false}),
    )
    .await;
    assert_eq!(f.s.current_user(&user_token).await.unwrap_err().status, 401);
    assert_eq!(
        f.s.complete_login_challenge(
            challenge.body["challenge_id"].as_str().unwrap(),
            challenge.challenge_token.as_ref().unwrap(),
            Some("123456"),
            None
        )
        .await
        .err()
        .unwrap()
        .code,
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
    let token = login.session_token.unwrap();
    let first = f.s.current_user(&f.token).await.unwrap();
    let (a, b) = tokio::join!(
        f.s.mutate_account(
            &f.token,
            AccountOperation::Status(first.id),
            mutation(json!({"request_id":"demote-first","admin":false}))
        ),
        f.s.mutate_account(
            &token,
            AccountOperation::Status(id.into()),
            mutation(json!({"request_id":"demote-second","admin":false}))
        )
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code,
        "last_enabled_administrator"
    );
}
#[tokio::test]
async fn challenge_expiry_attempt_limits_and_logout_are_enforced() {
    let f = Fixture::new().await;
    let (codes, _) = f.enable_totp().await;
    let p = f.s.sign_in("admin", &f.password, None).await.unwrap();
    let id = p.body["challenge_id"].as_str().unwrap();
    let binding = p.challenge_token.as_ref().unwrap();
    for _ in 0..5 {
        assert_eq!(
            f.s.complete_login_challenge(id, binding, Some("invalid"), None)
                .await
                .err()
                .unwrap()
                .status,
            401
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
        .status,
        429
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
        .code,
        "challenge_unavailable"
    );
    f.s.logout(&f.token).await.unwrap();
    f.s.logout(&f.token).await.unwrap();
    assert_eq!(f.s.current_user(&f.token).await.unwrap_err().status, 401);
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
    let router = waymark_management::http::router(f.s.clone());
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
    let cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|h| h.to_str().unwrap())
        .find(|v| v.starts_with("waymark_session="))
        .unwrap();
    for flag in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(flag));
    }
    assert!(cookie.contains("Domain=example.test"));
    assert!(body.get("session_token").is_none());
    let cookie = cookie.split(';').next().unwrap();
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
        "/web/sessions?page_size=1",
        Value::Null,
        Some(cookie),
        false,
    )
    .await;
    assert_eq!(sessions["items"].as_array().unwrap().len(), 1);
    assert!(sessions.get("next_page_token").is_some());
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
    let dir = tempfile::tempdir_in(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/auth-implementation/scratch"),
    )
    .unwrap();
    let path = dir.path().join("state.db");
    let s = service(Some(&path)).await;
    let password = s
        .initialize_authentication(policy())
        .await
        .unwrap()
        .unwrap()
        .password;
    let token = s
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .session_token
        .unwrap();
    let f = Fixture { s, password, token };
    let (codes, _) = f.enable_totp().await;
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    db.execute_unprepared("CREATE TRIGGER fail_auth_history BEFORE INSERT ON dashboard_mutations BEGIN SELECT RAISE(ABORT, 'injected'); END").await.unwrap();
    let input = json!({"request_id":"password-rollback","new_password":"Another private password!","proof":{"password":f.password.as_str(),"recovery_code":codes["codes"][0]["code"]}});
    assert_eq!(
        f.s.mutate_account(
            &f.token,
            AccountOperation::Password,
            mutation(input.clone())
        )
        .await
        .unwrap_err()
        .status,
        503
    );
    assert_eq!(
        f.s.account_security(&f.token)
            .await
            .unwrap()
            .recovery_codes_remaining,
        10
    );
    db.execute_unprepared("DROP TRIGGER fail_auth_history")
        .await
        .unwrap();
    f.mutate(AccountOperation::Password, input).await;
    f.s.shutdown().await.unwrap();
    drop(f.s);
    let restarted = service(Some(&path)).await;
    assert!(
        restarted
            .initialize_authentication(policy())
            .await
            .unwrap()
            .is_none()
    );
    assert!(restarted.current_user(&f.token).await.is_ok());
    let pending = restarted
        .sign_in("admin", "Another private password!", None)
        .await
        .unwrap();
    assert_eq!(
        restarted
            .complete_login_challenge(
                pending.body["challenge_id"].as_str().unwrap(),
                pending.challenge_token.as_ref().unwrap(),
                None,
                Some(codes["codes"][0]["code"].as_str().unwrap())
            )
            .await
            .err()
            .unwrap()
            .code,
        "authentication_failed"
    );
    // SQL rows contain verifier material or encrypted delivery results, never raw proofs.
    use sea_orm::{DbBackend, Statement};
    let rows = db
        .query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT input_hash,result FROM dashboard_mutations".to_owned(),
        ))
        .await
        .unwrap();
    for row in rows {
        let bytes: Vec<u8> = row.try_get("", "result").unwrap();
        assert!(
            !bytes
                .windows(f.password.len())
                .any(|w| w == f.password.as_bytes())
        );
        let hash: Vec<u8> = row.try_get("", "input_hash").unwrap();
        assert_eq!(hash.len(), 32);
    }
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
            .session_token
            .unwrap();
    let enrolled =
        f.s.mutate_account(
            &token,
            AccountOperation::BeginTotp,
            mutation(
                json!({"request_id":"recipient-enroll","proof":{"password":"A private password!"}}),
            ),
        )
        .await
        .unwrap();
    let codes=f.s.mutate_account(&token,AccountOperation::ConfirmTotp(enrolled["id"].as_str().unwrap().into()),mutation(json!({"request_id":"recipient-confirm","totp":totp(enrolled["secret"].as_str().unwrap(),epoch()),"proof":{"password":"A private password!"}}))).await.unwrap();
    let pending =
        f.s.sign_in("recipient", "A private password!", None)
            .await
            .unwrap();
    f.mutate(AccountOperation::ResetPassword(id.into()),json!({"request_id":"reset-recipient","password":"New recipient password!","proof":f.proof()})).await;
    assert!(f.s.current_user(&token).await.is_ok());
    assert!(f.s.account_security(&token).await.unwrap().totp_enabled);
    assert_eq!(
        f.s.complete_login_challenge(
            pending.body["challenge_id"].as_str().unwrap(),
            pending.challenge_token.as_ref().unwrap(),
            None,
            Some(codes["codes"][0]["code"].as_str().unwrap())
        )
        .await
        .err()
        .unwrap()
        .code,
        "challenge_unavailable"
    );
    let fresh =
        f.s.sign_in("recipient", "New recipient password!", None)
            .await
            .unwrap();
    assert!(fresh.challenge_token.is_some());
    f.mutate(
        AccountOperation::ResetMfa(id.into()),
        json!({"request_id":"reset-factor","proof":f.proof()}),
    )
    .await;
    assert!(!f.s.account_security(&token).await.unwrap().totp_enabled);
    assert!(
        f.s.sign_in("recipient", "New recipient password!", None)
            .await
            .unwrap()
            .session_token
            .is_some()
    );
}
#[tokio::test]
async fn retired_enrollments_and_recovery_sets_never_reappear_on_retry() {
    let f = Fixture::new().await;
    let enrollment = f.enroll().await;
    let id = enrollment["id"].as_str().unwrap();
    let confirm = json!({"request_id":"confirm","totp":totp(enrollment["secret"].as_str().unwrap(),epoch()),"proof":f.proof()});
    let op = AccountOperation::ConfirmTotp(id.into());
    let codes = f.mutate(op.clone(), confirm.clone()).await;
    let _replaced=f.mutate(AccountOperation::ReplaceRecoveryCodes,json!({"request_id":"replace","proof":{"password":f.password.as_str(),"recovery_code":codes["codes"][0]["code"]}})).await;
    assert_eq!(
        f.s.mutate_account(&f.token, op, mutation(confirm))
            .await
            .unwrap_err()
            .code,
        "security_result_unavailable"
    );
    assert_eq!(
        f.s.mutate_account(
            &f.token,
            AccountOperation::BeginTotp,
            mutation(json!({"request_id":"enroll","proof":f.proof()}))
        )
        .await
        .unwrap_err()
        .code,
        "security_result_unavailable"
    );
}
#[tokio::test]
async fn expired_session_and_retry_windows_do_not_extend_on_use() {
    let s = service(None).await;
    let mut config = policy();
    config.session_lifetime = Duration::from_secs(3 * 86400);
    let password = s
        .initialize_authentication(config)
        .await
        .unwrap()
        .unwrap()
        .password;
    let token = s
        .sign_in("admin", &password, None)
        .await
        .unwrap()
        .session_token
        .unwrap();
    let f = Fixture { s, password, token };
    let user = f.create("once", false).await;
    let input = json!({"request_id":"create-once","name":"once","password":"A private password!","admin":false,"proof":f.proof()});
    assert_eq!(
        f.mutate(AccountOperation::Create, input.clone()).await,
        user
    );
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
        f.s.mutate_account(&f.token, AccountOperation::Create, mutation(input))
            .await
            .unwrap_err()
            .code,
        "name_unavailable"
    );
    tokio::time::advance(Duration::from_secs(2 * 86400)).await;
    assert_eq!(f.s.current_user(&f.token).await.unwrap_err().status, 401);
    keep_running.abort();
}

#[tokio::test]
async fn http_mfa_flow_requires_the_pending_cookie_and_never_authorizes_with_it() {
    let f = Fixture::new().await;
    let router = waymark_management::http::router(f.s.clone());
    let cookie = format!("waymark_session={}", f.token.as_str());
    let (status, _, enrollment) = request(
        router.clone(),
        "POST",
        "/web/me/totp/enroll",
        json!({"request_id":"http-enroll","proof":f.proof()}),
        Some(&cookie),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let confirm = format!(
        "/web/me/totp/{}/confirm",
        enrollment["id"].as_str().unwrap()
    );
    let (status,_,codes)=request(router.clone(),"POST",&confirm,json!({"request_id":"http-confirm","totp":totp(enrollment["secret"].as_str().unwrap(),epoch()),"proof":f.proof()}),Some(&cookie),true).await;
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
    assert_eq!(headers.get_all(header::SET_COOKIE).iter().count(), 2);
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
    let (status,_,body)=request(router,"POST","/web/me/password",json!({"request_id":"missing-factor","new_password":"A replacement password","proof":f.proof()}),Some(&cookie),true).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "proof_failed");
}
