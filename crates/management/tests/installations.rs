#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
};
use http::{HeaderMap, Request, StatusCode, header};
use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tower::ServiceExt;
use waymark_management::{
    Core, CoreConfig,
    authentication::{AccountCommand, AccountRequest, AuthenticationPolicy, EncryptionKey},
};
use waymark_protocol::{CallContext, ClientAuthentication, Interconnect, Tunnel};

fn config() -> CoreConfig {
    CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    }
}
fn key() -> EncryptionKey {
    EncryptionKey::new([73; 32])
}
fn policy() -> AuthenticationPolicy {
    AuthenticationPolicy {
        installation_lifetime: Duration::from_secs(600),
        ..AuthenticationPolicy::default()
    }
}
async fn open(path: Option<&Path>) -> Core {
    match path {
        Some(path) => Core::open(config(), path).await.unwrap(),
        None => Core::in_memory(config()).await.unwrap(),
    }
}
fn directory() -> tempfile::TempDir {
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/installation-approval/tests");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::tempdir_in(root).unwrap()
}
struct Fixture {
    core: Core,
    router: Router,
    session: String,
    admin: String,
}
impl Fixture {
    async fn new(path: Option<&Path>) -> Self {
        let core = open(path).await;
        let password = core
            .initialize_authentication(key(), policy())
            .await
            .unwrap()
            .unwrap()
            .password;
        let session = core
            .sign_in("admin", &password, None)
            .await
            .unwrap()
            .dashboard_token
            .unwrap()
            .to_string();
        let admin = core.current_user(&session).await.unwrap().id;
        let router = waymark_management::http::router(core.clone());
        Self {
            core,
            router,
            session,
            admin,
        }
    }
    async fn decide(&self, id: &str, approve: bool, request: &str) -> StatusCode {
        call(
            &self.router,
            "POST",
            &format!("/web/installations/{id}/decision"),
            Some(&self.session),
            Some(if approve {
                json!({"approve":true,"name":"Development laptop","request_id":request})
            } else {
                json!({"approve":false,"request_id":request})
            }),
            true,
        )
        .await
        .0
    }
}
fn request(
    method: &str,
    path: &str,
    session: Option<&str>,
    input: Option<Value>,
    csrf: bool,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "login.example.test")
        .extension(ConnectInfo(
            "192.0.2.10:1234".parse::<std::net::SocketAddr>().unwrap(),
        ));
    if let Some(session) = session {
        builder = builder.header("cookie", format!("waymark_dashboard={session}"));
    }
    if csrf {
        builder = builder
            .header("origin", "https://login.example.test")
            .header("x-waymark-csrf", "1");
    }
    let body = if let Some(input) = input {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&input).unwrap())
    } else {
        Body::empty()
    };
    builder.body(body).unwrap()
}
async fn call(
    router: &Router,
    method: &str,
    path: &str,
    session: Option<&str>,
    input: Option<Value>,
    csrf: bool,
) -> (StatusCode, Value, HeaderMap) {
    let response = router
        .clone()
        .oneshot(request(method, path, session, input, csrf))
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        if headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"))
        {
            serde_json::from_slice(&bytes).unwrap()
        } else {
            Value::String(String::from_utf8(bytes.to_vec()).unwrap())
        }
    };
    (status, value, headers)
}
async fn install(router: &Router) -> Value {
    let (status, value, headers) =
        call(router, "POST", "/interconnect/install", None, None, false).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        value["url"],
        format!(
            "https://login.example.test/approve?id={}",
            value["id"].as_str().unwrap()
        )
    );
    value
}
async fn confirm(router: &Router, token: &str) -> (StatusCode, Value, HeaderMap) {
    call(
        router,
        "POST",
        "/interconnect/confirm",
        None,
        Some(json!({"installation_token":token})),
        false,
    )
    .await
}

#[tokio::test]
async fn public_installation_requires_an_administrator_decision_and_recovers_confirmation() {
    let f = Fixture::new(None).await;
    let issued = install(&f.router).await;
    let id = issued["id"].as_str().unwrap();
    let token = issued["installation_token"].as_str().unwrap();
    assert_eq!(confirm(&f.router, token).await.0, StatusCode::ACCEPTED);
    assert_eq!(
        call(
            &f.router,
            "GET",
            &format!("/web/installations/{id}"),
            None,
            None,
            false
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let request = AccountRequest {
        request_id: "ordinary".into(),
        proof: None,
        command: AccountCommand::EnrollUser {
            name: "ordinary".into(),
            password: "An ordinary password".into(),
            admin: false,
        },
    };
    f.core
        .execute_account_command(&f.session, request)
        .await
        .unwrap();
    let ordinary = f
        .core
        .sign_in("ordinary", "An ordinary password", None)
        .await
        .unwrap()
        .dashboard_token
        .unwrap();
    assert_eq!(
        call(
            &f.router,
            "POST",
            &format!("/web/installations/{id}/decision"),
            Some(&ordinary),
            Some(json!({"approve":true,"name":"Development laptop","request_id":"approve"})),
            true
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &f.router,
            "GET",
            "/web/installations",
            Some(&ordinary),
            None,
            false
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &f.router,
            "POST",
            &format!("/web/installations/{id}/decision"),
            Some(&f.session),
            Some(json!({"approve":true,"name":"Development laptop","request_id":"approve"})),
            false
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, details, _) = call(
        &f.router,
        "GET",
        &format!("/web/installations/{id}"),
        Some(&f.session),
        None,
        false,
    )
    .await;
    assert!(details["approved"].is_null());
    assert!(!details.to_string().contains(token));
    assert_eq!(f.decide(id, true, "approve").await, StatusCode::NO_CONTENT);
    assert_eq!(f.decide(id, true, "approve").await, StatusCode::NO_CONTENT);
    assert_eq!(f.decide(id, false, "approve").await, StatusCode::CONFLICT);
    assert_eq!(f.decide(id, false, "different").await, StatusCode::CONFLICT);
    let (status, confirmation, headers) = confirm(&f.router, token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(confirmation["client_id"], id);
    assert_eq!(confirm(&f.router, token).await.1, confirmation);
    for access_token in [token, confirmation["refresh_token"].as_str().unwrap()] {
        assert!(
            f.core
                .authenticate_connection(CallContext::with_access_token(access_token))
                .await
                .is_err()
        );
    }
    install(&f.router).await;
    let (status, page, _) = call(
        &f.router,
        "GET",
        "/web/installations?page_size=1",
        Some(&f.session),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert!(page["next_page_token"].is_string());
    let (_, next, _) = call(
        &f.router,
        "GET",
        &format!(
            "/web/installations?page_size=1&page_token={}",
            page["next_page_token"].as_str().unwrap()
        ),
        Some(&f.session),
        None,
        false,
    )
    .await;
    assert_ne!(page["items"][0]["id"], next["items"][0]["id"]);
    for secret in [token, confirmation["refresh_token"].as_str().unwrap()] {
        assert!(!page.to_string().contains(secret));
        assert!(!next.to_string().contains(secret));
    }
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn denied_and_expired_installations_never_confirm_and_retries_keep_current_authority() {
    let f = Fixture::new(None).await;
    let denied = install(&f.router).await;
    assert_eq!(
        f.decide(denied["id"].as_str().unwrap(), false, "deny")
            .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        confirm(&f.router, denied["installation_token"].as_str().unwrap())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let approved = install(&f.router).await;
    let id = approved["id"].as_str().unwrap();
    assert_eq!(f.decide(id, true, "approved").await, StatusCode::NO_CONTENT);
    let confirmed = confirm(&f.router, approved["installation_token"].as_str().unwrap())
        .await
        .1;
    f.core
        .revoke_installation(&f.admin, confirmed["client_id"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(
        confirm(&f.router, approved["installation_token"].as_str().unwrap())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.core.installation(&f.session, id).await.unwrap().revoked,
        Some(true)
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(601)).await;
    tokio::time::resume();
    for issued in [&approved, &denied] {
        assert_eq!(
            confirm(&f.router, issued["installation_token"].as_str().unwrap())
                .await
                .0,
            StatusCode::GONE
        );
    }
    assert_eq!(f.decide(id, true, "approved").await, StatusCode::NO_CONTENT);
    f.core.logout(&f.session).await.unwrap();
    assert_eq!(
        f.decide(id, true, "approved").await,
        StatusCode::UNAUTHORIZED
    );
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn concurrent_confirmation_is_atomic_and_the_secret_survives_restart_encrypted() {
    use sha2::{Digest, Sha256};
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    let id = issued["id"].as_str().unwrap();
    let token = issued["installation_token"].as_str().unwrap();
    assert_eq!(f.decide(id, true, "approve").await, StatusCode::NO_CONTENT);
    let second = open(Some(&path)).await;
    assert!(
        second
            .initialize_authentication(key(), policy())
            .await
            .unwrap()
            .is_none()
    );
    let (a, b) = tokio::join!(
        f.core.confirm_installation(token),
        second.confirm_installation(token)
    );
    let confirmation = a.unwrap().unwrap();
    assert_eq!(Some(confirmation.clone()), b.unwrap());
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let client = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT credential_hash,refresh_token_hash FROM clients WHERE id=?",
            [id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(
        client
            .try_get::<Option<Vec<u8>>>("", "credential_hash")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        client.try_get::<Vec<u8>>("", "refresh_token_hash").unwrap(),
        Sha256::digest(confirmation["refresh_token"].as_str().unwrap().as_bytes()).to_vec()
    );
    let stored = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT confirmation,token_hash FROM installation_requests WHERE id=?",
            [id.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    let cipher: Vec<u8> = stored.try_get("", "confirmation").unwrap();
    assert!(
        !cipher
            .windows(confirmation["refresh_token"].as_str().unwrap().len())
            .any(|w| w == confirmation["refresh_token"].as_str().unwrap().as_bytes())
    );
    assert_eq!(
        stored.try_get::<Vec<u8>>("", "token_hash").unwrap(),
        Sha256::digest(token.as_bytes()).to_vec()
    );
    db.close().await.unwrap();
    second.shutdown().await.unwrap();
    f.core.shutdown().await.unwrap();
    drop(second);
    drop(f);
    let restarted = open(Some(&path)).await;
    assert!(
        restarted
            .initialize_authentication(key(), policy())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        restarted.confirm_installation(token).await.unwrap(),
        Some(confirmation)
    );
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn approval_names_are_validated_and_survive_confirmation_expiry_and_restart() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    let id = issued["id"].as_str().unwrap();
    let endpoint = format!("/web/installations/{id}/decision");
    for name in [
        Value::Null,
        json!(""),
        json!("   "),
        json!("bad\nname"),
        json!("x".repeat(201)),
    ] {
        assert_eq!(
            call(
                &f.router,
                "POST",
                &endpoint,
                Some(&f.session),
                Some(json!({"approve":true,"name":name,"request_id":"name"})),
                true
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        call(
            &f.router,
            "POST",
            &endpoint,
            Some(&f.session),
            Some(json!({"approve":true,"request_id":"name"})),
            true
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let input = json!({"approve":true,"name":"  家用 laptop  ","request_id":"name"});
    assert_eq!(
        call(
            &f.router,
            "POST",
            &endpoint,
            Some(&f.session),
            Some(input.clone()),
            true
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &f.router,
            "POST",
            &endpoint,
            Some(&f.session),
            Some(input),
            true
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &f.router,
            "POST",
            &endpoint,
            Some(&f.session),
            Some(json!({"approve":true,"name":"other","request_id":"name"})),
            true
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let token = issued["installation_token"].as_str().unwrap();
    let confirmation = confirm(&f.router, token).await.1;
    assert_eq!(
        f.core
            .installation(&f.session, id)
            .await
            .unwrap()
            .name
            .as_deref()
            .unwrap(),
        "家用 laptop"
    );
    assert_eq!(confirm(&f.router, token).await.1, confirmation);
    let session = f.session.clone();
    f.core.shutdown().await.unwrap();
    drop(f);
    let legacy = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    legacy
        .execute_unprepared("ALTER TABLE installation_requests DROP COLUMN name")
        .await
        .unwrap();
    legacy
        .execute_unprepared(
            "DELETE FROM seaql_migrations WHERE version='m20261109_000007_installation_names'",
        )
        .await
        .unwrap();
    legacy.close().await.unwrap();
    let restarted = open(Some(&path)).await;
    restarted
        .initialize_authentication(key(), policy())
        .await
        .unwrap();
    assert_eq!(
        restarted
            .installation(&session, id)
            .await
            .unwrap()
            .name
            .as_deref()
            .unwrap(),
        "家用 laptop"
    );
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    db.execute_unprepared("UPDATE installation_requests SET expires_at=0")
        .await
        .unwrap();
    db.close().await.unwrap();
    let installations = restarted.list_installations(&session).await.unwrap();
    assert_eq!(
        installations
            .iter()
            .find(|item| item.id == id)
            .unwrap()
            .name
            .as_deref()
            .unwrap(),
        "家用 laptop"
    );
    assert_eq!(
        restarted
            .installation(&session, id)
            .await
            .unwrap()
            .name
            .as_deref()
            .unwrap(),
        "家用 laptop"
    );
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn refresh_deduplicates_only_the_latest_rotation_and_keeps_older_access_tokens() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    let id = issued["id"].as_str().unwrap();
    assert_eq!(f.decide(id, true, "approve").await, StatusCode::NO_CONTENT);
    let confirmed = confirm(&f.router, issued["installation_token"].as_str().unwrap())
        .await
        .1;
    let initial = confirmed["refresh_token"].as_str().unwrap();
    let input = json!({"refresh_token":initial,"request_id":"first"});
    let (status, first, headers) = call(
        &f.router,
        "POST",
        "/interconnect/refresh",
        None,
        Some(input.clone()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        call(
            &f.router,
            "POST",
            "/interconnect/refresh",
            None,
            Some(input),
            false
        )
        .await
        .1,
        first
    );
    assert_eq!(
        f.core
            .refresh_installation(initial, "other")
            .await
            .unwrap_err()
            .status,
        401
    );
    assert_eq!(
        f.core
            .refresh_installation(first["refresh_token"].as_str().unwrap(), "first")
            .await
            .unwrap_err()
            .status,
        409
    );
    let old = f
        .core
        .authenticate_connection(CallContext::with_access_token(
            first["access_token"].as_str().unwrap(),
        ))
        .await
        .unwrap();
    let second = f
        .core
        .refresh_installation(first["refresh_token"].as_str().unwrap(), "second")
        .await
        .unwrap();
    assert!(!old.cancellation.is_cancelled());
    assert_eq!(
        f.core
            .refresh_installation(initial, "first")
            .await
            .unwrap_err()
            .status,
        401
    );
    assert_eq!(
        f.core
            .refresh_installation(first["refresh_token"].as_str().unwrap(), "second")
            .await
            .unwrap(),
        second
    );
    for response in [&first, &second] {
        let connection = f
            .core
            .authenticate_connection(CallContext::with_access_token(
                response["access_token"].as_str().unwrap(),
            ))
            .await
            .unwrap();
        connection.cancellation.cancel();
    }
    assert_eq!(
        f.core
            .installation(&f.session, id)
            .await
            .unwrap()
            .name
            .as_deref()
            .unwrap(),
        "Development laptop"
    );
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let cached = db
        .query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT response FROM refresh_responses",
        ))
        .await
        .unwrap();
    assert_eq!(cached.len(), 1);
    let encrypted: Vec<u8> = cached[0].try_get("", "response").unwrap();
    for key in ["refresh_token", "access_token"] {
        let bytes = second[key].as_str().unwrap().as_bytes();
        assert!(!encrypted.windows(bytes.len()).any(|part| part == bytes));
    }
    db.close().await.unwrap();
    old.cancellation.cancel();
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn refresh_is_atomic_across_instances_and_recovers_after_restart() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    assert_eq!(
        f.decide(issued["id"].as_str().unwrap(), true, "approve")
            .await,
        StatusCode::NO_CONTENT
    );
    let confirmed = confirm(&f.router, issued["installation_token"].as_str().unwrap())
        .await
        .1;
    let initial = confirmed["refresh_token"].as_str().unwrap();
    let other = open(Some(&path)).await;
    other
        .initialize_authentication(key(), policy())
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        f.core.refresh_installation(initial, "first"),
        other.refresh_installation(initial, "first")
    );
    let first = a.unwrap();
    assert_eq!(first, b.unwrap());
    let token = first["refresh_token"].as_str().unwrap();
    let (a, b) = tokio::join!(
        f.core.refresh_installation(token, "a"),
        other.refresh_installation(token, "b")
    );
    let (second, request) = match (a, b) {
        (Ok(value), Err(error)) => {
            assert_eq!(error.status, 401);
            (value, "a")
        }
        (Err(error), Ok(value)) => {
            assert_eq!(error.status, 401);
            (value, "b")
        }
        _ => panic!("one rotation must succeed"),
    };
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    db.execute_unprepared("CREATE TRIGGER reject_access BEFORE INSERT ON access_tokens BEGIN SELECT RAISE(ABORT,'test rejection'); END").await.unwrap();
    assert_eq!(
        f.core
            .refresh_installation(second["refresh_token"].as_str().unwrap(), "failed")
            .await
            .unwrap_err()
            .status,
        503
    );
    assert_eq!(
        f.core.refresh_installation(token, request).await.unwrap(),
        second
    );
    db.execute_unprepared("DROP TRIGGER reject_access")
        .await
        .unwrap();
    db.close().await.unwrap();
    other.shutdown().await.unwrap();
    f.core.shutdown().await.unwrap();
    drop(other);
    drop(f);
    let restarted = open(Some(&path)).await;
    restarted
        .initialize_authentication(key(), policy())
        .await
        .unwrap();
    assert_eq!(
        restarted
            .refresh_installation(token, request)
            .await
            .unwrap(),
        second
    );
    assert!(
        restarted
            .refresh_installation(second["refresh_token"].as_str().unwrap(), "next")
            .await
            .is_ok()
    );
    assert_eq!(
        restarted
            .refresh_installation(token, request)
            .await
            .unwrap_err()
            .status,
        401
    );
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn access_expiry_rejects_new_connections_and_revocation_ends_existing_connections() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    let id = issued["id"].as_str().unwrap();
    assert_eq!(f.decide(id, true, "approve").await, StatusCode::NO_CONTENT);
    let confirmed = confirm(&f.router, issued["installation_token"].as_str().unwrap())
        .await
        .1;
    let initial = confirmed["refresh_token"].as_str().unwrap();
    let first = f.core.refresh_installation(initial, "first").await.unwrap();
    let old = f
        .core
        .authenticate_connection(CallContext::with_access_token(
            first["access_token"].as_str().unwrap(),
        ))
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(86400)).await;
    tokio::time::resume();
    let second = f
        .core
        .refresh_installation(first["refresh_token"].as_str().unwrap(), "second")
        .await
        .unwrap();
    let newer = f
        .core
        .authenticate_connection(CallContext::with_access_token(
            second["access_token"].as_str().unwrap(),
        ))
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6 * 86400 + 1)).await;
    tokio::time::resume();
    assert!(!old.cancellation.is_cancelled());
    // The authenticated connection can still make new RPCs after its original token expires.
    let mut api = waymark_interconnect::in_process(f.core.clone());
    assert_eq!(
        api.authenticate(
            old.request(waymark_protocol::Token {
                token: "unknown".into()
            })
            .unwrap()
        )
        .await
        .unwrap_err()
        .message(),
        "token_invalid"
    );
    assert!(!newer.cancellation.is_cancelled());
    assert!(
        f.core
            .authenticate_connection(CallContext::with_access_token(
                first["access_token"].as_str().unwrap()
            ))
            .await
            .is_err()
    );
    let still_valid = f
        .core
        .authenticate_connection(CallContext::with_access_token(
            second["access_token"].as_str().unwrap(),
        ))
        .await
        .unwrap();
    f.core.revoke_installation(&f.admin, id).await.unwrap();
    assert!(old.cancellation.is_cancelled());
    assert!(newer.cancellation.is_cancelled());
    assert!(still_valid.cancellation.is_cancelled());
    assert!(
        f.core
            .authenticate_connection(CallContext::with_access_token(
                second["access_token"].as_str().unwrap()
            ))
            .await
            .is_err()
    );
    assert_eq!(
        f.core
            .refresh_installation(first["refresh_token"].as_str().unwrap(), "second")
            .await
            .unwrap_err()
            .status,
        401
    );
    assert_eq!(
        f.core
            .refresh_installation(second["refresh_token"].as_str().unwrap(), "third")
            .await
            .unwrap_err()
            .status,
        401
    );
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn websocket_calls_survive_token_expiry_and_revocation_still_ends_the_connection() {
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;
    use tokio_util::sync::CancellationToken;
    use waymark_protocol::{ClientEvent, Open, client_event};

    for expire in [false, true] {
        let dir = directory();
        let path = dir.path().join("core.db");
        let f = Fixture::new(Some(&path)).await;
        let issued = install(&f.router).await;
        let id = issued["id"].as_str().unwrap();
        assert_eq!(f.decide(id, true, "approve").await, StatusCode::NO_CONTENT);
        let confirmed = confirm(&f.router, issued["installation_token"].as_str().unwrap())
            .await
            .1;
        let first = f
            .core
            .refresh_installation(confirmed["refresh_token"].as_str().unwrap(), "first")
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let router = waymark_interconnect::router(f.core.clone(), f.core.rate_limiter());
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(stopped.cancelled_owned())
            .await
            .unwrap();
        });
        let mut api = waymark_interconnect::connect_websocket(
            format!("ws://{address}/interconnect"),
            first["access_token"].as_str().unwrap().into(),
        )
        .await
        .unwrap();
        let (sender, receiver) = mpsc::channel(4);
        sender
            .send(ClientEvent {
                event: Some(client_event::Event::Open(Open::default())),
            })
            .await
            .unwrap();
        let mut events = api
            .connect(tonic::Request::new(ReceiverStream::new(receiver)))
            .await
            .unwrap()
            .into_inner();
        assert!(events.message().await.unwrap().is_some());
        f.core
            .refresh_installation(first["refresh_token"].as_str().unwrap(), "second")
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), events.message())
                .await
                .is_err()
        );
        if expire {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(7 * 86400 + 1)).await;
            tokio::time::resume();
            assert_eq!(
                api.authenticate(tonic::Request::new(waymark_protocol::Token {
                    token: "unknown".into()
                }))
                .await
                .unwrap_err()
                .message(),
                "token_invalid"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(20), events.message())
                    .await
                    .is_err()
            );
            assert!(
                waymark_interconnect::connect_websocket(
                    format!("ws://{address}/interconnect"),
                    first["access_token"].as_str().unwrap().into()
                )
                .await
                .is_err()
            );
        }
        f.core.revoke_installation(&f.admin, id).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(2), events.message())
            .await
            .unwrap();
        assert!(ended.is_err() || ended.unwrap().is_none());
        drop(events);
        drop(sender);
        drop(api);
        stop.cancel();
        server.await.unwrap();
        f.core.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn failed_client_creation_does_not_consume_confirmation() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    assert_eq!(
        f.decide(issued["id"].as_str().unwrap(), true, "approve")
            .await,
        StatusCode::NO_CONTENT
    );
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    db.execute_unprepared("CREATE TRIGGER reject_installation BEFORE INSERT ON clients BEGIN SELECT RAISE(ABORT,'test rejection'); END").await.unwrap();
    let token = issued["installation_token"].as_str().unwrap();
    assert_eq!(
        confirm(&f.router, token).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    db.execute_unprepared("DROP TRIGGER reject_installation")
        .await
        .unwrap();
    let (status, confirmed, _) = confirm(&f.router, token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(confirm(&f.router, token).await.1, confirmed);
    db.close().await.unwrap();
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn concurrent_opposite_decisions_cannot_change_the_first_decision() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let issued = install(&f.router).await;
    let id = issued["id"].as_str().unwrap();
    let other = open(Some(&path)).await;
    other
        .initialize_authentication(key(), policy())
        .await
        .unwrap();
    let (approved, denied) = tokio::join!(
        f.core
            .decide_installation(&f.session, id, true, Some("Development laptop"), "approve"),
        other.decide_installation(&f.session, id, false, None, "deny"),
    );
    assert_ne!(approved.is_ok(), denied.is_ok());
    let (expected, error) = match (approved, denied) {
        (Ok(()), Err(error)) => (StatusCode::OK, error),
        (Err(error), Ok(())) => (StatusCode::FORBIDDEN, error),
        _ => panic!("exactly one decision must succeed"),
    };
    assert_eq!(error.status, 409);
    assert_eq!(
        confirm(&f.router, issued["installation_token"].as_str().unwrap())
            .await
            .0,
        expected
    );
    other.shutdown().await.unwrap();
    f.core.shutdown().await.unwrap();
}

#[tokio::test]
async fn upgrading_client_credentials_preserves_local_access_routes_and_foreign_keys() {
    let dir = directory();
    let path = dir.path().join("core.db");
    let f = Fixture::new(Some(&path)).await;
    let access_token = f
        .core
        .bootstrap_local(
            "local",
            Some(Tunnel {
                id: "tunnel".into(),
                token: "connector".into(),
            }),
        )
        .await
        .unwrap();
    let context = CallContext::with_access_token(access_token.access_token.clone());
    let route = f
        .core
        .add_route(
            context
                .request(waymark_protocol::AddRouteRequest {
                    hostname: "app.example.test".into(),
                    paths: vec!["/".into()],
                })
                .unwrap(),
        )
        .await
        .unwrap()
        .into_inner();
    let session = f.session.clone();
    f.core.shutdown().await.unwrap();
    drop(f);
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    for sql in [
        "PRAGMA foreign_keys=OFF",
        "CREATE TABLE old_clients(id TEXT NOT NULL PRIMARY KEY,display_name TEXT NOT NULL,approved_seconds BIGINT,approved_nanos INTEGER,revoked BOOLEAN NOT NULL,credential_hash BLOB NOT NULL UNIQUE,tunnel_id TEXT,connector_token TEXT,tunnel_expires_seconds BIGINT,tunnel_expires_nanos INTEGER,FOREIGN KEY(tunnel_id) REFERENCES tunnels(id) ON UPDATE CASCADE ON DELETE RESTRICT)",
        "INSERT INTO old_clients SELECT id,display_name,approved_seconds,approved_nanos,revoked,credential_hash,tunnel_id,connector_token,tunnel_expires_seconds,tunnel_expires_nanos FROM clients",
        "DROP TABLE installation_requests",
        "DROP TABLE clients",
        "ALTER TABLE old_clients RENAME TO clients",
        "DELETE FROM seaql_migrations WHERE version='m20261108_000006_installations'",
        "PRAGMA foreign_keys=ON",
    ] {
        db.execute_unprepared(sql).await.unwrap();
    }
    db.close().await.unwrap();
    let restarted = open(Some(&path)).await;
    assert!(
        restarted
            .initialize_authentication(key(), policy())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        restarted
            .bootstrap_local("local", None)
            .await
            .unwrap()
            .access_token,
        access_token.access_token
    );
    assert_eq!(
        restarted
            .add_route(
                context
                    .request(waymark_protocol::AddRouteRequest {
                        hostname: route.hostname.clone(),
                        paths: route.paths.clone(),
                    })
                    .unwrap()
            )
            .await
            .unwrap()
            .into_inner(),
        route
    );
    assert_eq!(
        restarted
            .get_tunnel(context.request(()).unwrap())
            .await
            .unwrap()
            .into_inner()
            .token,
        "connector"
    );
    let issued = restarted.install().await.unwrap();
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    assert!(
        db.query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA foreign_key_check"
        ))
        .await
        .unwrap()
        .is_empty()
    );
    db.close().await.unwrap();
    restarted
        .decide_installation(
            &session,
            issued["id"].as_str().unwrap(),
            true,
            Some("Migration client"),
            "migration-approval",
        )
        .await
        .unwrap();
    assert!(
        restarted
            .confirm_installation(issued["installation_token"].as_str().unwrap())
            .await
            .unwrap()
            .is_some()
    );
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn installation_http_validates_inputs_and_uses_shared_public_limits() {
    let f = Fixture::new(None).await;
    for (path, input) in [
        ("/interconnect/install", json!({})),
        ("/interconnect/confirm", json!({})),
        ("/interconnect/confirm", json!({"installation_token":null})),
        (
            "/interconnect/confirm",
            json!({"installation_token":"x","extra":true}),
        ),
    ] {
        assert_eq!(
            call(&f.router, "POST", path, None, Some(input), false)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let mut wrong_host = request("POST", "/interconnect/install", None, None, false);
    wrong_host
        .headers_mut()
        .insert("host", "other.example.test".parse().unwrap());
    assert_eq!(
        f.router.clone().oneshot(wrong_host).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        confirm(&f.router, "unknown-token").await.0,
        StatusCode::GONE
    );
    let issued = install(&f.router).await;
    let path = format!(
        "/web/installations/{}/decision",
        issued["id"].as_str().unwrap()
    );
    for input in [
        json!({"approve":null,"request_id":"x"}),
        json!({"approve":true,"request_id":"x","extra":true}),
    ] {
        assert_eq!(
            call(
                &f.router,
                "POST",
                &path,
                Some(&f.session),
                Some(input),
                true
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    f.core.shutdown().await.unwrap();

    let mut limits = waymark_http::RateLimitConfig::default();
    limits.unauthenticated.requests = waymark_http::Budget {
        amount: 1,
        window: Duration::from_secs(3600),
        burst: 1,
    };
    let core = Core::in_memory_with_limiter(config(), waymark_http::RateLimiter::new(limits))
        .await
        .unwrap();
    core.initialize_authentication(key(), policy())
        .await
        .unwrap();
    let router = waymark_management::http::router(core.clone());
    assert_eq!(
        call(&router, "POST", "/interconnect/install", None, None, false)
            .await
            .0,
        StatusCode::CREATED
    );
    let (status, _, headers) = call(
        &router,
        "POST",
        "/interconnect/confirm",
        None,
        Some(json!({"installation_token":"unknown"})),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    assert_eq!(
        call(&router, "GET", "/web/me", None, None, false).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    core.shutdown().await.unwrap();
}
