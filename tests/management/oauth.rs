//! OAuth consent across browser ownership, account changes and SQLite restarts.
use crate::LoginParts;
use crate::{AccountCommand, AccountCommands, AccountRequest};
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use waymark::management::AssignedTunnel;
use waymark::management::{
    Core, CoreConfig, Kind,
    authentication::{AuthenticationPolicy, EncryptionKey, Proof},
    oauth::*,
};
use waymark::protocol::{CallContext, Interconnect, Route};
use zeroize::Zeroizing;

fn config() -> CoreConfig {
    CoreConfig {
        zone: "example.test".into(),
        hostname: "login.example.test".into(),
    }
}
fn request() -> OAuthAuthorizationRequest {
    serde_json::from_value(json!({"client_id":"https://client.example/metadata.json", "redirect_uri":"http://127.0.0.1:8765/callback?source=mcp", "response_type":"code", "resource":"https://app.example.test/mcp", "scope":"mcp", "code_challenge":data_encoding::BASE64URL_NOPAD.encode(&[42;32]), "code_challenge_method":"S256", "state":"original-state & x=1"})).unwrap()
}
fn metadata() -> OAuthClientMetadata {
    serde_json::from_value(json!({"client_id":request().client_id,"client_name":"Example client","redirect_uris":[request().redirect_uri]})).unwrap()
}
struct Fixture {
    core: Core,
    admin: Zeroizing<String>,
    password: Zeroizing<String>,
}
impl Fixture {
    async fn new(path: Option<&std::path::Path>) -> Self {
        let core = crate::with_test_clock(match path {
            Some(path) => Core::open(config(), path).await.unwrap(),
            None => Core::in_memory(config()).await.unwrap(),
        });
        let password = core
            .initialize_authentication(
                EncryptionKey::new([93; 32]),
                AuthenticationPolicy::default(),
            )
            .await
            .unwrap()
            .unwrap()
            .password;
        let admin = core
            .sign_in("admin", &password, None)
            .await
            .unwrap()
            .dashboard_token();
        let access = core
            .bootstrap_local(
                "Core",
                Some(AssignedTunnel {
                    id: "tunnel".into(),
                    token: "connector".into(),
                }),
            )
            .await
            .unwrap();
        let context = CallContext::with_access_token(access.access_token);
        for label in ["app", "second"] {
            core.add_route(
                context
                    .request(Route {
                        label: label.into(),
                    })
                    .unwrap(),
            )
            .await
            .unwrap();
        }
        Self {
            core,
            admin,
            password,
        }
    }
    async fn consent(&self) -> OAuthConsentRequest {
        self.core
            .request_oauth_consent(request(), metadata())
            .await
            .unwrap()
    }
    async fn command(&self, command: AccountCommand) -> Value {
        self.core
            .execute_account_command(
                &self.admin,
                AccountRequest {
                    command,
                    proof: Some(Proof {
                        password: self.password.to_string(),
                        totp: None,
                        recovery_code: None,
                    }),
                },
            )
            .await
            .unwrap()
    }
    async fn member(&self) -> (String, Zeroizing<String>) {
        let user = self
            .command(AccountCommand::EnrollUser {
                name: "member".into(),
                password: self.password.to_string(),
                admin: false,
            })
            .await;
        let session = self
            .core
            .sign_in("member", &self.password, None)
            .await
            .unwrap()
            .dashboard_token();
        (user["id"].as_str().unwrap().into(), session)
    }
}
fn query(url: &str, key: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .unwrap()
        .1
        .to_string()
}
#[tokio::test]
async fn consent_binding_decision_retry_and_revocation() {
    let f = Fixture::new(None).await;
    let consent = f.consent().await;
    assert_eq!(
        f.core
            .oauth_consent(&f.admin, "wrong", &consent.id)
            .await
            .err()
            .unwrap()
            .kind(),
        Kind::NotFound
    );
    assert_eq!(
        f.core
            .oauth_consent("wrong", &consent.binding_token, &consent.id)
            .await
            .err()
            .unwrap()
            .kind(),
        Kind::Unauthenticated
    );
    f.core
        .oauth_consent(&f.admin, &consent.binding_token, &consent.id)
        .await
        .unwrap();
    let (_, member) = f.member().await;
    f.core
        .oauth_consent(&member, &consent.binding_token, &consent.id)
        .await
        .unwrap();
    let first = f
        .core
        .decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, true)
        .await
        .unwrap();
    assert_eq!(
        f.core
            .decide_oauth_consent(&member, &consent.binding_token, &consent.id, true)
            .await
            .err()
            .unwrap()
            .kind(),
        Kind::PermissionDenied
    );
    assert_eq!(
        query(&first.redirect_url, "state"),
        request().state.unwrap()
    );
    assert_eq!(
        query(&first.redirect_url, "iss"),
        "https://login.example.test"
    );
    assert_eq!(query(&first.redirect_url, "code").len(), 43);
    assert_eq!(
        first.redirect_url,
        f.core
            .decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, true)
            .await
            .unwrap()
            .redirect_url
    );
    assert_eq!(
        f.core
            .decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, false)
            .await
            .err()
            .unwrap()
            .kind(),
        Kind::FailedPrecondition
    );
    let approvals = f.core.oauth_approvals(&f.admin).await.unwrap();
    assert_eq!(approvals.len(), 1);
    assert!(f.core.oauth_approvals(&member).await.unwrap().is_empty());
    assert_eq!(
        f.core
            .revoke_oauth_approval(&member, &approvals[0].id)
            .await
            .err()
            .unwrap()
            .kind(),
        Kind::NotFound
    );
    f.core
        .revoke_oauth_approval(&f.admin, &approvals[0].id)
        .await
        .unwrap();
    f.core
        .revoke_oauth_approval(&f.admin, &approvals[0].id)
        .await
        .unwrap();
    assert_eq!(
        f.core
            .decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, true)
            .await
            .err()
            .unwrap()
            .code(),
        "oauth_consent_unavailable"
    );
    let next = f.consent().await;
    f.core
        .decide_oauth_consent(&f.admin, &next.binding_token, &next.id, true)
        .await
        .unwrap();
    let approvals = f.core.oauth_approvals(&f.admin).await.unwrap();
    assert_eq!(approvals.len(), 2);
    assert_eq!(approvals.iter().filter(|a| !a.revoked).count(), 1);
}
#[tokio::test]
async fn concurrent_consent_reuses_only_exact_approval_and_denial_creates_none() {
    let f = Fixture::new(None).await;
    let a = f.consent().await;
    let b = f.consent().await;
    let (x, y) = tokio::join!(
        f.core
            .decide_oauth_consent(&f.admin, &a.binding_token, &a.id, true),
        f.core
            .decide_oauth_consent(&f.admin, &b.binding_token, &b.id, true)
    );
    assert_ne!(
        query(&x.unwrap().redirect_url, "code"),
        query(&y.unwrap().redirect_url, "code")
    );
    assert_eq!(f.core.oauth_approvals(&f.admin).await.unwrap().len(), 1);
    let mut different = request();
    different.resource = "https://second.example.test/mcp".into();
    let c = f
        .core
        .request_oauth_consent(different, metadata())
        .await
        .unwrap();
    f.core
        .decide_oauth_consent(&f.admin, &c.binding_token, &c.id, true)
        .await
        .unwrap();
    assert_eq!(f.core.oauth_approvals(&f.admin).await.unwrap().len(), 2);
    let denied = f.consent().await;
    let first = f
        .core
        .decide_oauth_consent(&f.admin, &denied.binding_token, &denied.id, false)
        .await
        .unwrap();
    assert_eq!(query(&first.redirect_url, "error"), "access_denied");
    assert_eq!(
        first.redirect_url,
        f.core
            .decide_oauth_consent(&f.admin, &denied.binding_token, &denied.id, false)
            .await
            .unwrap()
            .redirect_url
    );
    assert_eq!(f.core.oauth_approvals(&f.admin).await.unwrap().len(), 2);
    let mut bad = request();
    bad.resource = "https://missing.example.test/mcp".into();
    assert_eq!(
        f.core
            .request_oauth_consent(bad, metadata())
            .await
            .err()
            .unwrap()
            .code(),
        "invalid_target"
    );
}
#[tokio::test]
async fn disabling_or_deleting_user_invalidates_approval_and_codes() {
    let f = Fixture::new(None).await;
    let (user_id, member) = f.member().await;
    let c = f.consent().await;
    f.core
        .decide_oauth_consent(&member, &c.binding_token, &c.id, true)
        .await
        .unwrap();
    f.command(AccountCommand::ChangeStatus {
        user_id: user_id.clone(),
        disabled: Some(true),
        admin: None,
    })
    .await;
    let approvals = f.core.oauth_approvals(&f.admin).await.unwrap();
    assert!(approvals[0].revoked);
    f.command(AccountCommand::ChangeStatus {
        user_id: user_id.clone(),
        disabled: Some(false),
        admin: None,
    })
    .await;
    let member = f
        .core
        .sign_in("member", &f.password, None)
        .await
        .unwrap()
        .dashboard_token();
    assert_eq!(
        f.core
            .decide_oauth_consent(&member, &c.binding_token, &c.id, true)
            .await
            .err()
            .unwrap()
            .kind(),
        Kind::NotFound
    );
    let c = f.consent().await;
    f.core
        .decide_oauth_consent(&member, &c.binding_token, &c.id, true)
        .await
        .unwrap();
    f.command(AccountCommand::DeleteUser { user_id }).await;
    assert!(f.core.oauth_approvals(&f.admin).await.unwrap().is_empty());
}
#[tokio::test]
async fn consent_survives_restart_and_stores_no_plaintext_code_or_binding() {
    let dir = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
    let path = dir.path().join("oauth.sqlite");
    let f = Fixture::new(Some(&path)).await;
    let consent = f.consent().await;
    let decision = f
        .core
        .decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, true)
        .await
        .unwrap();
    let code = query(&decision.redirect_url, "code");
    f.core.shutdown().await.unwrap();
    for file in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        for secret in [code.as_bytes(), consent.binding_token.as_bytes()] {
            assert!(!bytes.windows(secret.len()).any(|s| s == secret));
        }
    }
    drop(f.core);
    let core = Core::open(config(), &path).await.unwrap();
    assert!(
        core.initialize_authentication(
            EncryptionKey::new([93; 32]),
            AuthenticationPolicy::default()
        )
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(
        core.decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, true)
            .await
            .unwrap()
            .redirect_url,
        decision.redirect_url
    );
    assert_eq!(core.oauth_approvals(&f.admin).await.unwrap().len(), 1);
    core.shutdown().await.unwrap();
}

async fn http(
    core: &Core,
    path: &str,
    method: &str,
    cookies: &str,
    csrf: bool,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "login.example.test")
        .header("cookie", cookies);
    if csrf {
        builder = builder
            .header("origin", "https://login.example.test")
            .header("x-waymark-csrf", "1");
    }
    let mut request = builder
        .header("content-type", "application/json")
        .body(Body::from(if method == "POST" {
            "{\"approve\":true}"
        } else {
            ""
        }))
        .unwrap();
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:54321".parse::<std::net::SocketAddr>().unwrap(),
    ));
    waymark::management::http::router(core.clone())
        .oneshot(request)
        .await
        .unwrap()
}
#[tokio::test]
async fn http_requires_sso_binding_csrf_and_rejects_untrusted_metadata_without_redirect() {
    let f = Fixture::new(None).await;
    let c = f.consent().await;
    let path = format!("/web/oauth/consents/{}", c.id);
    let session = format!("waymark_dashboard={}", f.admin.as_str());
    assert_eq!(
        http(&f.core, &path, "GET", "", false).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http(&f.core, &path, "GET", &session, false).await.status(),
        StatusCode::NOT_FOUND
    );
    let cookies = format!(
        "{session}; __Host-waymark_oauth_{}={}",
        c.id,
        c.binding_token.as_str()
    );
    assert_eq!(
        http(&f.core, &path, "GET", &cookies, false).await.status(),
        StatusCode::OK
    );
    let decision = format!("{path}/decision");
    assert_eq!(
        http(&f.core, &decision, "POST", &cookies, false)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let response = http(&f.core, &decision, "POST", &cookies, true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert!(!query(body["redirect_url"].as_str().unwrap(), "code").is_empty());
    for id in [
        "https://127.0.0.1/metadata",
        "https://[::1]/metadata",
        "https://169.254.169.254/metadata",
        "http://client.example/metadata",
    ] {
        let mut url = reqwest::Url::parse("https://login.example.test/oauth/authorize").unwrap();
        for (key, value) in serde_json::to_value(request())
            .unwrap()
            .as_object()
            .unwrap()
        {
            if let Some(value) = value.as_str() {
                url.query_pairs_mut()
                    .append_pair(key, if key == "client_id" { id } else { value });
            }
        }
        let response = http(
            &f.core,
            &format!("{}?{}", url.path(), url.query().unwrap()),
            "GET",
            "",
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get("location").is_none());
    }
}

#[tokio::test]
async fn token_endpoint_redeems_a_code_without_fetching_the_client_document() {
    use sha2::Digest;
    let f = Fixture::new(None).await;
    let verifier = "v".repeat(43);
    let mut authorization = request();
    authorization.code_challenge =
        data_encoding::BASE64URL_NOPAD.encode(&sha2::Sha256::digest(verifier.as_bytes()));
    let consent = f
        .core
        .request_oauth_consent(authorization.clone(), metadata())
        .await
        .unwrap();
    let decision = f
        .core
        .decide_oauth_consent(&f.admin, &consent.binding_token, &consent.id, true)
        .await
        .unwrap();
    let code = query(&decision.redirect_url, "code");
    // `client.example` serves no client document, so the exchange succeeds only without a fetch.
    let exchange = |client_id: &str, verifier: Option<&str>| {
        let mut form = reqwest::Url::parse("https://login.example.test/").unwrap();
        form.query_pairs_mut()
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", client_id)
            .append_pair("code", &code)
            .append_pair("redirect_uri", &authorization.redirect_uri)
            .append_pair("resource", &authorization.resource);
        if let Some(verifier) = verifier {
            form.query_pairs_mut()
                .append_pair("code_verifier", verifier);
        }
        let mut request = Request::builder()
            .method("POST")
            .uri("/oauth/token")
            .header("host", "login.example.test")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.query().unwrap().to_owned()))
            .unwrap();
        request.extensions_mut().insert(axum::extract::ConnectInfo(
            "127.0.0.1:54321".parse::<std::net::SocketAddr>().unwrap(),
        ));
        async {
            let response = waymark::management::http::router(f.core.clone())
                .oneshot(request)
                .await
                .unwrap();
            let status = response.status();
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                    .unwrap();
            (status, body)
        }
    };
    let (status, body) = exchange("https://other.example/metadata.json", Some(&verifier)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");
    let (status, body) = exchange(&authorization.client_id, Some(&verifier)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    let token = body["access_token"].as_str().unwrap();
    let consent_details = f
        .core
        .oauth_consent(&f.admin, &consent.binding_token, &consent.id)
        .await
        .unwrap();
    assert_eq!(consent_details.approved, Some(true));
    assert!(consent_details.redirect_url.is_none());
    let local = f.core.bootstrap_local("Core", None).await.unwrap();
    let installation = CallContext::with_access_token(local.access_token);
    let auth = || {
        f.core.authenticate(
            installation
                .request(waymark::protocol::Token {
                    token: token.into(),
                })
                .unwrap(),
        )
    };
    assert!(auth().await.is_ok());
    assert_eq!(
        exchange("https://other.example/metadata.json", None)
            .await
            .1["error"],
        "invalid_grant"
    );
    assert_eq!(
        auth().await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
}

#[tokio::test]
async fn code_and_pending_consent_expire_independently() {
    let f = Fixture::new(None).await;
    let decided = f.consent().await;
    f.core
        .decide_oauth_consent(&f.admin, &decided.binding_token, &decided.id, true)
        .await
        .unwrap();
    let pending = f.consent().await;
    tokio::time::pause();
    // Keep paused time from advancing automatically during SQLite worker replies.
    let running = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    tokio::time::advance(std::time::Duration::from_secs(301)).await;
    let detail = f
        .core
        .oauth_consent(&f.admin, &decided.binding_token, &decided.id)
        .await
        .unwrap();
    assert_eq!(detail.approved, Some(true));
    assert!(detail.redirect_url.is_none());
    assert_eq!(
        f.core
            .decide_oauth_consent(&f.admin, &decided.binding_token, &decided.id, true)
            .await
            .err()
            .unwrap()
            .code(),
        "oauth_consent_unavailable"
    );
    assert!(
        f.core
            .oauth_consent(&f.admin, &pending.binding_token, &pending.id)
            .await
            .is_ok()
    );
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    assert_eq!(
        f.core
            .oauth_consent(&f.admin, &pending.binding_token, &pending.id)
            .await
            .err()
            .unwrap()
            .code(),
        "oauth_consent_unknown"
    );
    assert_eq!(f.core.oauth_approvals(&f.admin).await.unwrap().len(), 1);
    running.abort();
}

#[tokio::test]
async fn registered_client_completes_authorization_without_stored_client() {
    use sha2::Digest;
    let f = Fixture::new(None).await;
    let send = |method: &str, uri: String, content_type: &str, body: String| {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "login.example.test")
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap();
        request.extensions_mut().insert(axum::extract::ConnectInfo(
            "127.0.0.1:54321".parse::<std::net::SocketAddr>().unwrap(),
        ));
        waymark::management::http::router(f.core.clone()).oneshot(request)
    };
    let json = |response: axum::response::Response| async move {
        serde_json::from_slice::<Value>(&to_bytes(response.into_body(), 8192).await.unwrap())
            .unwrap()
    };
    let discovery = send(
        "GET",
        "/.well-known/oauth-authorization-server".into(),
        "application/json",
        String::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        json(discovery).await["registration_endpoint"],
        "https://login.example.test/oauth/register"
    );
    let register = |body: Value| {
        send(
            "POST",
            "/oauth/register".into(),
            "application/json",
            body.to_string(),
        )
    };
    let invalid = register(json!({"redirect_uris":["http://example.com/callback"]}))
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(invalid).await["error"], "invalid_redirect_uri");
    let callback = "https://oauth-redirect.googleusercontent.com/r/project";
    let registered = register(json!({
        "client_name": "Gemini", "redirect_uris": [callback],
        "token_endpoint_auth_method": "client_secret_post",
    }))
    .await
    .unwrap();
    assert_eq!(registered.status(), StatusCode::CREATED);
    let registered = json(registered).await;
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    assert!(registered.get("client_secret").is_none());
    let client_id = registered["client_id"].as_str().unwrap().to_owned();

    let verifier = "v".repeat(43);
    let mut authorization = request();
    authorization.client_id = client_id.clone();
    authorization.redirect_uri = callback.into();
    authorization.code_challenge =
        data_encoding::BASE64URL_NOPAD.encode(&sha2::Sha256::digest(verifier.as_bytes()));
    let mut url = reqwest::Url::parse("https://login.example.test/oauth/authorize").unwrap();
    for (key, value) in serde_json::to_value(&authorization)
        .unwrap()
        .as_object()
        .unwrap()
    {
        if let Some(value) = value.as_str() {
            url.query_pairs_mut().append_pair(key, value);
        }
    }
    let authorize = send(
        "GET",
        format!("{}?{}", url.path(), url.query().unwrap()),
        "application/json",
        String::new(),
    )
    .await
    .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let location = authorize.headers()["location"].to_str().unwrap();
    let id = query(&format!("https://login.example.test{location}"), "id");
    let cookie = authorize.headers()["set-cookie"].to_str().unwrap();
    let binding = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
    let decision = f
        .core
        .decide_oauth_consent(&f.admin, binding, &id, true)
        .await
        .unwrap();
    assert!(decision.redirect_url.starts_with(callback));

    let mut form = reqwest::Url::parse("https://login.example.test/").unwrap();
    form.query_pairs_mut()
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", &client_id)
        .append_pair("code", &query(&decision.redirect_url, "code"))
        .append_pair("redirect_uri", callback)
        .append_pair("resource", &authorization.resource)
        .append_pair("code_verifier", &verifier);
    let token = send(
        "POST",
        "/oauth/token".into(),
        "application/x-www-form-urlencoded",
        form.query().unwrap().into(),
    )
    .await
    .unwrap();
    assert_eq!(token.status(), StatusCode::OK);
    assert_eq!(json(token).await["token_type"], "Bearer");
}
