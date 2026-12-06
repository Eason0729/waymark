#![allow(clippy::too_many_lines, clippy::excessive_nesting)]
use cloudflare_api::{Cloudflare, Error, HttpRoute};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const ZONE: &str = "0123456789abcdef0123456789abcdef";
const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
const RECORD: &str = "abcdef0123456789abcdef0123456789";
const TUNNEL: &str = "9c0a7922-53da-4a1f-9865-937a6bc93398";

async fn server(
    responses: Vec<(u16, Value)>,
) -> (Cloudflare, tokio::task::JoinHandle<Vec<String>>) {
    server_at("/client/v4", responses).await
}
async fn server_at(
    path: &str,
    responses: Vec<(u16, Value)>,
) -> (Cloudflare, tokio::task::JoinHandle<Vec<String>>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}{path}", listener.local_addr().unwrap());
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let client = Cloudflare::with_client(base, http);
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for (status, response) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            loop {
                let mut chunk = [0u8; 4096];
                let len = stream.read(&mut chunk).await.unwrap();
                assert_ne!(len, 0);
                data.extend_from_slice(&chunk[..len]);
                if let Some(pos) = data.windows(4).position(|v| v == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..pos]);
                    let length: usize = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if data.len() >= pos + 4 + length {
                        break;
                    }
                }
            }
            requests.push(String::from_utf8(data).unwrap());
            let body = response.to_string();
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        }
        requests
    });
    (client, task)
}
fn ok(result: Value) -> Value {
    json!({"success":true,"errors":[],"messages":[],"result":result})
}
fn dns(name: &str) -> Value {
    json!({"id":RECORD,"name":name,"type":"CNAME","content":format!("{TUNNEL}.cfargotunnel.com"),"proxied":true,"ttl":1})
}
/// Query parameters of the request line; Cloudflare rejects `page=1.0`.
fn query(request: &str) -> Vec<&str> {
    let target = request.split(' ').nth(1).unwrap_or_default();
    target
        .split_once('?')
        .map_or("", |(_, q)| q)
        .split('&')
        .collect()
}
fn body(request: &str) -> Value {
    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[tokio::test]
async fn creates_remote_tunnel_and_proxied_dns_record() {
    let (client, requests) = server(vec![
        (200, ok(json!({"id":TUNNEL,"name":"test"}))),
        (200, ok(dns("app.example.test"))),
    ])
    .await;
    let tunnel = client.create_tunnel(ACCOUNT, "test").await.unwrap();
    assert_eq!(tunnel.id, Uuid::parse_str(TUNNEL).unwrap());
    let record = client
        .create_tunnel_dns_record(ZONE, "app.example.test", tunnel.id)
        .await
        .unwrap();
    assert_eq!(record.id, RECORD);
    assert_eq!(record.record_type, "CNAME");
    let requests = requests.await.unwrap();
    assert!(requests[0].starts_with(&format!("POST /client/v4/accounts/{ACCOUNT}/cfd_tunnel ")));
    assert_eq!(
        body(&requests[0]),
        json!({"name":"test","config_src":"cloudflare"})
    );
    assert!(requests[1].starts_with(&format!("POST /client/v4/zones/{ZONE}/dns_records")));
    let body = body(&requests[1]);
    assert_eq!(body["name"], "app.example.test");
    assert_eq!(body["content"], format!("{TUNNEL}.cfargotunnel.com"));
    // Cloudflare rejects `"ttl": 1.0`.
    assert_eq!(body["ttl"].as_u64(), Some(1));
    assert_eq!(body["proxied"], true);
}

#[tokio::test]
async fn replaces_remote_routes_with_a_final_catch_all() {
    let (client, requests) = server(vec![(200, ok(json!({"version":1})))]).await;
    client
        .replace_http_routes(
            ACCOUNT,
            Uuid::parse_str(TUNNEL).unwrap(),
            &[HttpRoute {
                hostname: "app.example.test".into(),
                service: "http://localhost:3000".into(),
            }],
        )
        .await
        .unwrap();
    let request = &requests.await.unwrap()[0];
    assert!(request.starts_with(&format!(
        "PUT /client/v4/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations "
    )));
    assert_eq!(
        body(request)["config"]["ingress"],
        json!([{"hostname":"app.example.test","service":"http://localhost:3000"},{"service":"http_status:404"}])
    );
}

#[tokio::test]
async fn lists_all_dns_pages_and_filters_exact_hostname() {
    let first: Vec<_> = (0..100).map(|_| dns("app.example.test")).collect();
    let mut p1 = ok(json!(first));
    p1["result_info"] = json!({"page":1,"per_page":100,"total_count":101});
    let mut p2 = ok(json!([dns("app.example.test")]));
    p2["result_info"] = json!({"page":2,"per_page":100,"total_count":101});
    let (client, requests) = server(vec![(200, p1), (200, p2)]).await;
    assert_eq!(
        client
            .dns_records(ZONE, Some("app.example.test"))
            .await
            .unwrap()
            .len(),
        101
    );
    let requests = requests.await.unwrap();
    assert!(requests[0].contains("name.exact=app.example.test"));
    assert!(query(&requests[0]).contains(&"page=1"));
    assert!(query(&requests[0]).contains(&"per_page=100"));
    assert!(query(&requests[1]).contains(&"page=2"));
}

#[tokio::test]
async fn provider_error_is_reported_without_retrying() {
    let (client, requests) = server(vec![(403, json!({"success":false,"errors":[{"code":10000,"message":"authentication error"}],"messages":[]}))]).await;
    let error = client.create_tunnel(ACCOUNT, "test").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Cloudflare rejected create tunnel (HTTP 403): 10000 authentication error"
    );
    assert!(matches!(error, Error::Rejected { status: 403, .. }));
    assert_eq!(requests.await.unwrap().len(), 1);
}

#[tokio::test]
async fn rejects_unsupported_routes_before_sending_a_request() {
    let (client, server) = server(vec![]).await;
    let id = Uuid::parse_str(TUNNEL).unwrap();
    let result = client
        .replace_http_routes(
            ACCOUNT,
            id,
            &[HttpRoute {
                hostname: "*.example.test".into(),
                service: "http://localhost:3000".into(),
            }],
        )
        .await;
    assert!(matches!(result, Err(Error::InvalidInput("route hostname"))));
    let result = client
        .replace_http_routes(
            ACCOUNT,
            id,
            &[HttpRoute {
                hostname: "app.example.test".into(),
                service: "tcp://localhost:3000".into(),
            }],
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::InvalidInput("HTTP service URL"))
    ));
    let result = client
        .replace_http_routes(
            ACCOUNT,
            id,
            &[HttpRoute {
                hostname: "app.example.test".into(),
                service: "https://localhost:3000/a-path".into(),
            }],
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::InvalidInput("HTTP service URL"))
    ));
    assert!(server.await.unwrap().is_empty());
}

#[tokio::test]
async fn retrieves_token_and_deletes_only_the_specified_record() {
    let (client, requests) = server(vec![
        (200, ok(json!("fixture-connector-token"))),
        (
            200,
            json!({"success":true,"errors":[],"messages":[],"result":{"id":RECORD}}),
        ),
    ])
    .await;
    assert_eq!(
        client
            .tunnel_token(ACCOUNT, Uuid::parse_str(TUNNEL).unwrap())
            .await
            .unwrap(),
        "fixture-connector-token"
    );
    client.delete_dns_record(ZONE, RECORD).await.unwrap();
    let requests = requests.await.unwrap();
    assert!(requests[0].starts_with(&format!(
        "GET /client/v4/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/token "
    )));
    assert!(requests[1].starts_with(&format!(
        "DELETE /client/v4/zones/{ZONE}/dns_records/{RECORD} "
    )));
}

#[tokio::test]
async fn filtered_empty_pages_end_and_delete_failures_keep_their_status() {
    let mut empty = ok(json!([]));
    empty["result_info"] = json!({"page":1,"per_page":0});
    let (client, requests) = server(vec![
        (200, empty),
        (502, json!({"message":"provider unavailable"})),
        (404, json!({"success":false,"errors":[{"code":81044,"message":"record not found"}],"messages":[]})),
    ]).await;
    assert!(
        client
            .tunnels_named(ACCOUNT, "waymark-test")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        client.delete_dns_record(ZONE, RECORD).await,
        Err(Error::Rejected { status: 502, .. })
    ));
    assert!(matches!(
        client.delete_dns_record(ZONE, RECORD).await,
        Err(Error::Rejected { status: 404, errors, .. }) if errors[0].code == 81044
    ));
    assert!(query(&requests.await.unwrap()[0]).contains(&"name=waymark-test"));
}

#[tokio::test]
async fn a_success_http_status_does_not_hide_a_failed_operation() {
    let (client, requests) = server(vec![(
        200,
        json!({"success":false,"errors":[],"messages":[],"result":[]}),
    )])
    .await;
    assert!(matches!(
        client.dns_records(ZONE, None).await,
        Err(Error::Unsuccessful {
            operation: "list DNS records",
            ..
        })
    ));
    assert_eq!(requests.await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_success_http_status_without_success_is_invalid() {
    let (client, requests) = server(vec![(200, json!({})), (200, json!({}))]).await;
    assert!(matches!(
        client.dns_records(ZONE, None).await,
        Err(Error::InvalidResponse("list DNS records"))
    ));
    assert!(matches!(
        client
            .delete_tunnel(ACCOUNT, Uuid::parse_str(TUNNEL).unwrap())
            .await,
        Err(Error::InvalidResponse(_))
    ));
    assert_eq!(requests.await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_base_url_with_a_trailing_slash_is_joined_once() {
    let (client, requests) = server_at("/client/v4/", vec![(200, ok(json!("token")))]).await;
    client
        .tunnel_token(ACCOUNT, Uuid::parse_str(TUNNEL).unwrap())
        .await
        .unwrap();
    assert!(requests.await.unwrap()[0].starts_with(&format!(
        "GET /client/v4/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/token "
    )));
}

#[tokio::test]
async fn lists_all_tunnel_pages() {
    let tunnel = json!({"id":TUNNEL,"name":"test","status":"healthy"});
    let mut first = ok(json!(vec![tunnel.clone(); 100]));
    first["result_info"] = json!({"page":1,"per_page":100,"total_count":101});
    let mut second = ok(json!([tunnel]));
    second["result_info"] = json!({"page":2,"per_page":100,"total_count":101});
    let (client, requests) = server(vec![(200, first), (200, second)]).await;
    let tunnels = client.tunnels(ACCOUNT).await.unwrap();
    assert_eq!(tunnels.len(), 101);
    assert_eq!(tunnels[0].status.as_deref(), Some("healthy"));
    let requests = requests.await.unwrap();
    assert!(query(&requests[0]).contains(&"page=1"));
    assert!(query(&requests[0]).contains(&"per_page=100"));
    assert!(query(&requests[1]).contains(&"page=2"));
}

#[tokio::test]
async fn filtered_dns_listing_does_not_follow_an_unfiltered_total() {
    let mut response = ok(json!([dns("app.example.test")]));
    response["result_info"] = json!({"page":1,"per_page":100,"total_count":900});
    let (client, requests) = server(vec![(200, response)]).await;
    assert_eq!(
        client
            .dns_records(ZONE, Some("app.example.test"))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(requests.await.unwrap().len(), 1);
}

#[tokio::test]
async fn replaces_configuration_with_a_catch_all_http_service() {
    let (client, requests) = server(vec![(200, ok(json!({"version":1})))]).await;
    client
        .replace_http_service(
            ACCOUNT,
            Uuid::parse_str(TUNNEL).unwrap(),
            "http://127.0.0.1:3000",
        )
        .await
        .unwrap();
    let requests = requests.await.unwrap();
    assert_eq!(
        body(&requests[0])["config"]["ingress"],
        json!([{"service":"http://127.0.0.1:3000"}])
    );
}

#[tokio::test]
async fn redirects_are_rejected() {
    let (client, requests) = server(vec![(307, json!({}))]).await;
    assert!(matches!(
        client
            .tunnel_token(ACCOUNT, Uuid::parse_str(TUNNEL).unwrap())
            .await,
        Err(Error::Rejected { status: 307, .. })
    ));
    assert_eq!(requests.await.unwrap().len(), 1);
}
