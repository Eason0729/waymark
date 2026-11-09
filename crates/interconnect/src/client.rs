//! Generated Interconnect clients using an in-process service or a WebSocket channel.
use hyper_util::rt::TokioIo;
use tonic::transport::{Channel, Endpoint};
use tower::{Service, ServiceExt, util::BoxCloneSyncService};
use waymark_protocol::{
    ErrorCode, OperationError,
    interconnect_server::{Interconnect, InterconnectServer},
};

/// The generated Tonic client with a shared service type for direct and WebSocket calls.
pub type InterconnectClient = waymark_protocol::interconnect_client::InterconnectClient<
    BoxCloneSyncService<
        http::Request<tonic::body::Body>,
        http::Response<tonic::body::Body>,
        tonic::Status,
    >,
>;

fn client<S>(service: S) -> InterconnectClient
where
    S: Service<http::Request<tonic::body::Body>, Response = http::Response<tonic::body::Body>>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    InterconnectClient::new(BoxCloneSyncService::new(
        service.map_err(|_| tonic::Status::unavailable("interconnect_transport_failed")),
    ))
}

/// Call the generated server directly, without opening a socket.
pub fn in_process<S: Interconnect>(service: S) -> InterconnectClient {
    client(InterconnectServer::new(service))
}

fn validate_url(uri: &http::Uri) -> Result<(), OperationError> {
    let loopback = matches!(uri.host(), Some("127.0.0.1" | "[::1]" | "::1"));
    if !(uri.scheme_str() == Some("wss") || (uri.scheme_str() == Some("ws") && loopback))
        || uri.path() != crate::websocket::PATH
        || uri.query().is_some()
        || uri.authority().is_none()
    {
        return Err(OperationError::new(
            ErrorCode::InvalidArgument,
            "interconnect_url_invalid",
        ));
    }
    Ok(())
}

/// Retain a reconnecting channel; the caller reopens an ended Connect invocation.
pub fn connect_websocket_lazy(
    uri: http::Uri,
    access_token: String,
) -> Result<InterconnectClient, OperationError> {
    validate_url(&uri)?;
    let url = uri.to_string();
    let channel = Endpoint::from_static("http://interconnect.invalid").connect_with_connector_lazy(
        tower::service_fn(move |_| {
            let url = url.clone();
            let access_token = access_token.clone();
            async move {
                crate::websocket::dial(&url, &access_token)
                    .await
                    .map(TokioIo::new)
            }
        }),
    );
    Ok(client(channel))
}

pub async fn connect_websocket(
    url: impl Into<String>,
    access_token: String,
) -> Result<InterconnectClient, OperationError> {
    let url = url.into();
    let uri: http::Uri = url
        .parse()
        .map_err(|_| OperationError::new(ErrorCode::InvalidArgument, "interconnect_url_invalid"))?;
    validate_url(&uri)?;
    let channel: Channel = Endpoint::from_static("http://interconnect.invalid")
        .connect_with_connector(tower::service_fn(move |_| {
            let url = url.clone();
            let access_token = access_token.clone();
            async move {
                crate::websocket::dial(&url, &access_token)
                    .await
                    .map(TokioIo::new)
            }
        }))
        .await
        .map_err(|_| OperationError::new(ErrorCode::Unavailable, "transport_unavailable"))?;
    Ok(client(channel))
}

/// Refresh only when opening a transport requires it. Healthy connections outlive token expiry.
/// The channel owns the installation file lock until all of its handles are dropped.
pub async fn connect_installation(
    mut installation: crate::installation::Installation,
) -> Result<(InterconnectClient, waymark_protocol::InstallationCredential), OperationError> {
    let credential = installation
        .credential()
        .await
        .map_err(installation_error)?;
    let mut url = installation
        .core_url()
        .join(crate::websocket::PATH)
        .map_err(|_| OperationError::new(ErrorCode::InvalidArgument, "interconnect_url_invalid"))?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme).expect("WebSocket scheme");
    let uri: http::Uri = url
        .as_str()
        .parse()
        .map_err(|_| OperationError::new(ErrorCode::InvalidArgument, "interconnect_url_invalid"))?;
    validate_url(&uri)?;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let installation = Arc::new(tokio::sync::Mutex::new(installation));
    let rejected = Arc::new(AtomicBool::new(false));
    let transport_rejected = rejected.clone();
    let channel = Endpoint::from_static("http://interconnect.invalid").connect_with_connector_lazy(
        tower::service_fn(move |_| {
            let installation = installation.clone();
            let url = url.clone();
            let rejected = transport_rejected.clone();
            async move {
                let credential = installation
                    .lock()
                    .await
                    .credential()
                    .await
                    .map_err(|error| {
                        if matches!(error, crate::installation::Error::Rejected(401 | 403 | 410)) {
                            rejected.store(true, Ordering::Release);
                        }
                        std::io::Error::other(installation_error(error))
                    })?;
                let result = crate::websocket::dial(url.as_str(), &credential.access_token).await;
                if let Err(tokio_tungstenite::tungstenite::Error::Http(response)) = &result
                    && matches!(response.status().as_u16(), 401 | 403)
                {
                    rejected.store(true, Ordering::Release);
                }
                result.map(TokioIo::new)
            }
        }),
    );
    // HTTP/2 otherwise hides an upgrade rejection behind UNAVAILABLE, causing endless retries.
    let service = tower::service_fn(move |request: http::Request<tonic::body::Body>| {
        let channel = channel.clone();
        let rejected = rejected.clone();
        async move {
            if rejected.load(Ordering::Acquire) {
                return Err(tonic::Status::unauthenticated("credential_rejected"));
            }
            channel.oneshot(request).await.map_err(|_| {
                if rejected.load(Ordering::Acquire) {
                    tonic::Status::unauthenticated("credential_rejected")
                } else {
                    tonic::Status::unavailable("interconnect_transport_failed")
                }
            })
        }
    });
    Ok((
        InterconnectClient::new(BoxCloneSyncService::new(service)),
        credential,
    ))
}

fn installation_error(error: crate::installation::Error) -> OperationError {
    OperationError::new(ErrorCode::Unavailable, error.to_string())
}
