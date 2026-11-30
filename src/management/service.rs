//! Core implements the generated Interconnect server trait. A management error becomes the
//! gRPC code of its kind, with its code as the message.
use crate::interconnect::RpcClient;
use crate::management::{Core, Error, Kind};
use crate::protocol::interconnect_server::{Interconnect, InterconnectServer};
use crate::protocol::{CallContext, ErrorCode, InstallationAccessToken, OperationError, *};
use futures_util::StreamExt;

impl From<Error> for OperationError {
    fn from(error: Error) -> Self {
        let code = match error.kind() {
            Kind::InvalidArgument => ErrorCode::InvalidArgument,
            Kind::Unauthenticated => ErrorCode::Unauthenticated,
            Kind::PermissionDenied => ErrorCode::PermissionDenied,
            Kind::NotFound => ErrorCode::NotFound,
            Kind::FailedPrecondition | Kind::Gone => ErrorCode::FailedPrecondition,
            Kind::AlreadyExists => ErrorCode::AlreadyExists,
            Kind::Aborted => ErrorCode::Aborted,
            Kind::ResourceExhausted => ErrorCode::ResourceExhausted,
            Kind::Unavailable => ErrorCode::Unavailable,
            Kind::Internal => ErrorCode::Internal,
        };
        OperationError::new(code, error.code())
    }
}

impl From<Error> for tonic::Status {
    fn from(error: Error) -> Self {
        OperationError::from(error).into()
    }
}

#[tonic::async_trait]
impl Interconnect for Core {
    async fn get_tunnel(
        &self,
        request: tonic::Request<()>,
    ) -> Result<tonic::Response<Tunnel>, tonic::Status> {
        let context = CallContext::from_request(&request);
        let tunnel = self.provision_tunnel(&context).await?;
        Ok(tonic::Response::new(Tunnel {
            token: tunnel.token,
        }))
    }
    async fn add_route(
        &self,
        request: tonic::Request<Route>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request);
        self.record_route(context, request.into_inner()).await?;
        Ok(tonic::Response::new(()))
    }
    async fn connect(
        &self,
        request: tonic::Request<tonic::Streaming<Labels>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request);
        let input = request
            .into_inner()
            .map(|value| value.map_err(OperationError::from));
        self.connect_session(context, Box::pin(input)).await?;
        Ok(tonic::Response::new(()))
    }
    async fn authenticate(
        &self,
        request: tonic::Request<Token>,
    ) -> Result<tonic::Response<Authentication>, tonic::Status> {
        let context = CallContext::from_request(&request);
        let output = self
            .authenticate_token(context, request.into_inner())
            .await?;
        Ok(tonic::Response::new(output))
    }
    async fn logout(
        &self,
        request: tonic::Request<Token>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request);
        self.logout_token(context, request.into_inner()).await?;
        Ok(tonic::Response::new(()))
    }
}

impl Core {
    /// A client for Core's own installation: calls reach Core without a socket and present the
    /// installation's access token.
    pub fn in_process_client(&self, access_token: InstallationAccessToken) -> RpcClient {
        crate::interconnect::client(self.in_process_server(access_token))
    }

    pub(crate) fn in_process_server(
        &self,
        access_token: InstallationAccessToken,
    ) -> impl tower::Service<
        http::Request<tonic::body::Body>,
        Response = http::Response<tonic::body::Body>,
        Error = std::convert::Infallible,
        Future: Send,
    > + Clone
    + Send
    + Sync
    + 'static {
        tower::ServiceBuilder::new()
            .map_request(move |mut request: http::Request<tonic::body::Body>| {
                let mut context = request
                    .extensions()
                    .get::<CallContext>()
                    .cloned()
                    .unwrap_or_else(CallContext::anonymous);
                context.access_token = Some(access_token.access_token.clone());
                request.extensions_mut().insert(context);
                request
            })
            .service(InterconnectServer::new(self.clone()))
    }
}
