//! Core implements the generated Interconnect server trait in the crate that owns Core.
use crate::Core;
use futures_util::StreamExt;
use waymark_protocol::interconnect_server::Interconnect;
use waymark_protocol::{CallContext, OperationError, interconnect::*};

#[tonic::async_trait]
impl Interconnect for Core {
    type ConnectStream = std::pin::Pin<
        Box<dyn futures_util::Stream<Item = Result<ServerEvent, tonic::Status>> + Send>,
    >;
    async fn get_tunnel(
        &self,
        request: tonic::Request<()>,
    ) -> Result<tonic::Response<Tunnel>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        let output = self.provision_tunnel(context).await?;
        Ok(tonic::Response::new(output))
    }
    async fn add_route(
        &self,
        request: tonic::Request<AddRouteRequest>,
    ) -> Result<tonic::Response<Route>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        let output = self.register_route(context, request.into_inner()).await?;
        Ok(tonic::Response::new(output))
    }
    async fn update_route(
        &self,
        request: tonic::Request<UpdateRouteRequest>,
    ) -> Result<tonic::Response<Route>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        let output = self
            .replace_route_paths(context, request.into_inner())
            .await?;
        Ok(tonic::Response::new(output))
    }
    async fn authenticate(
        &self,
        request: tonic::Request<SsoToken>,
    ) -> Result<tonic::Response<Authentication>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        let output = self
            .authenticate_token(context, request.into_inner())
            .await?;
        Ok(tonic::Response::new(output))
    }
    async fn logout(
        &self,
        request: tonic::Request<SsoToken>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        self.logout_token(context, request.into_inner()).await?;
        Ok(tonic::Response::new(()))
    }
    async fn connect(
        &self,
        request: tonic::Request<tonic::Streaming<ClientEvent>>,
    ) -> Result<tonic::Response<Self::ConnectStream>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        let input = request
            .into_inner()
            .map(|value| value.map_err(OperationError::from));
        let output = self.connect_session(context, Box::pin(input)).await?;
        Ok(tonic::Response::new(Box::pin(
            output.map(|value| value.map_err(tonic::Status::from)),
        )))
    }
}
