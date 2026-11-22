//! Core implements the generated Interconnect server trait.
use crate::management::Core;
use crate::protocol::interconnect_server::Interconnect;
use crate::protocol::{CallContext, OperationError, *};
use futures_util::StreamExt;

#[tonic::async_trait]
impl Interconnect for Core {
    async fn get_tunnel(
        &self,
        request: tonic::Request<()>,
    ) -> Result<tonic::Response<Tunnel>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        let tunnel = self.provision_tunnel(context).await?;
        Ok(tonic::Response::new(Tunnel {
            token: tunnel.token,
        }))
    }
    async fn add_route(
        &self,
        request: tonic::Request<Route>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        self.record_route(context, request.into_inner()).await?;
        Ok(tonic::Response::new(()))
    }
    async fn connect(
        &self,
        request: tonic::Request<tonic::Streaming<Labels>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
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
        let context = CallContext::from_request(&request)?;
        let output = self
            .authenticate_token(context, request.into_inner())
            .await?;
        Ok(tonic::Response::new(output))
    }
    async fn logout(
        &self,
        request: tonic::Request<Token>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let context = CallContext::from_request(&request)?;
        self.logout_token(context, request.into_inner()).await?;
        Ok(tonic::Response::new(()))
    }
}
