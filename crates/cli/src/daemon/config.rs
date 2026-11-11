//! Local process and service configuration. These types are not Interconnect messages.
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};
use waymark_proxy::{Authorization, BackendRef, Service, ServiceRoute};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceConfig {
    /// The most specific DNS label of the public hostname under the zone.
    pub label: String,
    pub port: u16,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default = "public")]
    pub authorization: String,
}
fn root_path() -> String {
    "/".into()
}
fn public() -> String {
    "public".into()
}
impl ServiceConfig {
    pub fn validate(&self) -> io::Result<()> {
        waymark_protocol::validation::label(&self.label).map_err(io::Error::other)?;
        waymark_protocol::validation::paths(std::slice::from_ref(&self.path))
            .map_err(io::Error::other)?;
        self.authorization
            .parse::<Authorization>()
            .map_err(io::Error::other)?;
        if self.port == 0 {
            return Err(io::Error::other("service port must be nonzero"));
        }
        Ok(())
    }
    pub fn address(&self) -> SocketAddr {
        (Ipv4Addr::LOCALHOST, self.port).into()
    }
    pub fn service(&self, backend: BackendRef) -> io::Result<Service> {
        self.validate()?;
        Ok(Service {
            label: self.label.clone(),
            routes: vec![ServiceRoute {
                path: self.path.clone(),
                authorization: self.authorization.parse().map_err(io::Error::other)?,
            }],
            backend,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevkitConfig {
    pub processes: Vec<LocalProcess>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalProcess {
    pub command: Vec<String>,
    #[serde(default)]
    pub directory: Option<PathBuf>,
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
}
impl DevkitConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.processes.is_empty() {
            return Err(io::Error::other("no local processes configured"));
        }
        for process in &self.processes {
            if process
                .command
                .first()
                .is_none_or(|program| program.is_empty())
            {
                return Err(io::Error::other("a local process needs a command"));
            }
            for service in &process.services {
                service.validate()?;
            }
        }
        Ok(())
    }
}
