//! Local service configuration. These types are not Interconnect messages.
use serde::{Deserialize, Serialize};
use std::{fmt, io, net::Ipv4Addr, path::PathBuf};
use waymark::proxy::{Authorization, BackendRef, Service, ServiceRoute};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceConfig {
    /// The most specific DNS label of the public hostname under the zone.
    pub label: String,
    pub backend: Backend,
    pub path: String,
    pub authorization: Authorization,
}
impl ServiceConfig {
    /// Fail where [`Self::service`] would.
    pub fn validate(&self) -> io::Result<()> {
        self.service().map(drop)
    }
    /// The proxy service, once the label, path, authorization and backend are valid.
    /// Devkit has no public routes. Each call creates another backend handle.
    pub fn service(&self) -> io::Result<Service> {
        waymark::protocol::validation::label(&self.label).map_err(io::Error::other)?;
        if self.authorization == Authorization::Public {
            return Err(io::Error::other("devkit services cannot be public"));
        }
        let route = ServiceRoute::new(Some(&self.path), self.authorization.clone())
            .map_err(io::Error::other)?;
        let backend = match &self.backend {
            Backend::Port(0) => return Err(io::Error::other("service port must be nonzero")),
            Backend::Socket(path) if !path.is_absolute() => {
                return Err(io::Error::other("service socket path must be absolute"));
            }
            Backend::Port(port) => BackendRef::tcp((Ipv4Addr::LOCALHOST, *port).into()),
            Backend::Socket(path) => BackendRef::unix(path.clone()),
        };
        Ok(Service {
            label: self.label.clone(),
            route,
            backend,
        })
    }
}

/// Where the daemon connects for a service: a loopback TCP port or a Unix socket.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Backend {
    Port(u16),
    Socket(PathBuf),
}
impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Port(port) => write!(f, "http://{}:{port}", Ipv4Addr::LOCALHOST),
            Self::Socket(path) => write!(f, "unix:{}", path.display()),
        }
    }
}
