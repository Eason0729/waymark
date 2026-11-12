//! Local service configuration. These types are not Interconnect messages.
use serde::{Deserialize, Serialize};
use std::{fmt, io, net::Ipv4Addr, path::PathBuf};
use waymark_proxy::{Authorization, BackendRef, Service, ServiceRoute};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceConfig {
    /// The most specific DNS label of the public hostname under the zone.
    pub label: String,
    pub backend: Backend,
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
        match &self.backend {
            Backend::Port(0) => Err(io::Error::other("service port must be nonzero")),
            Backend::Socket(path) if !path.is_absolute() => {
                Err(io::Error::other("service socket path must be absolute"))
            }
            _ => Ok(()),
        }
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

/// Where the daemon connects for a service: a loopback TCP port or a Unix socket.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Backend {
    Port(u16),
    Socket(PathBuf),
}
impl Backend {
    pub fn connector(&self) -> BackendRef {
        match self {
            Self::Port(port) => BackendRef::tcp((Ipv4Addr::LOCALHOST, *port).into()),
            Self::Socket(path) => BackendRef::unix(path.clone()),
        }
    }
}
impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Port(port) => write!(f, "http://{}:{port}", Ipv4Addr::LOCALHOST),
            Self::Socket(path) => write!(f, "unix:{}", path.display()),
        }
    }
}
