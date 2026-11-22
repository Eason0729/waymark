use crate::protocol::validation;
use crate::proxy::{Authorization, ServiceRoute};
use std::collections::BTreeMap;
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Labels {
    /// `waymark.host`: the most specific DNS label of the public hostname.
    pub label: String,
    pub port: u16,
    pub routes: Vec<ServiceRoute>,
}
impl Labels {
    pub fn parse(labels: &BTreeMap<String, String>) -> Result<Option<Self>, &'static str> {
        if !labels.keys().any(|key| key.starts_with("waymark.")) {
            return Ok(None);
        }
        let auth = labels.get("waymark.auth").ok_or("missing waymark.auth")?;
        let label = labels.get("waymark.host").ok_or("missing waymark.host")?;
        validation::label(label).map_err(|_| "invalid waymark.host")?;
        let port = labels
            .get("waymark.port")
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or("invalid waymark.port")?;
        let authorization: Authorization = auth.parse()?;
        let path = labels
            .get("waymark.path")
            .map_or(authorization.default_path(), String::as_str);
        let canonical = validation::canonical_path(path).map_err(|_| "invalid waymark.path")?;
        if canonical != path {
            return Err("invalid waymark.path");
        }
        Ok(Some(Self {
            label: label.clone(),
            port,
            routes: vec![ServiceRoute {
                path: canonical,
                authorization,
            }],
        }))
    }
}
#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    fn labels() -> BTreeMap<String, String> {
        [
            ("waymark.host", "app"),
            ("waymark.port", "80"),
            ("waymark.auth", "public"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect()
    }
    #[test]
    fn public_mcp_is_an_ordinary_http_route_and_paths_are_generic() {
        let mut labels = labels();
        labels.insert("waymark.path".into(), "/tools".into());
        assert_eq!(
            Labels::parse(&labels).unwrap().unwrap().routes[0],
            ServiceRoute {
                path: "/tools".into(),
                authorization: Authorization::Public
            }
        );
        labels.insert("waymark.auth".into(), "mcp:user:eason".into());
        assert_eq!(
            Labels::parse(&labels).unwrap().unwrap().routes[0],
            ServiceRoute {
                path: "/tools".into(),
                authorization: Authorization::McpUser("eason".into())
            }
        );
    }
    #[test]
    fn the_default_path_is_mcp_only_for_mcp_services() {
        let mut labels = labels();
        assert_eq!(Labels::parse(&labels).unwrap().unwrap().routes[0].path, "/");
        for auth in ["mcp", "mcp:admin", "mcp:user:eason"] {
            labels.insert("waymark.auth".into(), auth.into());
            assert_eq!(
                Labels::parse(&labels).unwrap().unwrap().routes[0].path,
                "/mcp",
                "{auth}"
            );
        }
    }
    #[test]
    fn malformed_labels_do_not_fall_back_to_public() {
        for (key, value) in [
            ("waymark.auth", ""),
            ("waymark.auth", "user:"),
            ("waymark.port", "0"),
            ("waymark.port", "65536"),
            ("waymark.port", "+80"),
            ("waymark.host", "*"),
            ("waymark.host", "app.example.test"),
            ("waymark.path", "/a%2fb"),
        ] {
            let mut l = labels();
            l.insert(key.into(), value.into());
            assert!(Labels::parse(&l).is_err(), "{key}={value}");
        }
    }
}
