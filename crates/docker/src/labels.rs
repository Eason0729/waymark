use std::collections::BTreeMap;
use waymark_protocol::validation;
use waymark_proxy::ServiceRoute;
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Labels {
    pub hosts: Vec<String>,
    pub port: u16,
    pub routes: Vec<ServiceRoute>,
}
impl Labels {
    pub fn parse(labels: &BTreeMap<String, String>) -> Result<Option<Self>, &'static str> {
        let Some(auth) = labels.get("waymark.auth") else {
            return Ok(None);
        };
        let mut hosts = labels
            .get("waymark.host")
            .ok_or("missing waymark.host")?
            .split(',')
            .map(str::trim)
            .map(String::from)
            .collect::<Vec<_>>();
        for host in &hosts {
            validation::hostname(host).map_err(|_| "invalid exact hostname")?;
        }
        hosts.sort();
        hosts.dedup();
        let port = labels
            .get("waymark.port")
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or("invalid waymark.port")?;
        let path = labels
            .get("waymark.path")
            .map(String::as_str)
            .unwrap_or("/");
        let path = validation::canonical_path(path).map_err(|_| "invalid waymark.path")?;
        Ok(Some(Self {
            hosts,
            port,
            routes: vec![ServiceRoute {
                path,
                authorization: auth.parse()?,
            }],
        }))
    }
}
#[allow(clippy::too_many_lines, clippy::excessive_nesting)]
#[cfg(test)]
mod tests {
    use super::*;
    use waymark_proxy::Authorization;
    fn labels() -> BTreeMap<String, String> {
        [
            ("waymark.host", "app.example.test"),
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
            Labels::parse(&labels).unwrap().unwrap().routes[0].authorization,
            Authorization::McpUser("eason".into())
        );
    }
    #[test]
    fn malformed_labels_do_not_fall_back_to_public() {
        for (key, value) in [
            ("waymark.auth", ""),
            ("waymark.auth", "user:"),
            ("waymark.port", "0"),
            ("waymark.port", "65536"),
            ("waymark.port", "+80"),
            ("waymark.host", "*.example.test"),
            ("waymark.path", "/a%2fb"),
        ] {
            let mut l = labels();
            l.insert(key.into(), value.into());
            assert!(Labels::parse(&l).is_err(), "{key}={value}");
        }
    }
}
