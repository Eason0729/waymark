use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    path::PathBuf,
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const REVISION: &str = "d04a1ddd718bb1c91f79d3220174e5a16ed1cacd";
const SHA256: &str = "5b3120b85bad2c16a63b6ed760e885ffcedbd3771c3cedb4658defcab59641ac";
const OPERATIONS: &[(&str, &[(&str, &str)])] = &[
    (
        "/zones/{zone_id}/dns_records",
        &[("get", "list_dns_records"), ("post", "create_dns_record")],
    ),
    (
        "/zones/{zone_id}/dns_records/{dns_record_id}",
        &[
            ("get", "get_dns_record"),
            ("put", "update_dns_record"),
            ("delete", "delete_dns_record"),
        ],
    ),
    (
        "/accounts/{account_id}/cfd_tunnel",
        &[("get", "list_tunnels"), ("post", "create_tunnel")],
    ),
    (
        "/accounts/{account_id}/cfd_tunnel/{tunnel_id}",
        &[("get", "get_tunnel"), ("delete", "delete_tunnel")],
    ),
    (
        "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token",
        &[("get", "get_tunnel_token")],
    ),
    (
        "/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
        &[
            ("get", "get_tunnel_configuration"),
            ("put", "update_tunnel_configuration"),
        ],
    ),
];

fn references(value: &Value, pending: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "$ref" {
                    pending.push(
                        child
                            .as_str()
                            .expect("schema reference must be a string")
                            .to_owned(),
                    );
                } else {
                    references(child, pending);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| references(item, pending)),
        _ => (),
    }
}

fn component<'a>(root: &'a Value, reference: &str) -> (&'a Value, String, String) {
    let pointer = reference
        .strip_prefix('#')
        .expect("external OpenAPI references are unsupported");
    let rest = pointer
        .strip_prefix("/components/")
        .expect("reference must point to components");
    let (group, encoded_name) = rest
        .split_once('/')
        .expect("component reference has group and name");
    assert!(
        !encoded_name.contains('/'),
        "nested component pointers are unsupported: {reference}"
    );
    let name = encoded_name.replace("~1", "/").replace("~0", "~");
    let value = root
        .pointer(pointer)
        .unwrap_or_else(|| panic!("missing schema reference {reference}"));
    (value, group.to_owned(), name)
}

fn collect_components(source: &Value, roots: &Value) -> Value {
    let mut pending = Vec::new();
    references(roots, &mut pending);
    let mut visited = BTreeSet::new();
    let mut groups: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    while let Some(reference) = pending.pop() {
        if !visited.insert(reference.clone()) {
            continue;
        }
        let (value, group, name) = component(source, &reference);
        references(value, &mut pending);
        groups.entry(group).or_default().insert(name, value.clone());
    }
    Value::Object(
        groups
            .into_iter()
            .map(|(group, items)| (group, Value::Object(items)))
            .collect(),
    )
}

fn project(upstream: &Value) -> Value {
    let mut paths = Map::new();
    for (path, methods) in OPERATIONS {
        let source = &upstream["paths"][*path];
        assert!(source.is_object(), "upstream path missing: {path}");
        let mut item = Map::new();
        if let Some(parameters) = source.get("parameters") {
            item.insert("parameters".into(), parameters.clone());
        }
        for (method, name) in *methods {
            let mut operation = source[*method].clone();
            // The upstream tunnel error combines a required success result with a
            // failure response; use the failure schema so errors can deserialize.
            if path.starts_with("/accounts/")
                && let Some(schema) =
                    operation.pointer_mut("/responses/4XX/content/application~1json/schema")
                && schema.get("allOf").is_some()
            {
                *schema = json!({"$ref":"#/components/schemas/tunnel_api-response-common-failure"});
            }
            let object = operation
                .as_object_mut()
                .unwrap_or_else(|| panic!("upstream operation missing: {method} {path}"));
            let original = object
                .insert("operationId".into(), Value::String((*name).into()))
                .expect("operationId missing");
            object.insert("x-upstream-operation-id".into(), original);
            item.insert((*method).into(), operation);
        }
        paths.insert((*path).into(), Value::Object(item));
    }
    let mut result = json!({"openapi": upstream["openapi"], "info": upstream["info"], "servers": upstream["servers"], "paths": paths});
    result["components"] = collect_components(upstream, &result);
    let schemas = result["components"]["schemas"]
        .as_object_mut()
        .expect("schema components");
    // Error responses can omit `result`; it carries no information on failure.
    for name in [
        "dns-records_api-response-common-failure",
        "tunnel_api-response-common-failure",
        "tunnel_api-response-common-failure-2",
    ] {
        if let Some(required) = schemas
            .get_mut(name)
            .and_then(|schema| schema.get_mut("required"))
            .and_then(Value::as_array_mut)
        {
            required.retain(|item| item.as_str() != Some("result"));
        }
    }
    // Cloudflare rejects `page=1.0`; the schema types pagination as `number`.
    for name in [
        "dns-records_page",
        "dns-records_per_page",
        "tunnel_page_number",
        "tunnel_per_page",
    ] {
        schemas[name]["type"] = json!("integer");
    }
    // Cloudflare requires a final catch-all rule without a hostname, although
    // this revision of its schema incorrectly marks hostname as required.
    schemas["tunnel_ingressRule"]["required"] = json!(["service"]);
    let ttl = schemas
        .get("dns-records_ttl")
        .expect("DNS TTL schema")
        .clone();
    // Cloudflare rejects `"ttl": 1.0`; 1 means automatic, other values are seconds.
    schemas.insert(
        "dns-records_ttl".into(),
        json!({"description": ttl["description"], "type": "integer", "minimum": 1, "maximum": 86400}),
    );
    let mut common = schemas["dns-records_dns-record-shared-fields"]["properties"]
        .as_object()
        .expect("DNS shared fields")
        .clone();
    common.extend(
        json!({
            "type": {"$ref": "#/components/schemas/dns-records_type"},
            "content": {"type": "string"},
            "priority": {"$ref": "#/components/schemas/dns-records_priority"},
            "data": {"type": "object", "additionalProperties": {}}
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    schemas.insert("dns-records_dns-record-post".into(), json!({"type":"object", "properties":common, "required":["name","type"], "additionalProperties":{}}));
    let mut observed = common;
    observed.extend(
        schemas["dns-records_dns-record-response"]["allOf"][1]["properties"]
            .as_object()
            .expect("DNS response fields")
            .clone(),
    );
    schemas.insert("dns-records_dns-record-response".into(), json!({"type":"object", "properties":observed, "required":["id","name","type"], "additionalProperties":{}}));
    let components = collect_components(&result, &result["paths"]);
    result["components"] = components;
    result
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CLOUDFLARE_OPENAPI_PATH");
    let bytes = if let Some(path) = env::var_os("CLOUDFLARE_OPENAPI_PATH") {
        println!("cargo:rerun-if-changed={}", PathBuf::from(&path).display());
        fs::read(path).expect("read explicitly supplied Cloudflare OpenAPI schema")
    } else {
        let url = format!(
            "https://raw.githubusercontent.com/cloudflare/api-schemas/{REVISION}/openapi.json"
        );
        // A synchronous client avoids compiling the runtime's async HTTP stack for the build script.
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(std::time::Duration::from_secs(120)))
            .build()
            .new_agent();
        let mut bytes = Vec::new();
        agent
            .get(url)
            .call()
            .expect("download pinned Cloudflare OpenAPI schema")
            .body_mut()
            .as_reader()
            .read_to_end(&mut bytes)
            .expect("read Cloudflare schema response");
        bytes
    };
    assert_eq!(
        format!("{:x}", Sha256::digest(&bytes)),
        SHA256,
        "Cloudflare OpenAPI schema hash mismatch"
    );
    let upstream: Value = serde_json::from_slice(&bytes).expect("parse Cloudflare OpenAPI schema");
    let projected = project(&upstream);
    let spec = serde_json::from_value(projected).expect("parse projected OpenAPI schema");
    let tokens = progenitor::Generator::default()
        .generate_tokens(&spec)
        .expect("generate Cloudflare REST client");
    let syntax = syn::parse2(tokens).expect("parse generated Rust");
    let rendered = prettyplease::unparse(&syntax)
        .lines()
        .map(|line| {
            let comment = line.trim_start();
            if comment.starts_with("///") || comment.starts_with("/**") {
                line.replace("http_status:[code]", "`http_status:[code]`")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(output.join("cloudflare.rs"), rendered).expect("write generated Cloudflare client");
}
