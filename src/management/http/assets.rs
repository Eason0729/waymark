//! The static dashboard build: files by path, and `index.html` for other page requests.
//! A precompressed `<file>.br` or `<file>.gz` is served in place of `<file>` when the client
//! accepts that encoding.
use super::frontend_with_fallback;
use crate::management::Core;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::Request,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, Method, StatusCode, header};
use std::{collections::HashMap, io, path::Path, sync::Arc};

/// Serve the API and a static frontend. `files` returns a build file by its path relative to
/// the build root; page requests that match no file receive `index.html`.
pub fn frontend<F>(service: Core, api: Router, files: F) -> Router
where
    F: Fn(&str) -> Option<Bytes> + Clone + Send + Sync + 'static,
{
    let pages = Router::new().fallback(move |request: Request| {
        let files = files.clone();
        async move { serve(&files, &request) }
    });
    frontend_with_fallback(service, api, pages)
}

/// Load a static build from a directory. Files are read once, so replacing the build cannot
/// change a running router.
pub fn frontend_from_directory(
    service: Core,
    api: Router,
    directory: impl AsRef<Path>,
) -> io::Result<Router> {
    let directory = directory.as_ref();
    let mut files = HashMap::new();
    collect(directory, directory, &mut files)?;
    if !files.contains_key("index.html") {
        return Err(io::Error::other("static build lacks index.html"));
    }
    let files = Arc::new(files);
    Ok(frontend(service, api, move |path| files.get(path).cloned()))
}

fn serve(files: &impl Fn(&str) -> Option<Bytes>, request: &Request) -> Response {
    let path = request.uri().path().strip_prefix('/').unwrap_or_default();
    let file = files(path).map(|data| (path, data));
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return if file.is_some() {
            (
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::ALLOW, "GET, HEAD")],
            )
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    let Some((name, data)) = file.or_else(|| files("index.html").map(|data| ("index.html", data)))
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    let mime = match mime.essence_str() {
        "text/html" => "text/html; charset=utf-8".to_owned(),
        _ => mime.to_string(),
    };
    let variants = [("br", "br"), ("gzip", "gz")]
        .map(|(encoding, extension)| (encoding, files(&format!("{name}.{extension}"))));
    let compressed = variants.iter().any(|(_, variant)| variant.is_some());
    let (encoding, data) = variants
        .into_iter()
        .find_map(|(encoding, variant)| {
            variant
                .filter(|_| accepts(request.headers(), encoding))
                .map(|data| (Some(encoding), data))
        })
        .unwrap_or((None, data));
    let mut response = Response::builder();
    if compressed {
        response = response.header(header::VARY, "Accept-Encoding");
    }
    if let Some(encoding) = encoding {
        response = response.header(header::CONTENT_ENCODING, encoding);
    }
    response
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, data.len())
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::REFERRER_POLICY, "no-referrer")
        .body(if request.method() == Method::HEAD {
            Body::empty()
        } else {
            Body::from(data)
        })
        .expect("static file headers")
}

/// Whether `Accept-Encoding` lists `encoding` without `q=0`.
fn accepts(headers: &HeaderMap, encoding: &str) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| {
            let mut parameters = item.split(';').map(str::trim);
            parameters
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(encoding))
                && !parameters.any(|parameter| {
                    parameter
                        .strip_prefix("q=")
                        .or_else(|| parameter.strip_prefix("Q="))
                        .and_then(|q| q.parse::<f32>().ok())
                        == Some(0.0)
                })
        })
}

fn collect(root: &Path, directory: &Path, files: &mut HashMap<String, Bytes>) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            collect(root, &path, files)?;
        } else if kind.is_file() {
            let relative = path.strip_prefix(root).expect("descendant");
            let relative = relative
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 asset path"))?;
            files.insert(relative.to_owned(), std::fs::read(&path)?.into());
        } else {
            return Err(io::Error::other("static build must contain regular files"));
        }
    }
    Ok(())
}
