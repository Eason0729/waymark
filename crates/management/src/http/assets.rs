use super::frontend;
use crate::Core;
use axum::{Router, body::Bytes, routing::get};
use http::{HeaderMap, header};
use std::{io, path::Path};

/// Load a static build into explicit file routes and use its index for page requests.
/// Files are read at startup, so replacing the build cannot change a running router.
pub fn frontend_from_directory(
    service: Core,
    api: Router,
    directory: impl AsRef<Path>,
) -> io::Result<Router> {
    let directory = directory.as_ref();
    let index = std::fs::read(directory.join("index.html"))?;
    let mut files = Vec::new();
    collect(directory, directory, &mut files)?;
    let mut assets = Router::new();
    for (path, bytes, mime) in files {
        assets = assets.route(
            &path,
            get(move || {
                let bytes = bytes.clone();
                let mime = mime.clone();
                async move {
                    let mut headers = HeaderMap::new();
                    headers.insert(header::CONTENT_TYPE, mime.parse().expect("MIME type"));
                    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
                    (headers, bytes)
                }
            }),
        );
    }
    Ok(frontend(service, api, assets, index))
}

fn collect(
    root: &Path,
    directory: &Path,
    files: &mut Vec<(String, Bytes, String)>,
) -> io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &entry.path(), files)?;
        } else if kind.is_file() {
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("descendant");
            let relative = relative
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 asset path"))?;
            if relative.contains(['{', '}', '\\', '?', '#', '%']) {
                return Err(io::Error::other("unsupported asset path"));
            }
            files.push((
                format!("/{relative}"),
                std::fs::read(&path)?.into(),
                mime_guess::from_path(path)
                    .first_or_octet_stream()
                    .to_string(),
            ));
        } else {
            return Err(io::Error::other("static build must contain regular files"));
        }
    }
    Ok(())
}
