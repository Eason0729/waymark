//! Cache, cookie and transformation policy for proxied HTTP responses.
use crate::proxy::cookies::{is_waymark_cookie, split_cookie};

/// Treat missing Fetch Metadata as a page load.
pub(crate) fn is_page_load(headers: &http::HeaderMap) -> bool {
    let mut modes = headers.get_all("sec-fetch-mode").iter();
    let Some(first) = modes.next() else {
        return true;
    };
    std::iter::once(first)
        .chain(modes)
        .any(|mode| mode.as_bytes().eq_ignore_ascii_case(b"navigate"))
}

/// Disable storage for page loads so expired sessions reach authentication.
/// Other responses retain browser caching but exclude shared caches.
pub(crate) fn set_private_cache_control(headers: &mut http::HeaderMap, page_load: bool) {
    use http::{HeaderValue, header::CACHE_CONTROL};
    headers.remove("cdn-cache-control");
    headers.remove("cloudflare-cdn-cache-control");
    if page_load {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return;
    }
    let mut directives: Vec<String> = headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|directive| {
            let name = directive
                .split('=')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            !directive.is_empty() && name != "public" && name != "s-maxage" && name != "private"
        })
        .map(str::to_owned)
        .collect();
    if !directives
        .iter()
        .any(|directive| directive.eq_ignore_ascii_case("no-store"))
    {
        directives.insert(0, "private".into());
    }
    let value = HeaderValue::from_str(&directives.join(", "))
        .unwrap_or_else(|_| HeaderValue::from_static("no-store"));
    headers.insert(CACHE_CONTROL, value);
}

/// Prevent compression and other transformations of event streams and newline-delimited JSON.
pub(crate) fn prevent_stream_transformation(headers: &mut http::HeaderMap) {
    use http::header::{CACHE_CONTROL, CONTENT_TYPE};
    let is_streaming = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|media_type| media_type.trim().to_ascii_lowercase())
        .is_some_and(|media_type| {
            media_type == "text/event-stream" || media_type == "application/x-ndjson"
        });
    let has_no_transform = headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|directive| directive.trim().eq_ignore_ascii_case("no-transform"));
    if is_streaming && !has_no_transform {
        headers.append(
            CACHE_CONTROL,
            http::HeaderValue::from_static("no-transform"),
        );
    }
}

/// Drop the application's `Set-Cookie` for a cookie Core sets.
/// Every other `Set-Cookie` passes byte for byte and in order.
pub(crate) fn strip_waymark_set_cookies(headers: &mut http::HeaderMap) {
    use http::header::SET_COOKIE;
    let kept: Vec<_> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|value| {
            // The cookie's `name=value` pair comes before its first attribute.
            let pair = value
                .as_bytes()
                .split(|b| *b == b';')
                .next()
                .unwrap_or_default();
            !is_waymark_cookie(split_cookie(pair).0)
        })
        .cloned()
        .collect();
    headers.remove(SET_COOKIE);
    for value in kept {
        headers.append(SET_COOKIE, value);
    }
}
