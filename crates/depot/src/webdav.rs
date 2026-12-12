//! The WebDAV backend (RFC 4918): PROPFIND / GET / PUT / MKCOL / DELETE over
//! HTTPS with optional HTTP Basic auth. Works with a Nextcloud public share link
//! (`/public.php/dav/files/<token>`, user `anonymous`, Nextcloud 29+) and with
//! any WebDAV server.
//!
//! Hardening: redirects are NEVER followed (a redirect could carry the Basic
//! credentials to another host); every answer is size-capped as it streams in;
//! the URL is validated by `DepotConfig::validate` (https, or http to loopback).

use std::time::Duration;

use harmony_core_types::DepotConfig;
use quick_xml::events::Event;
use reqwest::{Method, StatusCode};

use crate::backend::{BackendError, BoxFuture, DepotBackend, DirListing, Entry};

/// Most bytes of a PROPFIND answer we read.
pub const MAX_LISTING_BYTES: usize = 16 * 1024 * 1024;
/// Most bytes of a file we read (a sealed frame file is at most ~1 MiB).
pub const MAX_FILE_BYTES: usize = crate::MAX_STORED_FILE_BYTES;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const USER_AGENT: &str = "harmony-relay";

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/><d:getlastmodified/><d:getcontentlength/></d:prop></d:propfind>"#;

/// A WebDAV folder as a [`DepotBackend`].
pub struct WebDavBackend {
    client: reqwest::Client,
    base: String,
    username: String,
    password: String,
}

impl std::fmt::Debug for WebDavBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDavBackend")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl WebDavBackend {
    /// A backend for `config` (validated first).
    pub fn new(config: &DepotConfig) -> Result<Self, BackendError> {
        config
            .validate()
            .map_err(|e| BackendError::Protocol(e.to_string()))?;
        // reqwest's `rustls-no-provider` needs a process-wide provider; the app
        // installs ring at start, but tests and other hosts may not have.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| BackendError::Network(e.to_string()))?;
        let mut base = config.url.clone();
        if !base.ends_with('/') {
            base.push('/');
        }
        Ok(Self {
            client,
            base,
            username: config.username.clone(),
            password: config.password.clone(),
        })
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .request(method, format!("{}{}", self.base, path))
            // Nextcloud's public share endpoint refuses non-GET requests without
            // it (CSRF guard); harmless everywhere else.
            .header("X-Requested-With", "XMLHttpRequest");
        if !self.username.is_empty() || !self.password.is_empty() {
            request = request.basic_auth(&self.username, Some(&self.password));
        }
        request
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, BackendError> {
        request
            .send()
            .await
            .map_err(|e| BackendError::Network(e.without_url().to_string()))
    }
}

fn status_error(status: StatusCode) -> BackendError {
    match status.as_u16() {
        404 => BackendError::NotFound,
        409 => BackendError::Conflict,
        401 | 403 => BackendError::Unauthorized,
        507 => BackendError::Full,
        other => BackendError::Http(other),
    }
}

async fn read_capped(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, BackendError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| BackendError::Network(e.without_url().to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max {
            return Err(BackendError::TooLarge(max));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn server_date(response: &reqwest::Response) -> Option<u64> {
    let value = response
        .headers()
        .get(reqwest::header::DATE)?
        .to_str()
        .ok()?;
    http_date_ms(value)
}

fn http_date_ms(value: &str) -> Option<u64> {
    let time = httpdate::parse_http_date(value.trim()).ok()?;
    time.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl DepotBackend for WebDavBackend {
    fn list<'a>(&'a self, dir: &'a str) -> BoxFuture<'a, Result<DirListing, BackendError>> {
        Box::pin(async move {
            let method = Method::from_bytes(b"PROPFIND")
                .map_err(|e| BackendError::Protocol(e.to_string()))?;
            let response = self
                .send(
                    self.request(method, dir)
                        .header("Depth", "1")
                        .header(
                            reqwest::header::CONTENT_TYPE,
                            "application/xml; charset=utf-8",
                        )
                        .body(PROPFIND_BODY),
                )
                .await?;
            let status = response.status();
            if status != StatusCode::MULTI_STATUS {
                return Err(status_error(status));
            }
            let server_now_ms = server_date(&response);
            let body = read_capped(response, MAX_LISTING_BYTES).await?;
            Ok(DirListing {
                entries: parse_multistatus(&body)?,
                server_now_ms,
            })
        })
    }

    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BackendError>> {
        Box::pin(async move {
            let response = self.send(self.request(Method::GET, path)).await?;
            match response.status() {
                StatusCode::OK => Ok(Some(read_capped(response, MAX_FILE_BYTES).await?)),
                StatusCode::NOT_FOUND => Ok(None),
                other => Err(status_error(other)),
            }
        })
    }

    fn put<'a>(&'a self, path: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let response = self
                .send(
                    self.request(Method::PUT, path)
                        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                        .body(bytes),
                )
                .await?;
            match response.status() {
                s if s.is_success() => Ok(()),
                other => Err(status_error(other)),
            }
        })
    }

    fn mkcol<'a>(&'a self, dir: &'a str) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let method =
                Method::from_bytes(b"MKCOL").map_err(|e| BackendError::Protocol(e.to_string()))?;
            let response = self.send(self.request(method, dir)).await?;
            match response.status() {
                s if s.is_success() => Ok(()),
                // 405: the folder already exists.
                StatusCode::METHOD_NOT_ALLOWED => Ok(()),
                other => Err(status_error(other)),
            }
        })
    }

    fn delete<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), BackendError>> {
        Box::pin(async move {
            let response = self.send(self.request(Method::DELETE, path)).await?;
            match response.status() {
                s if s.is_success() => Ok(()),
                StatusCode::NOT_FOUND => Ok(()),
                other => Err(status_error(other)),
            }
        })
    }
}

#[derive(Default)]
struct RawResponse {
    href: String,
    ok: bool,
    is_dir: bool,
    etag: Option<String>,
    modified_ms: Option<u64>,
    size: Option<u64>,
}

/// Parse a PROPFIND `Depth: 1` multistatus into the folder's CHILDREN. The
/// folder itself is the response with the shortest href (its children are one
/// segment longer) and is left out. Namespace prefixes vary by server, so
/// elements are matched by local name.
pub fn parse_multistatus(xml: &[u8]) -> Result<Vec<Entry>, BackendError> {
    let text = std::str::from_utf8(xml).map_err(|e| BackendError::Protocol(e.to_string()))?;
    let mut reader = quick_xml::Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut responses: Vec<RawResponse> = Vec::new();
    let mut current: Option<RawResponse> = None;
    // Within one propstat: the props seen, applied only if its status is 2xx.
    let mut prop = RawResponse::default();
    let mut path: Vec<String> = Vec::new();
    // The text of the innermost open element (text and entity references).
    let mut content = String::new();
    loop {
        let event = reader
            .read_event()
            .map_err(|e| BackendError::Protocol(e.to_string()))?;
        match event {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_string();
                match name.as_str() {
                    "response" => current = Some(RawResponse::default()),
                    "propstat" => prop = RawResponse::default(),
                    _ => {}
                }
                path.push(name);
                content.clear();
            }
            Event::Empty(e) => {
                if e.local_name().as_ref() == "collection" {
                    prop.is_dir = true;
                }
            }
            Event::Text(t) => content.push_str(&t),
            Event::CData(t) => content.push_str(&t.into_inner()),
            Event::GeneralRef(r) => {
                let resolved = match r.as_ref() {
                    "quot" => Some('"'),
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "apos" => Some('\''),
                    other => other
                        .strip_prefix("#x")
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| other.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                if let Some(c) = resolved {
                    content.push(c);
                }
            }
            Event::End(e) => {
                let text = std::mem::take(&mut content);
                let parent = path.iter().rev().nth(1).map(String::as_str);
                match e.local_name().as_ref() {
                    "href" if parent == Some("response") => {
                        if let Some(r) = current.as_mut() {
                            r.href = text.trim().to_string();
                        }
                    }
                    "getetag" => prop.etag = Some(text.trim().trim_matches('"').to_string()),
                    "getlastmodified" => prop.modified_ms = http_date_ms(&text),
                    "getcontentlength" => prop.size = text.trim().parse().ok(),
                    "status" if parent == Some("propstat") => {
                        prop.ok = text
                            .split_whitespace()
                            .nth(1)
                            .is_some_and(|c| c.starts_with('2'));
                    }
                    "propstat" => {
                        if prop.ok {
                            if let Some(r) = current.as_mut() {
                                r.ok = true;
                                r.is_dir |= prop.is_dir;
                                r.etag = r.etag.take().or(prop.etag.take());
                                r.modified_ms = r.modified_ms.or(prop.modified_ms);
                                r.size = r.size.or(prop.size);
                            }
                        }
                    }
                    "response" => {
                        if let Some(r) = current.take() {
                            responses.push(r);
                        }
                    }
                    _ => {}
                }
                path.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    let depth = |href: &str| {
        href.trim_end_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .count()
    };
    let Some(own) = responses.iter().map(|r| depth(&r.href)).min() else {
        return Ok(Vec::new());
    };
    Ok(responses
        .into_iter()
        .filter(|r| depth(&r.href) > own)
        .map(|r| Entry {
            name: r
                .href
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_string(),
            // A child with no 2xx propstat still exists; its props are unknown.
            is_dir: r.is_dir || r.href.ends_with('/'),
            etag: if r.ok { r.etag } else { None },
            modified_ms: if r.ok { r.modified_ms } else { None },
            size: if r.ok { r.size } else { None },
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shaped like a Nextcloud public-share answer (prefix `d:`, namespaced props).
    const NEXTCLOUD: &str = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns" xmlns:oc="http://owncloud.org/ns">
 <d:response>
  <d:href>/public.php/dav/files/Tok/abc/w/</d:href>
  <d:propstat><d:prop>
    <d:resourcetype><d:collection/></d:resourcetype>
    <d:getetag>&quot;6578a1&quot;</d:getetag>
    <d:getlastmodified>Fri, 11 Dec 2026 18:00:00 GMT</d:getlastmodified>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
 </d:response>
 <d:response>
  <d:href>/public.php/dav/files/Tok/abc/w/0101/</d:href>
  <d:propstat><d:prop>
    <d:resourcetype><d:collection/></d:resourcetype>
    <d:getetag>"6578a2"</d:getetag>
    <d:getlastmodified>Fri, 11 Dec 2026 18:00:01 GMT</d:getlastmodified>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
 </d:response>
 <d:response>
  <d:href>/public.php/dav/files/Tok/abc/w/0000000000000001.hd</d:href>
  <d:propstat><d:prop>
    <d:resourcetype/>
    <d:getlastmodified>Fri, 11 Dec 2026 18:00:02 GMT</d:getlastmodified>
    <d:getcontentlength>1234</d:getcontentlength>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  <d:propstat><d:prop><d:getetag/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
 </d:response>
</d:multistatus>"#;

    // A different server: default namespace, absolute hrefs, upper-case prefix.
    const GENERIC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
<D:response><D:href>https://dav.example.com/harmony/</D:href>
<D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>
<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
<D:response><D:href>https://dav.example.com/harmony/harmony-relay.txt</D:href>
<D:propstat><D:prop><D:resourcetype/><D:getlastmodified>Thu, 10 Dec 2026 00:00:00 GMT</D:getlastmodified></D:prop>
<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
</D:multistatus>"#;

    #[test]
    fn a_nextcloud_listing_yields_the_children_with_their_props() {
        let entries = parse_multistatus(NEXTCLOUD.as_bytes()).expect("parse");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "0101");
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].etag.as_deref(), Some("6578a2"));
        assert_eq!(
            entries[0].modified_ms,
            http_date_ms("Fri, 11 Dec 2026 18:00:01 GMT")
        );
        assert_eq!(entries[1].name, "0000000000000001.hd");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].etag, None);
        assert!(entries[1].modified_ms.is_some());
        assert_eq!(entries[1].size, Some(1234));
    }

    #[test]
    fn another_servers_listing_parses_too() {
        let entries = parse_multistatus(GENERIC.as_bytes()).expect("parse");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "harmony-relay.txt");
        assert!(!entries[0].is_dir);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(parse_multistatus(b"<a><b></a>").is_err());
        assert_eq!(parse_multistatus(b"").expect("empty"), Vec::new());
    }

    #[test]
    fn http_dates_parse_to_unix_ms() {
        assert_eq!(http_date_ms("Thu, 01 Jan 1970 00:00:01 GMT"), Some(1000));
        assert_eq!(http_date_ms("yesterday"), None);
    }

    #[test]
    fn a_config_that_fails_validation_builds_no_backend() {
        let config = DepotConfig::new("https://cloud.example.com/remote.php/dav/files/alex");
        assert!(WebDavBackend::new(&config).is_err());
        assert!(WebDavBackend::new(&DepotConfig::new("https://dav.example.com/h")).is_ok());
    }
}
