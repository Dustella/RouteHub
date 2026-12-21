//! Private paste library. Browser credentials only grant read access.

use std::sync::Arc;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH,
    REFERRER_POLICY, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::Basic;
use crate::server::{bearer, same_secret};
use crate::store::{Condition, Error, MAX_BYTES, Meta, Store};

const API: &str = "/-/api/pastes";
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub(crate) struct Site {
    pub host: String,
    pub reader: Arc<Basic>,
    pub writer: String,
    pub store: Arc<Store>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Options {
    title: Option<String>,
    language: Option<String>,
}

#[derive(Serialize)]
struct Collection {
    items: Vec<Meta>,
    max_bytes: usize,
}

impl Site {
    pub fn handles(&self, host: &str, path: &str) -> bool {
        host.strip_suffix('.').unwrap_or(host).eq_ignore_ascii_case(&self.host)
            && (path == "/" || path.starts_with("/-/") || path.starts_with("/p/"))
    }

    pub async fn respond(&self, request: Request) -> Response {
        let mut response = self.dispatch(request).await;
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
        response
    }

    async fn dispatch(&self, request: Request) -> Response {
        let (parts, body) = request.into_parts();
        let path = parts.uri.path();
        let read = matches!(parts.method, Method::GET | Method::HEAD);
        // Assets contain no per-user data. Avoid expensive password verification for each asset.
        if read {
            match path {
                "/-/assets/app.css" => return asset("text/css", include_str!("ui/app.css")),
                "/-/assets/app.js" => return asset("text/javascript", include_str!("ui/app.js")),
                _ => {}
            }
        }
        let item = path.strip_prefix(API).filter(|p| p.starts_with('/') && p.len() > 1);
        let api = path == API || item.is_some();
        let raw = path.starts_with("/p/");
        let ui = matches!(path, "/" | "/-/pastes") || path.starts_with("/-/view/");
        if !(api || raw || ui) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let writer = api && bearer(&parts.headers).is_some_and(|key| same_secret(key, &self.writer));
        if !read {
            let Some(item) = item else {
                return (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, "GET, HEAD")]).into_response();
            };
            if !matches!(parts.method, Method::PUT | Method::DELETE) {
                return (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, "GET, HEAD, PUT, DELETE")]).into_response();
            }
            if !writer {
                return failure(StatusCode::FORBIDDEN, "A valid write token is required");
            }
            let Some(condition) = condition(&parts.headers, &parts.method) else {
                return failure(
                    StatusCode::PRECONDITION_REQUIRED,
                    "Use If-None-Match: * to create or If-Match with the current ETag to update or delete",
                );
            };
            let store = self.store.clone();
            let path = item.to_owned();
            if parts.method == Method::DELETE {
                let Condition::Match(tag) = condition else { unreachable!() };
                return run(move || {
                    store.delete(&path, &tag)?;
                    Ok(StatusCode::NO_CONTENT.into_response())
                })
                .await;
            }
            let Ok(options) = axum::extract::Query::<Options>::try_from_uri(&parts.uri) else {
                return failure(StatusCode::BAD_REQUEST, "Expected title and language parameters");
            };
            let Ok(bytes) = to_bytes(body, MAX_BYTES).await else {
                return Error::TooLarge.into_response();
            };
            let Ok(text) = String::from_utf8(bytes.into()) else {
                return Error::Invalid("Only UTF-8 text is accepted").into_response();
            };
            let Options { title, language } = options.0;
            return run(move || {
                let (meta, created) = store.put(&path, text, title, language, condition)?;
                let status = if created { StatusCode::CREATED } else { StatusCode::OK };
                Ok((status, [(ETAG, meta.etag.clone())], Json(meta)).into_response())
            })
            .await;
        }
        if !writer {
            match self.reader.accepts(&parts.headers).await {
                Ok(true) => {}
                Ok(false) => {
                    return (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, self.reader.challenge.clone())])
                        .into_response();
                }
                Err(status) => return status.into_response(),
            }
        }
        if ui {
            return asset("text/html; charset=utf-8", include_str!("ui/index.html"));
        }
        let store = self.store.clone();
        if path == API {
            return run(move || Ok(Json(Collection { items: store.list()?, max_bytes: MAX_BYTES }).into_response()))
                .await;
        }
        let key = item.unwrap_or(path).to_owned();
        run(move || {
            let doc = store.get(&key)?;
            if raw {
                Ok((
                    [
                        (CONTENT_TYPE, "text/plain; charset=utf-8".to_owned()),
                        (CONTENT_LENGTH, doc.content.len().to_string()),
                        (ETAG, doc.meta.etag),
                    ],
                    doc.content,
                )
                    .into_response())
            } else {
                Ok(([(ETAG, doc.meta.etag.clone())], Json(doc)).into_response())
            }
        })
        .await
    }
}

fn asset(mime: &'static str, source: &'static str) -> Response {
    ([(CONTENT_TYPE, mime)], Body::from(source)).into_response()
}

fn condition(headers: &HeaderMap, method: &Method) -> Option<Condition> {
    match (headers.get(IF_NONE_MATCH), headers.get(IF_MATCH)) {
        (Some(create), None) if method == Method::PUT && create == "*" => Some(Condition::Create),
        (None, Some(tag)) => {
            let tag = tag.to_str().ok()?;
            (tag.starts_with('"') && tag.ends_with('"')).then(|| Condition::Match(tag.to_owned()))
        }
        _ => None,
    }
}

async fn run(job: impl FnOnce() -> Result<Response, Error> + Send + 'static) -> Response {
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => err.into_response(),
        Err(_) => failure(StatusCode::INTERNAL_SERVER_ERROR, "Paste operation failed"),
    }
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": message}))).into_response()
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => failure(StatusCode::NOT_FOUND, "Paste not found"),
            Self::Invalid(message) => failure(StatusCode::UNPROCESSABLE_ENTITY, message),
            Self::Conflict => failure(StatusCode::PRECONDITION_FAILED, "Paste changed, already exists or was removed"),
            Self::TooLarge => failure(StatusCode::PAYLOAD_TOO_LARGE, "Paste exceeds 1 MiB"),
            Self::Managed => failure(StatusCode::CONFLICT, "Managed pastes only allow content updates"),
            Self::Io(err) => {
                tracing::error!("Paste storage failed: {err}");
                failure(StatusCode::INTERNAL_SERVER_ERROR, "Paste storage failed")
            }
        }
    }
}
