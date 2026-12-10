use crate::error::{Error, ErrorEnvelope};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Performs an HTTP request and returns the raw response body on success, or an [`Error`]
/// built from the `{"error": {...}}` envelope (or a locally synthesized one) on failure.
async fn request_bytes(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &[(&'static str, String)],
    body: Option<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    let mut req = http.request(method, url).header("Accept", "application/json");
    for (name, value) in headers {
        req = req.header(*name, value.as_str());
    }
    if let Some(bytes) = body {
        req = req.header("Content-Type", "application/json").body(bytes);
    }

    let res = req
        .send()
        .await
        .map_err(|e| Error::network(format!("could not reach Fox Login: {e}")))?;

    let status = res.status();
    let retry_after = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let bytes = res
        .bytes()
        .await
        .map_err(|e| Error::network(format!("could not read response: {e}")))?;

    if status.is_success() {
        return Ok(bytes.to_vec());
    }

    let envelope: ErrorEnvelope = serde_json::from_slice(&bytes).unwrap_or_default();
    Err(Error {
        status: status.as_u16(),
        code: if envelope.error.code.is_empty() { "http_error".to_string() } else { envelope.error.code },
        message: if envelope.error.message.is_empty() {
            format!("HTTP {}", status.as_u16())
        } else {
            envelope.error.message
        },
        retryable: envelope.error.retryable || status.as_u16() == 429 || status.as_u16() >= 500,
        retry_after,
        region: envelope.error.region,
        details: envelope.error.details,
    })
}

/// POSTs a JSON body and decodes a JSON response.
pub(crate) async fn post_json<B, T>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&'static str, String)],
    body: &B,
) -> Result<T, Error>
where
    B: Serialize,
    T: DeserializeOwned,
{
    let encoded = serde_json::to_vec(body)
        .map_err(|e| Error::local("invalid_request", format!("could not encode request body: {e}")))?;
    let bytes = request_bytes(http, reqwest::Method::POST, url, headers, Some(encoded)).await?;
    decode(&bytes)
}

/// POSTs a JSON body and discards the response body (for 204 No Content endpoints).
pub(crate) async fn post_json_no_content<B>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&'static str, String)],
    body: &B,
) -> Result<(), Error>
where
    B: Serialize,
{
    let encoded = serde_json::to_vec(body)
        .map_err(|e| Error::local("invalid_request", format!("could not encode request body: {e}")))?;
    request_bytes(http, reqwest::Method::POST, url, headers, Some(encoded)).await?;
    Ok(())
}

/// PATCHes a JSON body and decodes a JSON response.
pub(crate) async fn patch_json<B, T>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&'static str, String)],
    body: &B,
) -> Result<T, Error>
where
    B: Serialize,
    T: DeserializeOwned,
{
    let encoded = serde_json::to_vec(body)
        .map_err(|e| Error::local("invalid_request", format!("could not encode request body: {e}")))?;
    let bytes = request_bytes(http, reqwest::Method::PATCH, url, headers, Some(encoded)).await?;
    decode(&bytes)
}

/// GETs and decodes a JSON response.
pub(crate) async fn get_json<T>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&'static str, String)],
) -> Result<T, Error>
where
    T: DeserializeOwned,
{
    let bytes = request_bytes(http, reqwest::Method::GET, url, headers, None).await?;
    decode(&bytes)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))
}

/// Sends a request with an optional JSON body and decodes a JSON response.
pub(crate) async fn call_json<T>(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &[(&'static str, String)],
    body: Option<&serde_json::Value>,
) -> Result<T, Error>
where
    T: DeserializeOwned,
{
    let encoded = match body {
        Some(b) => Some(
            serde_json::to_vec(b)
                .map_err(|e| Error::local("invalid_request", format!("could not encode request body: {e}")))?,
        ),
        None => None,
    };
    let bytes = request_bytes(http, method, url, headers, encoded).await?;
    decode(&bytes)
}

/// Sends a request with an optional JSON body and discards the response body.
pub(crate) async fn call_no_content(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    headers: &[(&'static str, String)],
    body: Option<&serde_json::Value>,
) -> Result<(), Error> {
    let encoded = match body {
        Some(b) => Some(
            serde_json::to_vec(b)
                .map_err(|e| Error::local("invalid_request", format!("could not encode request body: {e}")))?,
        ),
        None => None,
    };
    request_bytes(http, method, url, headers, encoded).await?;
    Ok(())
}
