use reqwest::{Method, header::CONTENT_LENGTH};
use tracing::{info, warn};

use crate::arweave::arweave_gateway_urls;
use crate::envvar::Env;
use crate::errors::endpoint_host;
use crate::ipfs::config::IpfsGatewayConfig;
use crate::ipfs::url::{GatewayUrl, generate_url_for_gateways};

use super::HttpClient;

/// Bearer token of the gateway that `url` points at, if it is one of the
/// configured gateways and has a resolvable token.
pub(super) fn bearer_token_for(
    url: &str,
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> Option<String> {
    generate_url_for_gateways(url, gateways, env)?
        .into_iter()
        .find(|gw| gw.url == url)
        .and_then(|gw| gw.bearer_token)
}

pub(crate) fn create_http_error(status: reqwest::StatusCode) -> anyhow::Error {
    anyhow::anyhow!("HTTP error: status {status}")
}

pub(crate) async fn try_fetch_response(
    client: &HttpClient,
    url: &str,
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> (
    anyhow::Result<reqwest::Response>,
    Option<reqwest::StatusCode>,
) {
    match client
        .send_request(Method::GET, url, bearer_token_for(url, gateways, env))
        .await
    {
        Ok(response) => {
            let status = response.status();
            if status.is_success() {
                (Ok(response), Some(status))
            } else {
                let error = create_http_error(status);
                match retry_with_gateways(client, url, error, gateways, env).await {
                    Ok(alt_response) => {
                        let alt_status = alt_response.status();
                        if alt_status.is_success() {
                            (Ok(alt_response), Some(alt_status))
                        } else {
                            (Err(create_http_error(alt_status)), Some(alt_status))
                        }
                    }
                    Err(gateway_err) => (Err(gateway_err), Some(status)),
                }
            }
        }
        Err(e) => match retry_with_gateways(client, url, e, gateways, env).await {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    (Ok(response), Some(status))
                } else {
                    (Err(create_http_error(status)), Some(status))
                }
            }
            Err(gateway_err) => (Err(gateway_err), None),
        },
    }
}

/// `url` on the configured gateways of its storage network, with the
/// network's name for logs and errors. IPFS gateways may carry bearer tokens;
/// Arweave gateways are public.
fn gateway_alternatives(
    client: &HttpClient,
    url: &str,
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> Option<(&'static str, Vec<GatewayUrl>)> {
    if let Some(urls) = generate_url_for_gateways(url, gateways, env) {
        return Some(("IPFS", urls));
    }
    let urls = arweave_gateway_urls(url, client.arweave_gateways)?
        .into_iter()
        .map(|url| GatewayUrl {
            url,
            bearer_token: None,
        })
        .collect();
    Some(("Arweave", urls))
}

/// Retry a failed HTTP request against the configured IPFS or Arweave
/// gateways using the provided HTTP method so both GET and HEAD flows can
/// share the same logic. The original error is logged for context and
/// returned if no gateway succeeds.
async fn retry_with_gateways_with_method(
    client: &HttpClient,
    url: &str,
    original_error: anyhow::Error,
    gateways: &[IpfsGatewayConfig],
    method: Method,
    env: &dyn Env,
) -> anyhow::Result<reqwest::Response> {
    let (network, gateway_urls) = match gateway_alternatives(client, url, gateways, env) {
        Some(alternatives) => {
            warn!(
                "{} gateway error for {}, retrying with other gateways: {}",
                alternatives.0,
                endpoint_host(url),
                original_error
            );
            alternatives
        }
        None => return Err(original_error),
    };

    let mut fallback_errors = Vec::new();
    let alternative_gateways: Vec<_> = gateway_urls
        .into_iter()
        .filter(|gateway_url| gateway_url.url != url)
        .collect();

    for GatewayUrl {
        url: new_url,
        bearer_token,
    } in alternative_gateways
    {
        match client
            .send_request(method.clone(), &new_url, bearer_token)
            .await
        {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    info!(
                        "Received successful response from alternative {network} gateway: {} (status: {})",
                        endpoint_host(&new_url),
                        status
                    );
                    return Ok(response);
                } else {
                    warn!(
                        "Alternative {network} gateway {} failed: {status}",
                        endpoint_host(&new_url)
                    );
                    fallback_errors.push(create_http_error(status).to_string());
                }
            }
            Err(err) => {
                warn!(
                    "Failed to fetch from {network} gateway {}: {}",
                    endpoint_host(&new_url),
                    err
                );
                fallback_errors.push(format!("{err:#}"));
            }
        }
    }

    if fallback_errors.is_empty() {
        Err(original_error)
    } else {
        Err(original_error.context(format!(
            "{network} gateway fallbacks failed: {}",
            fallback_errors.join("; ")
        )))
    }
}

pub(crate) async fn retry_with_gateways(
    client: &HttpClient,
    url: &str,
    original_error: anyhow::Error,
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> anyhow::Result<reqwest::Response> {
    retry_with_gateways_with_method(client, url, original_error, gateways, Method::GET, env).await
}

async fn try_get_content_length(
    client: &HttpClient,
    url: &str,
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> (anyhow::Result<u64>, Option<reqwest::StatusCode>) {
    info!(
        "HEAD denied for {}; falling back to GET for size estimation",
        endpoint_host(url)
    );
    match client
        .send_request(Method::GET, url, bearer_token_for(url, gateways, env))
        .await
    {
        Ok(response) => {
            let status = response.status();
            if status.is_success() {
                if let Some(len) = extract_content_length(&response) {
                    (Ok(len), Some(status))
                } else {
                    (Err(missing_content_length(Method::GET)), Some(status))
                }
            } else {
                let error = create_http_error(status);
                match retry_with_gateways_with_method(
                    client,
                    url,
                    error,
                    gateways,
                    Method::GET,
                    env,
                )
                .await
                {
                    Ok(alt_response) => {
                        let alt_status = alt_response.status();
                        if alt_status.is_success() {
                            if let Some(len) = extract_content_length(&alt_response) {
                                (Ok(len), Some(alt_status))
                            } else {
                                (Err(missing_content_length(Method::GET)), Some(alt_status))
                            }
                        } else {
                            (Err(create_http_error(alt_status)), Some(alt_status))
                        }
                    }
                    Err(gateway_err) => (Err(gateway_err), Some(status)),
                }
            }
        }
        Err(e) => match retry_with_gateways_with_method(client, url, e, gateways, Method::GET, env)
            .await
        {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    if let Some(len) = extract_content_length(&response) {
                        (Ok(len), Some(status))
                    } else {
                        (Err(missing_content_length(Method::GET)), Some(status))
                    }
                } else {
                    (Err(create_http_error(status)), Some(status))
                }
            }
            Err(gateway_err) => (Err(gateway_err), None),
        },
    }
}

fn missing_content_length(method: Method) -> anyhow::Error {
    anyhow::anyhow!("{method} response missing Content-Length")
}

fn extract_content_length(response: &reqwest::Response) -> Option<u64> {
    response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| response.content_length())
}

/// Attempt to read the `Content-Length` of `url` using HEAD requests, falling
/// back to alternate IPFS or Arweave gateways when available. Returns the parsed byte size
/// and the HTTP status code (if any) encountered while probing.
pub(crate) async fn try_head_content_length(
    client: &HttpClient,
    url: &str,
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> (anyhow::Result<u64>, Option<reqwest::StatusCode>) {
    match client
        .send_request(Method::HEAD, url, bearer_token_for(url, gateways, env))
        .await
    {
        Ok(response) => {
            let status = response.status();
            if status.is_success() {
                if let Some(len) = extract_content_length(&response) {
                    (Ok(len), Some(status))
                } else {
                    (Err(missing_content_length(Method::HEAD)), Some(status))
                }
            } else if status == reqwest::StatusCode::FORBIDDEN {
                return try_get_content_length(client, url, gateways, env).await;
            } else {
                let error = create_http_error(status);
                match retry_with_gateways_with_method(
                    client,
                    url,
                    error,
                    gateways,
                    Method::HEAD,
                    env,
                )
                .await
                {
                    Ok(alt_response) => {
                        let alt_status = alt_response.status();
                        if alt_status.is_success() {
                            if let Some(len) = extract_content_length(&alt_response) {
                                (Ok(len), Some(alt_status))
                            } else {
                                (Err(missing_content_length(Method::HEAD)), Some(alt_status))
                            }
                        } else if alt_status == reqwest::StatusCode::FORBIDDEN {
                            let fallback_url = alt_response.url().to_string();
                            return try_get_content_length(client, &fallback_url, gateways, env)
                                .await;
                        } else {
                            (Err(create_http_error(alt_status)), Some(alt_status))
                        }
                    }
                    Err(gateway_err) => (Err(gateway_err), Some(status)),
                }
            }
        }
        Err(e) => {
            match retry_with_gateways_with_method(client, url, e, gateways, Method::HEAD, env).await
            {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        if let Some(len) = extract_content_length(&response) {
                            (Ok(len), Some(status))
                        } else {
                            (Err(missing_content_length(Method::HEAD)), Some(status))
                        }
                    } else if status == reqwest::StatusCode::FORBIDDEN {
                        let fallback_url = response.url().to_string();
                        return try_get_content_length(client, &fallback_url, gateways, env).await;
                    } else {
                        (Err(create_http_error(status)), Some(status))
                    }
                }
                Err(gateway_err) => (Err(gateway_err), None),
            }
        }
    }
}

#[cfg(test)]
mod missing_content_length_tests {
    use super::*;

    #[test]
    fn reports_the_method_and_missing_header() {
        assert_eq!(
            missing_content_length(Method::HEAD).to_string(),
            "HEAD response missing Content-Length"
        );
    }
}

#[cfg(test)]
mod try_get_content_length_tests {
    use std::collections::HashMap;

    use super::HttpClient;

    use crate::ipfs::config::{IpfsGatewayConfig, IpfsGatewayType};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    fn leak_str(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    fn gw(base: &str) -> IpfsGatewayConfig {
        IpfsGatewayConfig {
            url: leak_str(base.to_string()),
            gateway_type: IpfsGatewayType::Path,
            bearer_token_env: None,
        }
    }

    #[tokio::test]
    async fn returns_length_from_successful_get() {
        let mock_server = MockServer::start().await;
        let url = format!("{}/asset.png", mock_server.uri());

        Mock::given(method("GET"))
            .and(path("/asset.png"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 1234]))
            .mount(&mock_server)
            .await;

        let (res, status) =
            super::try_get_content_length(&HttpClient::new(), &url, &[], &HashMap::new()).await;
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        assert_eq!(res.unwrap(), 1234);
    }

    #[tokio::test]
    async fn retries_with_gateways_on_error() {
        let server_a = MockServer::start().await;
        let server_b = MockServer::start().await;
        let content_path = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/file";
        let original_url = format!("{}/ipfs/{}", server_a.uri(), content_path);

        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server_a)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 4096]))
            .mount(&server_b)
            .await;

        let gateways = vec![gw(&server_a.uri()), gw(&server_b.uri())];

        let (res, status) = super::try_get_content_length(
            &HttpClient::new(),
            &original_url,
            &gateways,
            &HashMap::new(),
        )
        .await;
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        assert_eq!(res.unwrap(), 4096);
    }
}

#[cfg(test)]
mod try_fetch_response_tests {
    use std::collections::HashMap;

    use super::HttpClient;

    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use crate::ipfs::config::{IpfsGatewayConfig, IpfsGatewayType};

    fn leak_str(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    fn gw(base: &str) -> IpfsGatewayConfig {
        IpfsGatewayConfig {
            url: leak_str(base.to_string()),
            gateway_type: IpfsGatewayType::Path,
            bearer_token_env: None,
        }
    }

    #[tokio::test]
    async fn retains_original_status_and_fallback_failures() {
        let origin = MockServer::start().await;
        let fallback = MockServer::start().await;
        let content_path = "/ipfs/QmQUgxNdHwYgJBSsp2CRYRgrenqhwKiFWiNFv2Xxm28NK4";
        Mock::given(method("GET"))
            .and(path(content_path))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path(content_path))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&fallback)
            .await;

        let url = format!("{}{content_path}", origin.uri());
        let (result, status) = super::try_fetch_response(
            &HttpClient::new(),
            &url,
            &[gw(&fallback.uri())],
            &HashMap::new(),
        )
        .await;
        assert_eq!(status, Some(reqwest::StatusCode::NOT_FOUND));
        let message = format!("{:#}", result.unwrap_err());
        assert!(message.contains("404 Not Found"));
        assert!(message.contains("403 Forbidden"));
    }

    const ARWEAVE_PATH: &str = "/9tG1rdh1YimAhGbDPmhdHzURq6JreREhuV4coM3nJMU/art.mp4";

    fn with_arweave_gateways(gateways: [&MockServer; 2]) -> HttpClient {
        let mut client = HttpClient::new();
        client.arweave_gateways = Box::leak(Box::new(gateways.map(|g| leak_str(g.uri()))));
        client
    }

    #[tokio::test]
    async fn falls_back_to_other_arweave_gateways() {
        let origin = MockServer::start().await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ARWEAVE_PATH))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path(ARWEAVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("arweave"))
            .expect(1)
            .mount(&fallback)
            .await;

        let client = with_arweave_gateways([&origin, &fallback]);
        let url = format!("{}{ARWEAVE_PATH}?v=1", origin.uri());
        let (result, status) = super::try_fetch_response(&client, &url, &[], &HashMap::new()).await;
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        let body = result.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"arweave");
    }

    #[tokio::test]
    async fn fetches_ar_urls_from_arweave_gateways() {
        let gateway = MockServer::start().await;
        let unused = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ARWEAVE_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("arweave"))
            .expect(1)
            .mount(&gateway)
            .await;

        let client = with_arweave_gateways([&gateway, &unused]);
        let url = format!("ar:/{ARWEAVE_PATH}");
        let (result, status) = super::try_fetch_response(&client, &url, &[], &HashMap::new()).await;
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        let body = result.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"arweave");
    }

    #[tokio::test]
    async fn reports_failed_arweave_fallbacks() {
        let origin = MockServer::start().await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ARWEAVE_PATH))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path(ARWEAVE_PATH))
            .respond_with(ResponseTemplate::new(502))
            .expect(1)
            .mount(&fallback)
            .await;

        let client = with_arweave_gateways([&origin, &fallback]);
        let url = format!("{}{ARWEAVE_PATH}", origin.uri());
        let (result, status) = super::try_fetch_response(&client, &url, &[], &HashMap::new()).await;
        assert_eq!(status, Some(reqwest::StatusCode::NOT_FOUND));
        let message = format!("{:#}", result.unwrap_err());
        assert!(
            message.contains("Arweave gateway fallbacks failed"),
            "{message}"
        );
        assert!(message.contains("404 Not Found"), "{message}");
        assert!(message.contains("502 Bad Gateway"), "{message}");
    }

    #[tokio::test]
    async fn keeps_other_urls_off_arweave_gateways() {
        let origin = MockServer::start().await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/metadata/1"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&fallback)
            .await;

        let client = with_arweave_gateways([&origin, &fallback]);
        let url = format!("{}/metadata/1", origin.uri());
        let (result, status) = super::try_fetch_response(&client, &url, &[], &HashMap::new()).await;
        assert_eq!(status, Some(reqwest::StatusCode::NOT_FOUND));
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn primary_gateway_request_carries_its_bearer_token() {
        let env = HashMap::from([("NFTBK_TEST_PRIMARY_GW_TOKEN", "secret")]);

        let mock_server = MockServer::start().await;
        let cid = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco";
        let url = format!("{}/ipfs/{}?edition_number=20", mock_server.uri(), cid);

        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", cid)))
            .and(wiremock::matchers::header("authorization", "Bearer secret"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;

        let mut primary = gw(&mock_server.uri());
        primary.bearer_token_env = Some("NFTBK_TEST_PRIMARY_GW_TOKEN");

        let (res, status) =
            super::try_fetch_response(&HttpClient::new(), &url, &[primary], &env).await;
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_http_200_success() {
        let mock_server = MockServer::start().await;
        let cid = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco";
        let url = format!("{}/ipfs/{}", mock_server.uri(), cid);

        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", cid)))
            .respond_with(ResponseTemplate::new(200).set_body_string("Hello, World!"))
            .mount(&mock_server)
            .await;

        let (res, status) =
            super::try_fetch_response(&HttpClient::new(), &url, &[], &HashMap::new()).await;
        assert!(status.is_some());
        assert_eq!(status.unwrap(), reqwest::StatusCode::OK);
        assert!(res.is_ok());
        let body = res.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"Hello, World!");
    }

    #[tokio::test]
    async fn test_http_404_no_retry() {
        let mock_server = MockServer::start().await;
        let cid = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco";
        let url = format!("{}/ipfs/{}", mock_server.uri(), cid);

        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", cid)))
            .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let (res, status) =
            super::try_fetch_response(&HttpClient::new(), &url, &[], &HashMap::new()).await;
        assert!(status.is_some());
        assert_eq!(status.unwrap(), reqwest::StatusCode::NOT_FOUND);
        assert!(res.is_err());
        let err = res.err().unwrap().to_string();
        assert!(err.contains("HTTP error: status 404"));
    }

    #[tokio::test]
    async fn test_http_500_retry_and_fail() {
        let mock_server = MockServer::start().await;
        let cid = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco";
        let url = format!("{}/ipfs/{}", mock_server.uri(), cid);

        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", cid)))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let (res, status) =
            super::try_fetch_response(&HttpClient::new(), &url, &[], &HashMap::new()).await;
        assert!(status.is_some());
        assert_eq!(status.unwrap(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(res.is_err());
        let err = res.err().unwrap().to_string();
        assert!(err.contains("HTTP error: status 500"));
    }

    #[tokio::test]
    async fn test_initial_error_then_alternative_gateway_succeeds() {
        // Arrange: original gateway fails, alternative returns 200
        let server_a = MockServer::start().await;
        let server_b = MockServer::start().await;
        let cid = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco";
        let content_path = format!("{}/ok", cid);
        let original_url = format!("{}/ipfs/{}", server_a.uri(), content_path);

        // A returns 500 (server error)
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(500).set_body_string("Server Error"))
            .mount(&server_a)
            .await;

        // B returns 200 for the same IPFS path
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(200).set_body_string("ALT OK"))
            .mount(&server_b)
            .await;

        // Gateways: first the failing one (A), then the working mock (B)
        let gateways = vec![gw(&server_a.uri()), gw(&server_b.uri())];

        // Act
        let (res, status) = super::try_fetch_response(
            &HttpClient::new(),
            &original_url,
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert
        assert!(res.is_ok());
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        let body = res.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"ALT OK");
    }

    #[tokio::test]
    async fn test_initial_network_error_then_alternative_gateway_succeeds() {
        // Arrange: original gateway has network error, alternative returns 200
        let server_b = MockServer::start().await;
        let dead_gateway_base = "http://127.0.0.1:9"; // simulate connect error
        let cid = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco";
        let content_path = format!("{}/network_test", cid);
        let original_url = format!("{}/ipfs/{}", dead_gateway_base, content_path);

        // B returns 200 for the same IPFS path
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(200).set_body_string("NETWORK RETRY OK"))
            .mount(&server_b)
            .await;

        // Gateways: first the dead one (original), then the working mock
        let gateways = vec![gw(dead_gateway_base), gw(&server_b.uri())];

        // Act
        let (res, status) = super::try_fetch_response(
            &HttpClient::new(),
            &original_url,
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert
        assert!(res.is_ok());
        assert_eq!(status, Some(reqwest::StatusCode::OK));
        let body = res.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"NETWORK RETRY OK");
    }
}

#[cfg(test)]
mod retry_with_gateways_tests {
    use std::collections::HashMap;

    use super::HttpClient;

    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use crate::ipfs::config::{IpfsGatewayConfig, IpfsGatewayType};

    // Helper to leak a String into a 'static str for IpfsGatewayConfig
    fn leak_str(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    // Build a path-based gateway config from a base URL
    fn gw(base: &str) -> IpfsGatewayConfig {
        IpfsGatewayConfig {
            url: leak_str(base.to_string()),
            gateway_type: IpfsGatewayType::Path,
            bearer_token_env: None,
        }
    }

    #[tokio::test]
    async fn first_alternative_succeeds() {
        // Arrange gateways A(original), B(success), C(not used)
        let server_a = MockServer::start().await;
        let server_b = MockServer::start().await;
        let server_c = MockServer::start().await;

        let content_path = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/ok";
        let original_url = format!("{}/ipfs/{}", server_a.uri(), content_path);

        // B returns 200
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(200).set_body_string("B OK"))
            .mount(&server_b)
            .await;

        let gateways = vec![
            gw(&server_a.uri()),
            gw(&server_b.uri()),
            gw(&server_c.uri()),
        ];

        // Act
        let res = super::retry_with_gateways(
            &HttpClient::new(),
            &original_url,
            anyhow::anyhow!("orig err"),
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert
        assert!(res.is_ok());
        let body = res.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"B OK");
    }

    #[tokio::test]
    async fn first_alternative_http_error_second_succeeds() {
        // Arrange gateways A(original), B(500), C(200)
        let server_a = MockServer::start().await;
        let server_b = MockServer::start().await;
        let server_c = MockServer::start().await;

        let content_path = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/ok2";
        let original_url = format!("{}/ipfs/{}", server_a.uri(), content_path);

        // B returns 500
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server_b)
            .await;

        // C returns 200
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(200).set_body_string("C OK"))
            .mount(&server_c)
            .await;

        let gateways = vec![
            gw(&server_a.uri()),
            gw(&server_b.uri()),
            gw(&server_c.uri()),
        ];

        // Act
        let res = super::retry_with_gateways(
            &HttpClient::new(),
            &original_url,
            anyhow::anyhow!("orig err"),
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert
        assert!(res.is_ok());
        let body = res.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"C OK");
    }

    #[tokio::test]
    async fn first_alternative_non_http_error_second_succeeds() {
        // Arrange gateways A(original), B(non-http error), C(200)
        let server_a = MockServer::start().await;
        let server_c = MockServer::start().await;

        // Use an unroutable/closed port for B to simulate network error
        let dead_gateway_base = "http://127.0.0.1:9"; // port 9 (discard) likely closed

        let content_path = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/ok3";
        let original_url = format!("{}/ipfs/{}", server_a.uri(), content_path);

        // C returns 200
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(200).set_body_string("C OK"))
            .mount(&server_c)
            .await;

        let gateways = vec![
            gw(&server_a.uri()),
            gw(dead_gateway_base),
            gw(&server_c.uri()),
        ];

        // Act
        let res = super::retry_with_gateways(
            &HttpClient::new(),
            &original_url,
            anyhow::anyhow!("orig err"),
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert
        assert!(res.is_ok());
        let body = res.unwrap().bytes().await.unwrap();
        assert_eq!(body.as_ref(), b"C OK");
    }

    #[tokio::test]
    async fn both_alternatives_fail() {
        // Arrange gateways A(original), B(500), C(502)
        let server_a = MockServer::start().await;
        let server_b = MockServer::start().await;
        let server_c = MockServer::start().await;

        let content_path = "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/fail";
        let original_url = format!("{}/ipfs/{}", server_a.uri(), content_path);

        // B returns 500
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server_b)
            .await;

        // C returns 502
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{}", content_path)))
            .respond_with(ResponseTemplate::new(502))
            .mount(&server_c)
            .await;

        let gateways = vec![
            gw(&server_a.uri()),
            gw(&server_b.uri()),
            gw(&server_c.uri()),
        ];

        // Act
        let res = super::retry_with_gateways(
            &HttpClient::new(),
            &original_url,
            anyhow::anyhow!("orig err"),
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert: error should reflect the last error (502)
        assert!(res.is_err());
        let err = res.err().unwrap().to_string();
        assert!(err.contains("502"));
    }

    #[tokio::test]
    async fn non_ipfs_url_returns_original_error_without_warning() {
        // Test that non-IPFS URLs return the original error without logging IPFS gateway warnings
        let non_ipfs_url =
            "https://mirror.xyz/10/0xceda033195af537e16d203a4d7fbfe1c5f0eb843/render";
        let original_error_msg = "HTTP error: status 429 Too Many Requests";
        let original_error = anyhow::anyhow!(original_error_msg);
        let gateways = vec![gw("https://ipfs.io")];

        // Act
        let res = super::retry_with_gateways(
            &HttpClient::new(),
            non_ipfs_url,
            original_error,
            &gateways,
            &HashMap::new(),
        )
        .await;

        // Assert: should return the original error without trying IPFS gateways
        assert!(res.is_err());
        let err = res.err().unwrap();
        assert_eq!(err.to_string(), original_error_msg);
    }
}

#[cfg(test)]
mod send_request_tests {
    use reqwest::Method;

    use super::HttpClient;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    #[tokio::test]
    async fn rejects_stalled_response() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(3600)),
            )
            .mount(&server)
            .await;
        let url = server.uri();
        let mut request = tokio::spawn(async move {
            HttpClient::new()
                .send_request(Method::GET, &url, None)
                .await
        });
        while server.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }

        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(31)).await;
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), &mut request).await;
        request.abort();

        assert!(result.is_ok());
        assert!(result.unwrap().unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_redirect_to_loopback() {
        let origin = MockServer::start().await;
        let internal = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("internal secret"))
            .mount(&internal)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", internal.uri()))
            .mount(&origin)
            .await;

        for raw_body in [false, true] {
            let result = if raw_body {
                crate::httpclient::HttpClient::new()
                    .fetch_raw_response(&origin.uri())
                    .await
            } else {
                HttpClient::new()
                    .send_request(Method::GET, &origin.uri(), None)
                    .await
            };
            assert!(result.is_err());
        }
        assert_eq!(internal.received_requests().await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn rejects_redirect_to_a_private_hostname() {
        let origin = MockServer::start().await;
        let internal = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("internal secret"))
            .mount(&internal)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", internal.uri().replace("127.0.0.1", "localhost")),
            )
            .mount(&origin)
            .await;

        for raw_body in [false, true] {
            let result = if raw_body {
                crate::httpclient::HttpClient::new()
                    .fetch_raw_response(&origin.uri())
                    .await
            } else {
                HttpClient::new()
                    .send_request(Method::GET, &origin.uri(), None)
                    .await
            };
            assert!(result.is_err());
        }
        assert_eq!(internal.received_requests().await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_fetch_url_without_bearer_token() {
        let mock_server = MockServer::start().await;
        let url = format!("{}/test", mock_server.uri());

        Mock::given(method("GET"))
            .and(path("/test"))
            .and(header("User-Agent", crate::USER_AGENT))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .mount(&mock_server)
            .await;

        let result = HttpClient::new()
            .send_request(Method::GET, &url, None)
            .await;
        assert!(result.is_ok());
        let response = result.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_fetch_url_with_bearer_token() {
        let mock_server = MockServer::start().await;
        let url = format!("{}/protected", mock_server.uri());
        let token = "test-bearer-token-123";
        let auth_header = format!("Bearer {}", token);

        Mock::given(method("GET"))
            .and(path("/protected"))
            .and(header("User-Agent", crate::USER_AGENT))
            .and(header("Authorization", auth_header.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string("Protected OK"))
            .mount(&mock_server)
            .await;

        let result = HttpClient::new()
            .send_request(Method::GET, &url, Some(token.to_string()))
            .await;
        assert!(result.is_ok());
        let response = result.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_fetch_url_with_empty_bearer_token() {
        let mock_server = MockServer::start().await;
        let url = format!("{}/test", mock_server.uri());

        Mock::given(method("GET"))
            .and(path("/test"))
            .and(header("User-Agent", crate::USER_AGENT))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .mount(&mock_server)
            .await;

        // Empty string should not add Authorization header
        let result = HttpClient::new()
            .send_request(Method::GET, &url, Some("".to_string()))
            .await;
        assert!(result.is_ok());
        let response = result.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_fetch_url_network_error() {
        // Use a non-existent URL to test network error handling
        let url = "http://127.0.0.1:9/nonexistent";

        let result = HttpClient::new().send_request(Method::GET, url, None).await;
        assert!(result.is_err());
    }
}
