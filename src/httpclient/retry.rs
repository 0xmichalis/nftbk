use rand::{Rng, thread_rng};
use std::time::Duration;
use tokio::time::sleep;
use tracing::warn;

use crate::errors::endpoint_host;

fn calculate_retry_delay(attempt: u32) -> Duration {
    let base_delay = 2u64.saturating_pow(attempt).min(30);
    let jitter: u64 = thread_rng().gen_range(0..500);
    Duration::from_secs(base_delay) + Duration::from_millis(jitter)
}

pub(crate) async fn retry_operation<T>(
    operation: impl Fn() -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = (anyhow::Result<T>, Option<reqwest::StatusCode>)>
                + Send,
        >,
    >,
    max_retries: u32,
    should_retry: impl Fn(&anyhow::Error, Option<reqwest::StatusCode>) -> bool,
    context: &str,
) -> (anyhow::Result<T>, Option<reqwest::StatusCode>) {
    let mut attempt = 0;
    loop {
        let (result, status) = operation().await;
        if result.is_ok() {
            return (result, status);
        }

        let error = result.as_ref().err().unwrap();
        if !should_retry(error, status) {
            return (result, status);
        }

        if attempt >= max_retries {
            return (result, status);
        }
        attempt += 1;
        let delay = calculate_retry_delay(attempt);
        warn!(
            "Retriable error for {}, retrying in {:?} (attempt {}/{})",
            endpoint_host(context),
            delay,
            attempt,
            max_retries
        );
        sleep(delay).await;
    }
}

pub(crate) fn should_retry(error: &anyhow::Error, status: Option<reqwest::StatusCode>) -> bool {
    const RETRIABLE_ERRORS: [&str; 2] = [
        "end of file before message length reached",
        "tcp connect error",
    ];

    let is_streaming_error = error.chain().any(|cause| {
        // std::io::Error::source skips its inner error, so inspect it directly.
        let cause = cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map_or(cause, |inner| inner);
        if let Some(error) = cause.downcast_ref::<reqwest::Error>() {
            return error.is_timeout()
                || error.is_connect()
                || error.is_body()
                || error.is_decode();
        }

        let message = cause.to_string();
        RETRIABLE_ERRORS
            .iter()
            .any(|substr| message.contains(substr))
    });

    let is_http_error = if let Some(status_code) = status {
        status_code.is_server_error() || status_code.as_u16() == 429
    } else {
        false
    };

    is_streaming_error || is_http_error
}

#[cfg(test)]
mod should_retry_tests {
    use super::*;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn retries_request_timeout_under_context() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&server)
            .await;
        let error = reqwest::Client::builder()
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap()
            .get(server.uri())
            .send()
            .await
            .unwrap_err();
        assert!(error.is_timeout());

        let error = anyhow::Error::new(error.without_url()).context("Fetching metadata failed");
        assert!(should_retry(&error, None));
    }

    #[tokio::test]
    async fn retries_http_body_error_wrapped_in_io_error() {
        let chunks = futures_util::stream::iter([Err::<Vec<u8>, _>(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "simulated disconnect",
        ))]);
        let response: reqwest::Response =
            axum::http::Response::new(reqwest::Body::wrap_stream(chunks)).into();
        let error = response.bytes().await.unwrap_err();
        assert!(error.is_body() || error.is_decode());

        let error = anyhow::Error::new(std::io::Error::other(error.without_url()))
            .context("Failed to stream content to file video.mp4");
        assert!(should_retry(&error, Some(reqwest::StatusCode::OK)));
    }

    #[test]
    fn retries_legacy_transport_errors_under_context() {
        let error = anyhow::anyhow!("end of file before message length reached")
            .context("Failed to stream content to file video.mp4");
        assert!(should_retry(&error, Some(reqwest::StatusCode::OK)));
    }
}

#[cfg(test)]
mod calculate_retry_delay_tests {
    use super::*;

    #[test]
    fn test_calculate_retry_delay_monotonic() {
        let d1 = calculate_retry_delay(1);
        let d2 = calculate_retry_delay(2);
        let d3 = calculate_retry_delay(3);
        assert!(d2 > d1);
        assert!(d3 > d2);
    }

    #[test]
    fn calculate_retry_delay_keeps_large_attempts_at_the_cap() {
        for attempt in [5, 6, 63, 64, u32::MAX] {
            let delay = calculate_retry_delay(attempt);
            assert!((Duration::from_secs(30)..Duration::from_millis(30_500)).contains(&delay));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_retry_logic() {
        assert!(should_retry(
            &anyhow::anyhow!("test"),
            Some(reqwest::StatusCode::from_u16(500).unwrap())
        ));
        assert!(should_retry(
            &anyhow::anyhow!("test"),
            Some(reqwest::StatusCode::from_u16(429).unwrap())
        ));
        assert!(!should_retry(
            &anyhow::anyhow!("test"),
            Some(reqwest::StatusCode::from_u16(404).unwrap())
        ));

        assert!(should_retry(
            &anyhow::anyhow!("end of file before message length reached"),
            None
        ));
        assert!(should_retry(&anyhow::anyhow!("tcp connect error"), None));
        assert!(!should_retry(&anyhow::anyhow!("some other error"), None));
    }

    mod retry_operation_tests {
        use super::*;
        use std::sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        };
        use tokio::task::yield_now;
        use tokio::time::{Duration as TokioDuration, advance};

        async fn advance_n(n: usize) {
            for _ in 0..n {
                advance(TokioDuration::from_secs(60)).await;
                yield_now().await;
            }
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn success_on_first_try() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let fut = retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        op_attempts.fetch_add(1, Ordering::SeqCst);
                        (Ok::<_, anyhow::Error>(42u32), None)
                    })
                },
                3,
                should_retry,
                "ctx",
            );

            let (res, _status) = fut.await;
            let res = res.unwrap();
            assert_eq!(res, 42);
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn non_retriable_error_returns_immediately() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let fut = retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        op_attempts.fetch_add(1, Ordering::SeqCst);
                        (
                            Err::<u32, anyhow::Error>(anyhow::anyhow!("bad request")),
                            Some(reqwest::StatusCode::BAD_REQUEST),
                        )
                    })
                },
                5,
                should_retry,
                "ctx",
            );

            let (result, _status) = fut.await;
            let err = result.expect_err("should error");
            assert!(format!("{err}").contains("bad request"));
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn retries_until_max_and_fails() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let handle = tokio::spawn(retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        op_attempts.fetch_add(1, Ordering::SeqCst);
                        (
                            Err::<u8, anyhow::Error>(anyhow::anyhow!("server error")),
                            Some(reqwest::StatusCode::INTERNAL_SERVER_ERROR),
                        )
                    })
                },
                2,
                should_retry,
                "ctx",
            ));

            // Two sleeps expected before giving up (max_retries = 2)
            advance_n(2).await;
            let res = handle.await.unwrap();
            let (result, _status) = res;
            assert!(result.is_err());
            assert_eq!(attempts.load(Ordering::SeqCst), 3);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn eventual_success_after_retries() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let fail_times = 2u32;
            let handle = tokio::spawn(retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        let n = op_attempts.fetch_add(1, Ordering::SeqCst);
                        if n < fail_times {
                            (
                                Err::<String, anyhow::Error>(anyhow::anyhow!("temporary")),
                                Some(reqwest::StatusCode::INTERNAL_SERVER_ERROR),
                            )
                        } else {
                            (Ok::<_, anyhow::Error>("ok".to_string()), None)
                        }
                    })
                },
                5,
                should_retry,
                "ctx",
            ));

            // Expect two sleeps before success
            advance_n(2).await;
            let (result, _status) = handle.await.unwrap();
            let res = result.unwrap();
            assert_eq!(res, "ok");
            assert_eq!(attempts.load(Ordering::SeqCst), 3);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn http_429_is_retriable() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let handle = tokio::spawn(retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        let n = op_attempts.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            (
                                Err::<i32, anyhow::Error>(anyhow::anyhow!("rate limited")),
                                Some(reqwest::StatusCode::TOO_MANY_REQUESTS),
                            )
                        } else {
                            (Ok::<_, anyhow::Error>(7i32), None)
                        }
                    })
                },
                3,
                should_retry,
                "ctx",
            ));

            advance_n(1).await;
            let (result, _status) = handle.await.unwrap();
            let res = result.unwrap();
            assert_eq!(res, 7);
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn streaming_error_is_retriable() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let handle = tokio::spawn(retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        let n = op_attempts.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            (
                                Err::<String, anyhow::Error>(anyhow::anyhow!("tcp connect error")),
                                None,
                            )
                        } else {
                            (Ok::<_, anyhow::Error>("done".to_string()), None)
                        }
                    })
                },
                3,
                should_retry,
                "ctx",
            ));

            advance_n(1).await;
            let (result, _status) = handle.await.unwrap();
            let res = result.unwrap();
            assert_eq!(res, "done");
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn preserves_status_code_on_success() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let fut = retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        op_attempts.fetch_add(1, Ordering::SeqCst);
                        (Ok::<_, anyhow::Error>(42u32), Some(reqwest::StatusCode::OK))
                    })
                },
                3,
                should_retry,
                "ctx",
            );

            let (result, status) = fut.await;
            let res = result.unwrap();
            assert_eq!(res, 42);
            assert_eq!(status, Some(reqwest::StatusCode::OK));
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn preserves_status_code_on_error() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let fut = retry_operation(
                move || {
                    let op_attempts = op_attempts.clone();
                    Box::pin(async move {
                        op_attempts.fetch_add(1, Ordering::SeqCst);
                        (
                            Err::<u32, anyhow::Error>(anyhow::anyhow!("bad request")),
                            Some(reqwest::StatusCode::BAD_REQUEST),
                        )
                    })
                },
                3,
                should_retry,
                "ctx",
            );

            let (result, status) = fut.await;
            let err = result.expect_err("should error");
            assert!(format!("{err}").contains("bad request"));
            assert_eq!(status, Some(reqwest::StatusCode::BAD_REQUEST));
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        }

        #[tokio::test(start_paused = true, flavor = "current_thread")]
        async fn preserves_status_code_after_retries_exhausted() {
            let attempts = Arc::new(AtomicU32::new(0));
            let op_attempts = attempts.clone();
            let handle = tokio::spawn(async move {
                retry_operation(
                    move || {
                        let op_attempts = op_attempts.clone();
                        Box::pin(async move {
                            op_attempts.fetch_add(1, Ordering::SeqCst);
                            (
                                Err::<u32, anyhow::Error>(anyhow::anyhow!("server error")),
                                Some(reqwest::StatusCode::INTERNAL_SERVER_ERROR),
                            )
                        })
                    },
                    2, // Max 2 retries
                    should_retry,
                    "ctx",
                )
                .await
            });

            // Two sleeps expected before giving up (max_retries = 2)
            advance_n(2).await;
            let (result, status) = handle.await.unwrap();
            let err = result.expect_err("should error");
            assert!(format!("{err}").contains("server error"));
            assert_eq!(status, Some(reqwest::StatusCode::INTERNAL_SERVER_ERROR));
            assert_eq!(attempts.load(Ordering::SeqCst), 3);
        }
    }
}
