use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::State as AxumState;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::time::{self, MissedTickBehavior};
use url::{Host, Url};

use super::AppState;
use super::api::ApiProblem;
use super::database::r#trait::DatabaseError;
use super::handlers::{ApiError, ApiJson, ApiPath, problem, validate_id};
use super::model::State;

const PROTOCOL: &str = "nftbk.backup-status.v1";
const TICKET_PREFIX: &str = "ticket.";
const TICKET_DOMAIN: &[u8] = b"nftbk:backup-status-ticket:v1\0";
const TICKET_SECONDS: i64 = 30;
const POLL_INTERVAL: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const HEARTBEAT: Duration = Duration::from_secs(20);
const MAX_SESSION: Duration = Duration::from_secs(300);
const MAX_CONNECTIONS: usize = 32;

pub(super) struct Access {
    origins: HashSet<String>,
    connections: Arc<Semaphore>,
}

impl Access {
    pub(super) fn new(origins: Vec<String>, auth_enabled: bool) -> anyhow::Result<Self> {
        anyhow::ensure!(
            origins.is_empty() || auth_enabled,
            "WebSocket origins require configured API authentication"
        );
        anyhow::ensure!(
            origins.iter().all(|origin| is_exact_origin(origin)),
            "WebSocket origins must be exact HTTPS origins (local development may use HTTP)"
        );
        Ok(Self {
            origins: origins.into_iter().collect(),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    fn check_origin(&self, origin: &str) -> Result<(), ApiError> {
        if self.origins.is_empty() {
            return Err(problem(404, "not_found", "Resource not found"));
        }
        if !self.origins.contains(origin) {
            return Err(problem(
                403,
                "websocket_origin",
                "WebSocket origin is not allowed",
            ));
        }
        Ok(())
    }
}

fn is_exact_origin(origin: &str) -> bool {
    origin.len() <= 256
        && !origin.contains('*')
        && Url::parse(origin).is_ok_and(|url| {
            let loopback = match url.host() {
                Some(Host::Domain("localhost")) => true,
                Some(Host::Ipv4(address)) => address.is_loopback(),
                Some(Host::Ipv6(address)) => address.is_loopback(),
                _ => false,
            };
            (url.scheme() == "https" || (url.scheme() == "http" && loopback))
                && url.origin().ascii_serialization() == origin
        })
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct TicketRequest {
    origin: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(super) struct TicketResponse {
    ticket: String,
    expires_in: i64,
}

#[derive(Deserialize, Serialize)]
struct Ticket {
    backup_id: String,
    owner_id: String,
    origin: String,
    expires_at: i64,
}

fn ticket_mac(key: &[u8; 32], payload: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(TICKET_DOMAIN);
    mac.update(payload);
    mac
}

fn sign_ticket(key: &[u8; 32], ticket: &Ticket) -> serde_json::Result<String> {
    let mut bytes = serde_json::to_vec(ticket)?;
    let signature = ticket_mac(key, &bytes).finalize().into_bytes();
    bytes.extend_from_slice(&signature);
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn verify_ticket(
    key: &[u8; 32],
    encoded: &str,
    expected_backup: &str,
    expected_origin: &str,
    now: i64,
) -> Option<Ticket> {
    if encoded.len() > 1024 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let payload_len = bytes.len().checked_sub(32)?;
    let (payload, signature) = bytes.split_at(payload_len);
    ticket_mac(key, payload).verify_slice(signature).ok()?;
    let ticket: Ticket = serde_json::from_slice(payload).ok()?;
    (ticket.backup_id == expected_backup
        && ticket.origin == expected_origin
        && ticket.expires_at > now)
        .then_some(ticket)
}

fn invalid_ticket() -> ApiError {
    problem(
        401,
        "invalid_websocket_ticket",
        "Invalid or expired WebSocket ticket",
    )
}

fn offered_ticket(headers: &HeaderMap) -> Result<&str, ApiError> {
    let mut protocol = false;
    let mut ticket = None;
    let mut values = headers.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
    let offered = values.next().ok_or_else(invalid_ticket)?;
    if values.next().is_some() {
        return Err(invalid_ticket());
    }
    for entry in offered
        .to_str()
        .map_err(|_| invalid_ticket())?
        .split(',')
        .map(str::trim)
    {
        if entry == PROTOCOL {
            protocol = true;
        }
        if let Some(value) = entry.strip_prefix(TICKET_PREFIX)
            && ticket.replace(value).is_some()
        {
            return Err(invalid_ticket());
        }
    }
    if !protocol {
        return Err(invalid_ticket());
    }
    ticket.ok_or_else(invalid_ticket)
}

#[utoipa::path(post,tag="Backups",path="/v2/backups/{id}/events/ticket",params(("id"=String,Path,description="Backup UUID")),request_body=TicketRequest,responses((status=201,body=TicketResponse),(status=401,body=ApiProblem),(status=403,body=ApiProblem),(status=404,body=ApiProblem)),security(("bearer_auth"=[])))]
pub(super) async fn issue_ticket(
    AxumState(state): AxumState<AppState>,
    Extension(access): Extension<Arc<Access>>,
    Extension(owner_id): Extension<String>,
    ApiPath(backup_id): ApiPath<String>,
    ApiJson(request): ApiJson<TicketRequest>,
) -> Result<Response, ApiError> {
    validate_id(&backup_id)?;
    access.check_origin(&request.origin)?;
    state
        .db
        .backup_status(&owner_id, &backup_id)
        .await?
        .ok_or(DatabaseError::NotFound)?;
    let ticket = sign_ticket(
        &state.download_key,
        &Ticket {
            backup_id,
            owner_id,
            origin: request.origin,
            expires_at: chrono::Utc::now().timestamp() + TICKET_SECONDS,
        },
    )
    .map_err(ApiError::internal)?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(TicketResponse {
            ticket,
            expires_in: TICKET_SECONDS,
        }),
    )
        .into_response())
}

#[utoipa::path(get,tag="Backups",path="/v2/backups/{id}/events",params(("id"=String,Path,description="Backup UUID")),responses((status=101,description="Backup status WebSocket upgrade"),(status=401,body=ApiProblem),(status=403,body=ApiProblem),(status=404,body=ApiProblem),(status=503,body=ApiProblem)))]
pub(super) async fn backup_events(
    AxumState(state): AxumState<AppState>,
    Extension(access): Extension<Arc<Access>>,
    ApiPath(backup_id): ApiPath<String>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    validate_id(&backup_id)?;
    let origin = headers
        .get(header::ORIGIN)
        .filter(|_| headers.get_all(header::ORIGIN).iter().count() == 1)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    access.check_origin(origin)?;
    let ticket = verify_ticket(
        &state.download_key,
        offered_ticket(&headers)?,
        &backup_id,
        origin,
        chrono::Utc::now().timestamp(),
    )
    .ok_or_else(invalid_ticket)?;
    let permit = access
        .connections
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            problem(
                503,
                "websocket_capacity",
                "WebSocket capacity reached; retry later",
            )
        })?;
    // Only the public protocol is selected, never the one carrying the ticket.
    let first = time::timeout(IO_TIMEOUT, read_status(&state, &ticket))
        .await
        .map_err(|_| {
            problem(
                503,
                "websocket_unavailable",
                "WebSocket status is unavailable",
            )
        })??
        .ok_or(DatabaseError::NotFound)?;
    Ok(upgrade
        .protocols([PROTOCOL])
        .read_buffer_size(1024)
        .max_message_size(1024)
        .max_frame_size(1024)
        .write_buffer_size(1024)
        .max_write_buffer_size(4096)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            stream_status(socket, state, ticket, first).await;
        }))
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct Status {
    state: State,
    nft_count: u32,
    captured_count: u32,
    failed_count: u32,
    #[serde(default, skip_serializing)]
    archives: Vec<OutputState>,
    #[serde(default, skip_serializing)]
    pin_sets: Vec<OutputState>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct OutputState {
    id: String,
    state: State,
    /// Reported for archives only. Part of the revision so that clients
    /// refresh while an archive is being built.
    #[serde(default)]
    progress_percent: u8,
}

#[derive(Serialize)]
struct StatusEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    backup_id: &'a str,
    #[serde(flatten)]
    status: &'a Status,
    outputs_revision: String,
}

async fn read_status(state: &AppState, ticket: &Ticket) -> Result<Option<Status>, ApiError> {
    state
        .db
        .backup_status(&ticket.owner_id, &ticket.backup_id)
        .await?
        .map(serde_json::from_value)
        .transpose()
        .map_err(ApiError::internal)
}

async fn send(socket: &mut WebSocket, message: Message) -> bool {
    matches!(
        time::timeout(IO_TIMEOUT, socket.send(message)).await,
        Ok(Ok(()))
    )
}

async fn send_status(socket: &mut WebSocket, backup_id: &str, status: &Status) -> bool {
    let outputs = serde_json::to_vec(&(&status.archives, &status.pin_sets))
        .expect("Output state serialization");
    let text = serde_json::to_string(&StatusEvent {
        event_type: "backup.status",
        backup_id,
        status,
        outputs_revision: format!("{:x}", Sha256::digest(outputs)),
    })
    .expect("Backup status serialization");
    send(socket, Message::Text(text.into())).await
}

async fn stream_status(mut socket: WebSocket, state: AppState, ticket: Ticket, mut last: Status) {
    if !send_status(&mut socket, &ticket.backup_id, &last).await {
        return;
    }
    let start = time::Instant::now();
    let mut polling = time::interval_at(start + POLL_INTERVAL, POLL_INTERVAL);
    let mut heartbeat = time::interval_at(start + HEARTBEAT, HEARTBEAT);
    let mut awaiting_pong = false;
    polling.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let (code, reason) = loop {
        tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Pong(_))) => awaiting_pong = false,
                Some(Ok(Message::Ping(_))) => {}
                Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                    break (close_code::POLICY, "Backup status is read-only");
                }
                _ => return,
            },
            _ = time::sleep_until(start + MAX_SESSION) => break (close_code::NORMAL, "Session ended"),
            _ = heartbeat.tick() => {
                if awaiting_pong {
                    return;
                }
                if !send(&mut socket, Message::Ping(axum::body::Bytes::new())).await {
                    return;
                }
                awaiting_pong = true;
            }
            _ = polling.tick() => {
                if state.shutdown_flag.load(Ordering::Relaxed) {
                    break (close_code::AWAY, "Server shutting down");
                }
                match time::timeout(IO_TIMEOUT, read_status(&state, &ticket)).await {
                    Ok(Ok(Some(next))) => {
                        if next != last {
                            if !send_status(&mut socket, &ticket.backup_id, &next).await {
                                return;
                            }
                            last = next;
                        }
                    }
                    Ok(Ok(None)) => break (close_code::NORMAL, "Backup unavailable"),
                    _ => break (close_code::ERROR, "Backup status unavailable"),
                }
            }
        }
    };
    send(
        &mut socket,
        Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })),
    )
    .await;
}

#[cfg(test)]
mod verify_ticket_tests {
    use super::*;

    #[test]
    fn binds_ticket_to_backup_origin_owner_and_expiration() {
        let key = [7u8; 32];
        let owner = "11111111-1111-4111-8111-111111111111";
        let backup = "22222222-2222-4222-8222-222222222222";
        let origin = "https://app.example";
        let signed = sign_ticket(
            &key,
            &Ticket {
                owner_id: owner.into(),
                backup_id: backup.into(),
                origin: origin.into(),
                expires_at: 130,
            },
        )
        .unwrap();
        assert_eq!(
            verify_ticket(&key, &signed, backup, origin, 129)
                .unwrap()
                .owner_id,
            owner
        );
        assert!(verify_ticket(&key, &signed, owner, origin, 129).is_none());
        assert!(verify_ticket(&key, &signed, backup, "https://other.example", 129).is_none());
        assert!(verify_ticket(&key, &signed, backup, origin, 130).is_none());

        let mut bytes = URL_SAFE_NO_PAD.decode(&signed).unwrap();
        let owner_start = bytes
            .windows(owner.len())
            .position(|slice| slice == owner.as_bytes())
            .unwrap();
        bytes[owner_start] = b'3';
        let modified = URL_SAFE_NO_PAD.encode(bytes);
        assert!(verify_ticket(&key, &modified, backup, origin, 129).is_none());
    }

    #[test]
    fn rejects_a_correctly_signed_ticket_longer_than_the_limit() {
        let key = [7u8; 32];
        let sign = |origin: &str| {
            sign_ticket(
                &key,
                &Ticket {
                    owner_id: String::new(),
                    backup_id: String::new(),
                    origin: origin.into(),
                    expires_at: 130,
                },
            )
            .unwrap()
        };
        let longest = "a".repeat(677);
        assert_eq!(sign(&longest).len(), 1024);
        assert!(verify_ticket(&key, &sign(&longest), "", &longest, 129).is_some());
        let longer = "a".repeat(678);
        assert!(verify_ticket(&key, &sign(&longer), "", &longer, 129).is_none());
    }
}

#[cfg(test)]
mod new_tests {
    use super::*;

    #[test]
    fn requires_authenticated_api_and_an_exact_origin_without_wildcards() {
        assert!(
            Access::new(vec![], false)
                .unwrap()
                .check_origin("https://app.example")
                .is_err()
        );
        assert!(Access::new(vec!["https://app.example".into()], false).is_err());
        for invalid in [
            "*",
            "https://*.app.example",
            "https://app.example/",
            "https://app.example/path",
            "https://app.example?foo=bar",
            "https://user@app.example",
            "https://APP.example",
            "http://app.example",
            "null",
        ] {
            assert!(
                Access::new(vec![invalid.into()], true).is_err(),
                "{invalid}"
            );
        }
        let configured = Access::new(
            vec!["https://app.example".into(), "http://localhost:3000".into()],
            true,
        )
        .unwrap();
        assert!(configured.check_origin("https://app.example").is_ok());
        assert!(configured.check_origin("https://app.example.bad").is_err());
        assert!(configured.check_origin("http://localhost:3000").is_ok());
    }
}

#[cfg(test)]
mod is_exact_origin_tests {
    use super::*;

    #[test]
    fn accepts_the_longest_origin_and_rejects_the_next_length() {
        let longest = format!("https://{}.example", "a".repeat(240));
        assert_eq!(longest.len(), 256);
        assert!(is_exact_origin(&longest));
        assert!(!is_exact_origin(&format!(
            "https://{}.example",
            "a".repeat(241)
        )));
        for loopback in ["http://localhost:3000", "http://127.0.0.1", "http://[::1]"] {
            assert!(is_exact_origin(loopback), "{loopback}");
        }
    }
}

#[cfg(test)]
mod offered_ticket_tests {
    use super::*;

    fn offer(values: &[&str]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::SEC_WEBSOCKET_PROTOCOL, value.parse().unwrap());
        }
        offered_ticket(&headers).ok().map(str::to_owned)
    }

    #[test]
    fn requires_the_public_protocol_and_exactly_one_ticket_in_one_header() {
        assert_eq!(
            offer(&["nftbk.backup-status.v1, ticket.abc"]).as_deref(),
            Some("abc")
        );
        assert_eq!(
            offer(&["ticket.abc,nftbk.backup-status.v1"]).as_deref(),
            Some("abc")
        );
        for rejected in [
            &[][..],
            &["nftbk.backup-status.v1"],
            &["ticket.abc"],
            &["nftbk.backup-status.v2, ticket.abc"],
            &["nftbk.backup-status.v1, ticket.abc, ticket.def"],
            &["nftbk.backup-status.v1", "ticket.abc"],
        ] {
            assert_eq!(offer(rejected), None, "{rejected:?}");
        }
    }
}

#[cfg(test)]
mod backup_events_tests {
    use std::net::SocketAddr;

    use futures_util::{SinkExt, StreamExt};
    use serde_json::{Value, json};
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::protocol::Message as ClientMessage;

    use super::*;
    use crate::server::database::mock::{MockDatabase, OWNER, state};
    use crate::server::router::build_router_with_websocket_origins;

    pub(super) const ORIGIN: &str = "https://app.example";
    pub(super) const BACKUP: &str = "22222222-2222-4222-8222-222222222222";
    pub(super) const KEY: [u8; 32] = [7u8; 32];

    pub(super) async fn serve(document: Option<Value>, origins: &[&str]) -> SocketAddr {
        let directory = tempfile::tempdir().unwrap();
        let mut state = state(
            Arc::new(MockDatabase {
                document,
                ..Default::default()
            }),
            directory.path(),
        );
        state.auth_token = Some("secret".into());
        let app = build_router_with_websocket_origins(
            state,
            origins.iter().map(|origin| origin.to_string()).collect(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        address
    }

    pub(super) fn queued() -> Option<Value> {
        Some(json!({"state":"queued","nft_count":2,"captured_count":1,"failed_count":0}))
    }

    fn ticket(backup_id: &str, origin: &str, expires_in: i64) -> String {
        sign_ticket(
            &KEY,
            &Ticket {
                backup_id: backup_id.into(),
                owner_id: OWNER.into(),
                origin: origin.into(),
                expires_at: chrono::Utc::now().timestamp() + expires_in,
            },
        )
        .unwrap()
    }

    async fn upgrade(
        address: SocketAddr,
        origin: Option<&str>,
        protocols: &str,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        StatusCode,
    > {
        let mut request = format!("ws://{address}/v2/backups/{BACKUP}/events")
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        if let Some(origin) = origin {
            headers.insert(header::ORIGIN, origin.parse().unwrap());
        }
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, protocols.parse().unwrap());
        match tokio_tungstenite::connect_async(request).await {
            Ok((socket, response)) => {
                assert_eq!(response.headers()[header::SEC_WEBSOCKET_PROTOCOL], PROTOCOL);
                Ok(socket)
            }
            Err(WsError::Http(response)) => Err(response.status()),
            Err(error) => panic!("Unexpected handshake failure: {error}"),
        }
    }

    fn offer(ticket: &str) -> String {
        format!("{PROTOCOL}, {TICKET_PREFIX}{ticket}")
    }

    #[tokio::test]
    async fn rejects_the_upgrade_before_opening_a_socket() {
        let enabled = serve(queued(), &[ORIGIN, "https://other.example"]).await;
        let valid = offer(&ticket(BACKUP, ORIGIN, TICKET_SECONDS));
        for (address, origin, protocols, status) in [
            (enabled, None, valid.clone(), 403),
            (enabled, Some("https://evil.example"), valid.clone(), 403),
            (enabled, Some("https://other.example"), valid.clone(), 401),
            (enabled, Some(ORIGIN), PROTOCOL.to_string(), 401),
            (enabled, Some(ORIGIN), offer("AAAA"), 401),
            (
                enabled,
                Some(ORIGIN),
                offer(&ticket(BACKUP, ORIGIN, 0)),
                401,
            ),
            (
                enabled,
                Some(ORIGIN),
                offer(&ticket(OWNER, ORIGIN, TICKET_SECONDS)),
                401,
            ),
            (serve(queued(), &[]).await, Some(ORIGIN), valid.clone(), 404),
            (
                serve(None, &[ORIGIN]).await,
                Some(ORIGIN),
                valid.clone(),
                404,
            ),
        ] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(
                upgrade(address, origin, &protocols).await.err(),
                Some(status),
                "{origin:?} {protocols}"
            );
        }
    }

    #[tokio::test]
    async fn sends_the_snapshot_without_output_details_and_closes_on_client_data() {
        let address = serve(
            Some(json!({
                "state":"ready","nft_count":2,"captured_count":1,"failed_count":1,
                "archives":[{"id":"a","state":"running","sha256":"secret"}],
                "pin_sets":[]
            })),
            &[ORIGIN],
        )
        .await;
        let protocols = offer(&ticket(BACKUP, ORIGIN, TICKET_SECONDS));
        let mut socket = upgrade(address, Some(ORIGIN), &protocols).await.unwrap();
        let frame = socket.next().await.unwrap().unwrap();
        let mut snapshot: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
        let revision = snapshot
            .as_object_mut()
            .unwrap()
            .remove("outputs_revision")
            .unwrap();
        assert_eq!(revision.as_str().unwrap().len(), 64);
        assert_eq!(
            snapshot,
            json!({
                "type":"backup.status","backup_id":BACKUP,"state":"ready",
                "nft_count":2,"captured_count":1,"failed_count":1
            })
        );

        socket.send(ClientMessage::text("subscribe")).await.unwrap();
        let ClientMessage::Close(Some(close)) = socket.next().await.unwrap().unwrap() else {
            panic!("Expected a close frame")
        };
        assert_eq!(u16::from(close.code), close_code::POLICY);
    }

    #[tokio::test]
    async fn admits_connections_up_to_the_limit_and_frees_capacity_on_close() {
        let address = serve(queued(), &[ORIGIN]).await;
        let protocols = offer(&ticket(BACKUP, ORIGIN, TICKET_SECONDS));
        let mut sockets = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            sockets.push(upgrade(address, Some(ORIGIN), &protocols).await.unwrap());
        }
        assert_eq!(
            upgrade(address, Some(ORIGIN), &protocols).await.err(),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );

        let mut closed = sockets.pop().unwrap();
        closed.close(None).await.unwrap();
        while closed.next().await.is_some() {}
        let mut admitted = None;
        for _ in 0..50 {
            match upgrade(address, Some(ORIGIN), &protocols).await {
                Ok(socket) => {
                    admitted = Some(socket);
                    break;
                }
                Err(status) => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(admitted.is_some());
    }
}

#[cfg(test)]
mod issue_ticket_tests {
    use std::net::SocketAddr;

    use serde_json::{Value, json};

    use super::backup_events_tests::{BACKUP, KEY, ORIGIN, queued, serve};
    use super::*;
    use crate::server::database::mock::OWNER;

    #[tokio::test]
    async fn issues_a_ticket_only_for_an_allowed_origin_and_an_existing_backup() {
        let client = reqwest::Client::new();
        let post = |address: SocketAddr, token: &'static str, body: Value| {
            client
                .post(format!(
                    "http://{address}/v2/backups/{BACKUP}/events/ticket"
                ))
                .bearer_auth(token)
                .json(&body)
                .send()
        };
        let enabled = serve(queued(), &[ORIGIN]).await;
        for (address, token, body, status) in [
            (enabled, "wrong", json!({"origin":ORIGIN}), 401),
            (
                enabled,
                "secret",
                json!({"origin":"https://other.example"}),
                403,
            ),
            (
                enabled,
                "secret",
                json!({"origin":ORIGIN,"backup_id":BACKUP}),
                422,
            ),
            (enabled, "secret", json!({"origin":"a".repeat(1024)}), 413),
            (
                serve(queued(), &[]).await,
                "secret",
                json!({"origin":ORIGIN}),
                404,
            ),
            (
                serve(None, &[ORIGIN]).await,
                "secret",
                json!({"origin":ORIGIN}),
                404,
            ),
        ] {
            let response = post(address, token, body.clone()).await.unwrap();
            assert_eq!(response.status().as_u16(), status, "{body}");
        }

        let response = post(enabled, "secret", json!({"origin":ORIGIN}))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let issued: Value = response.json().await.unwrap();
        assert_eq!(issued["expires_in"], TICKET_SECONDS);
        let granted = verify_ticket(
            &KEY,
            issued["ticket"].as_str().unwrap(),
            BACKUP,
            ORIGIN,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        assert_eq!(granted.owner_id, OWNER);
    }
}
