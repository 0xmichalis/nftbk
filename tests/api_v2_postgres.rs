//! Explicitly opt-in PostgreSQL integration tests. Unit tests mock Database.
use std::assert_matches;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use alloy_sol_types::SolValue;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use base64::Engine;
use serde_json::{Value, json};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use nftbk::ChainConfig;
use nftbk::model::*;
use nftbk::server::database::Db;
use nftbk::server::database::r#trait::{Create, Creation, Database, DatabaseError, Progress};
use nftbk::server::router::build_router;
use nftbk::server::storage::BlobStore;
use nftbk::server::{AppState, workers};

struct TestDatabase {
    admin: PgPool,
    name: String,
    db: Db,
}
impl TestDatabase {
    async fn new(legacy: bool) -> Self {
        let url = std::env::var("NFTBK_INTEGRATION_DATABASE_URL")
            .expect("Set NFTBK_INTEGRATION_DATABASE_URL to the isolated validation database");
        let options: PgConnectOptions = url.parse().unwrap();
        assert_eq!(
            options.get_database(),
            Some("nftbk_v2"),
            "Integration tests require the dedicated nftbk_v2 database"
        );
        let admin = PgPool::connect_with(options.clone()).await.unwrap();
        let name = format!("nftbk_v2_test_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin)
            .await
            .unwrap();
        if legacy {
            let mut connection = PgConnection::connect_with(&options.clone().database(&name))
                .await
                .unwrap();
            sqlx::raw_sql(include_str!("../migrations/001_initial_schema.sql"))
                .execute(&mut connection)
                .await
                .unwrap();
            sqlx::raw_sql("INSERT INTO backup_tasks(task_id,requestor,nft_count,storage_mode) VALUES('legacy-task','alice',2,'full'); INSERT INTO archive_requests(task_id,archive_format,status) VALUES('legacy-task','zip','done'); INSERT INTO backup_tasks(task_id,requestor,nft_count,storage_mode) VALUES('legacy-pending','alice',0,'archive'); INSERT INTO archive_requests(task_id,archive_format,status) VALUES('legacy-pending','zip','in_progress'); INSERT INTO pin_requests(task_id,status) VALUES('legacy-task','done'); INSERT INTO tokens(task_id,chain,contract_address,token_id) VALUES('legacy-task','ethereum','0x00000000000000000000000000000000000000AB','1'),('legacy-task','tezos','KT1DmEFfeqEC3nEx6bpWKqjNY8FF8RFrR3Gc','2'); INSERT INTO pins(token_id,task_id,provider_type,provider_url,cid,request_id,pin_status) VALUES(1,'legacy-task','pinata','https://provider.example','QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG','remote-1','pinned');").execute(&mut connection).await.unwrap();
        }
        let pool = PgPool::connect_with(options.database(&name)).await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        Self {
            admin,
            name,
            db: Db::from_pool(pool).configure(1024, 0),
        }
    }
    async fn close(self) {
        self.db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .execute(&self.admin)
            .await
            .unwrap();
        self.admin.close().await;
    }
}
fn nft() -> Nft {
    Nft {
        chain_id: "eip155:1".into(),
        contract_address: "0x00000000000000000000000000000000000000ab".into(),
        token_id: "42".into(),
    }
}
fn specification() -> Specification {
    Specification {
        nfts: vec![nft()],
        outputs: vec![OutputRequest::Archive {
            format: ArchiveFormat::Zip,
            retention_days: Some(3),
        }],
    }
}
fn state(db: &Db, base: &std::path::Path, rpc: &str) -> AppState {
    AppState {
        db: Arc::new(db.clone()),
        chain_config: Arc::new(ChainConfig(std::collections::HashMap::from([(
            "eip155:1".into(),
            rpc.into(),
        )]))),
        storage: BlobStore::new(base),
        providers: Arc::new(ProviderMap::new()),
        jwt_credentials: Arc::new(vec![]),
        auth_token: None,
        download_key: Arc::new([7u8; 32]),
        shutdown_flag: Arc::new(AtomicBool::new(false)),
        x402_config: None,
        retention_days: 3,
        max_content_request_retries: 0,
        unsafe_skip_checksum_check: false,
        pricing_version: "test".into(),
    }
}
async fn request(
    app: &axum::Router,
    method: Method,
    path: &str,
    body: Value,
    key: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 32 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn migrates_legacy_records_without_losing_locations_or_ipfs_coverage() {
    let database = TestDatabase::new(true).await;
    let owner = database
        .db
        .owner(&Principal {
            issuer: "legacy".into(),
            subject: "alice".into(),
        })
        .await
        .unwrap();
    let page = database
        .db
        .list(Resource::Backup, &owner, &Default::default())
        .await
        .unwrap();
    assert_eq!(page.data.len(), 2);
    let documents = page
        .data
        .into_iter()
        .map(|value| serde_json::from_value::<Backup>(value).unwrap())
        .collect::<Vec<_>>();
    let backup = documents
        .iter()
        .find(|backup| backup.nft_count == 2)
        .unwrap();
    let pending = documents
        .iter()
        .find(|backup| backup.nft_count == 0)
        .unwrap();
    assert_eq!(pending.archives[0].state, State::Failed);
    assert_eq!(
        pending.archives[0].error.as_ref().unwrap().code,
        "legacy_archive_unavailable"
    );
    assert!(!pending.archives[0].error.as_ref().unwrap().retryable);
    assert_matches!(
        database
            .db
            .retry(&owner, pending.archives[0].operation_id.as_deref().unwrap())
            .await,
        Err(DatabaseError::Conflict(_))
    );
    assert_ne!(backup.id, "legacy-task");
    assert_eq!(backup.provenance, "legacy");
    assert_eq!(backup.nft_count, 2);
    assert_eq!(backup.failed_file_count, 0);
    assert_eq!(
        database
            .db
            .archive_storage(&owner, &backup.archives[0].id)
            .await
            .unwrap(),
        "nftbk-legacy-task.zip"
    );
    assert_eq!(backup.archives[0].progress_percent, 100);
    assert_eq!(backup.pin_sets[0].eligible_nft_count, 1);
    assert_eq!(backup.pin_sets[0].protected_nft_count, 1);
    assert_eq!(backup.pin_sets[0].skipped_nft_count, 1);
    let items = database
        .db
        .list(
            Resource::Item,
            &owner,
            &nftbk::server::database::r#trait::Page {
                backup_id: Some(backup.id.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let chains: std::collections::BTreeSet<&str> = items
        .data
        .iter()
        .map(|i| i["chain_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        chains,
        std::collections::BTreeSet::from(["eip155:1", "tezos:NetXdQprcVkpaWU"])
    );
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn captures_original_metadata_and_runs_independent_archive_and_download_lifecycles() {
    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    let original = "{\n  \"name\": \"Raw metadata\", \"unmodeled\": {\"preserve\": true},\n \"image\": \"data:image/png;base64,iVBORw0KGgo=\"\n}".to_string();
    let uri = format!(
        "data:application/json;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(original.as_bytes())
    );
    let encoded = format!("0x{}", hex::encode(uri.abi_encode()));
    Mock::given(method("POST"))
        .and(path("/rpc"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc":"2.0","id":0,"result":encoded})),
        )
        .mount(&server)
        .await;
    let state = state(
        &database.db,
        directory.path(),
        &format!("{}/rpc", server.uri()),
    );
    let app = build_router(state.clone());
    let payload = json!({"nfts":[nft()],"outputs":[{"type":"archive","format":"zip"}]});
    let (status, headers, body) = request(
        &app,
        Method::POST,
        "/v2/backups",
        payload.clone(),
        Some("request-1"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: Backup = serde_json::from_slice(&body).unwrap();
    assert_eq!(headers["location"], format!("/v2/backups/{}", created.id));
    let (_, _, replay) = request(
        &app,
        Method::POST,
        "/v2/backups",
        payload.clone(),
        Some("request-1"),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Backup>(&replay).unwrap().id,
        created.id
    );
    let mut changed = payload.clone();
    changed["outputs"][0]["format"] = json!("tar.gz");
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/v2/backups",
            changed,
            Some("request-1")
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let capture = database.db.claim().await.unwrap().unwrap();
    assert_eq!(capture.operation.kind, "capture");
    workers::execute(&state, &capture).await.unwrap();
    let archive = database.db.claim().await.unwrap().unwrap();
    assert_eq!(archive.operation.kind, "archive");
    workers::execute(&state, &archive).await.unwrap();
    let (status, _, body) = request(
        &app,
        Method::GET,
        &format!("/v2/backups/{}", created.id),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let captured: Backup = serde_json::from_slice(&body).unwrap();
    assert_eq!(captured.state, State::Ready);
    assert_eq!(captured.archives[0].state, State::Ready);
    assert_eq!(captured.archives[0].progress_percent, 100);
    let manifest: Manifest = serde_json::from_slice(
        &state
            .storage
            .read(captured.manifest_sha256.as_ref().unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    let raw = state
        .storage
        .read(manifest.items[0].metadata_sha256.as_ref().unwrap())
        .await
        .unwrap();
    assert_eq!(raw, original.as_bytes());
    let archive_id = &captured.archives[0].id;
    let (status, _, body) = request(
        &app,
        Method::POST,
        &format!("/v2/archives/{archive_id}/download-links"),
        json!({}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let link: Value = serde_json::from_slice(&body).unwrap();
    let url = link["url"].as_str().unwrap();
    let response = app
        .clone()
        .oneshot(Request::builder().uri(url).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let archive_bytes = to_bytes(response.into_body(), 32 * 1024 * 1024)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(url)
                .header("Range", "bytes=5-12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        to_bytes(response.into_body(), 100).await.unwrap().as_ref(),
        &archive_bytes[5..13]
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(url)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        to_bytes(response.into_body(), 100)
            .await
            .unwrap()
            .is_empty()
    );
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive_bytes)).unwrap();
    let mut archived_metadata = Vec::new();
    std::io::Read::read_to_end(
        &mut zip
            .by_name(&format!("{}/metadata.json", nft().directory()))
            .unwrap(),
        &mut archived_metadata,
    )
    .unwrap();
    assert_eq!(archived_metadata, original.as_bytes());
    assert_eq!(
        request(
            &app,
            Method::DELETE,
            &format!("/v2/archives/{archive_id}"),
            json!({}),
            None
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let deletion = database.db.claim().await.unwrap().unwrap();
    workers::execute(&state, &deletion).await.unwrap();
    let owner = database
        .db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let backup: Backup = serde_json::from_value(
        database
            .db
            .get(Resource::Backup, &owner, &created.id)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(backup.state, State::Ready);
    assert_eq!(backup.archives[0].state, State::Deleted);
    let (_, _, fresh) = request(
        &app,
        Method::POST,
        "/v2/backups",
        payload,
        Some("request-2"),
    )
    .await;
    assert_ne!(
        serde_json::from_slice::<Backup>(&fresh).unwrap().id,
        created.id
    );
    drop(state);
    drop(app);
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn archive_expiry_exclusions_protect_downloads_until_removed() {
    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let owner = database
        .db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let other = database
        .db
        .owner(&Principal {
            issuer: "other".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let owner_id = Uuid::parse_str(&owner).unwrap();
    assert!(matches!(
        database
            .db
            .clone()
            .with_archive_expiry_exemptions(BTreeSet::from([owner_id, Uuid::nil()]))
            .await,
        Err(DatabaseError::Invalid(_))
    ));

    let build = async |db: &Db, owner: &str| {
        let backup = create_for_owner(db, owner, specification(), vec![]).await;
        complete_capture(db, &[None]).await;
        let claim = db.claim().await.unwrap().unwrap();
        let blob = BlobStore::new(directory.path())
            .put(db, &claim, b"archive")
            .await
            .unwrap();
        db.progress(&claim, Progress::Archived(blob)).await.unwrap();
        backup.archives[0].id.clone()
    };
    let get_archive = async |db: &Db, owner: &str, id: &str| {
        let value = db.get(Resource::Archive, owner, id).await.unwrap().unwrap();
        serde_json::from_value::<Archive>(value).unwrap()
    };
    let id = &build(&database.db, &owner).await;
    let content = format!("/v2/archives/{id}/content");
    assert!(
        get_archive(&database.db, &owner, id)
            .await
            .expires_at
            .is_some()
    );
    let db = database
        .db
        .clone()
        .with_archive_expiry_exemptions(BTreeSet::from([owner_id]))
        .await
        .unwrap();
    let app = build_router(state(&db, directory.path(), "https://rpc.example"));
    let partial_id = &build(&db, &owner).await;
    let ordinary_id = &build(&db, &other).await;
    sqlx::query(
        "UPDATE archives SET expires_at = now() - interval '1 second',
                state = CASE WHEN id=$1::text::uuid THEN 'partial' ELSE state END",
    )
    .bind(partial_id)
    .execute(&db.pool)
    .await
    .unwrap();
    db.maintenance().await.unwrap();

    assert_eq!(
        get_archive(&db, &other, ordinary_id).await.state,
        State::Expired
    );
    for (archive_id, expected) in [(id, State::Ready), (partial_id, State::Partial)] {
        let archive = get_archive(&db, &owner, archive_id).await;
        assert_eq!(archive.state, expected);
        assert!(archive.expires_at.is_none());
    }
    for resource in [Resource::Backup, Resource::Archive] {
        let page = db
            .list(resource, &owner, &Default::default())
            .await
            .unwrap();
        assert_eq!(page.data.len(), 2);
        for document in page.data {
            let archive = if matches!(resource, Resource::Backup) {
                &document["archives"][0]
            } else {
                &document
            };
            assert_eq!(archive.get("expires_at"), Some(&Value::Null));
        }
    }
    let (status, _, bytes) = request(&app, Method::GET, &content, Value::Null, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"archive");
    let (status, _, body) = request(
        &app,
        Method::POST,
        &format!("/v2/archives/{id}/download-links"),
        json!({}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let link: Value = serde_json::from_slice(&body).unwrap();
    assert!(link["expires_at"].is_string());
    let url = link["url"].as_str().unwrap();
    assert_eq!(
        request(&app, Method::GET, url, Value::Null, None).await.0,
        StatusCode::OK
    );

    let deletion = db.delete(Resource::Archive, &owner, id).await.unwrap();
    assert_eq!(deletion.kind, "delete_archive");
    let restored = db
        .with_archive_expiry_exemptions(BTreeSet::new())
        .await
        .unwrap();
    assert!(
        get_archive(&restored, &owner, partial_id)
            .await
            .expires_at
            .is_some()
    );
    restored.maintenance().await.unwrap();
    assert_eq!(
        get_archive(&restored, &owner, partial_id).await.state,
        State::Expired
    );
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn manual_archive_deletion_reuses_expiry_cleanup() {
    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let state = state(&database.db, directory.path(), "https://rpc.example");
    let app = build_router(state.clone());
    let owner = database
        .db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let backup_id: String = sqlx::query_scalar(
        "INSERT INTO backups(owner_id,state,specification,specification_hash) VALUES($1::text::uuid,'ready',$2,'test') RETURNING id::text",
    )
    .bind(&owner)
    .bind(json!(specification()))
    .fetch_one(&database.db.pool)
    .await
    .unwrap();

    for cleanup_state in ["succeeded", "queued", "running", "failed"] {
        let archive_id: String = sqlx::query_scalar(
            "INSERT INTO archives(backup_id,owner_id,state,format,retention_days,expires_at) SELECT id,owner_id,'ready','zip',3,now()-interval '1 second' FROM backups WHERE id=$1::text::uuid RETURNING id::text",
        )
        .bind(&backup_id)
        .fetch_one(&database.db.pool)
        .await
        .unwrap();
        let archive_path = format!("/v2/archives/{archive_id}");
        let get_archive = async || {
            let (status, _, body) =
                request(&app, Method::GET, &archive_path, Value::Null, None).await;
            assert_eq!(status, StatusCode::OK);
            serde_json::from_slice::<Archive>(&body).unwrap()
        };
        let delete_archive = async || {
            let (status, _, body) =
                request(&app, Method::DELETE, &archive_path, Value::Null, None).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            serde_json::from_slice::<Operation>(&body).unwrap()
        };

        database.db.maintenance().await.unwrap();
        let expired = get_archive().await;
        assert_eq!(expired.state, State::Expired);
        assert!(expired.deletion_requested_at.is_none());
        let expiry_id = expired.operation_id.unwrap();
        let claim = if cleanup_state == "queued" {
            None
        } else {
            let claim = database.db.claim().await.unwrap().unwrap();
            assert_eq!(claim.operation.id, expiry_id);
            Some(claim)
        };
        match cleanup_state {
            "succeeded" => workers::execute(&state, claim.as_ref().unwrap())
                .await
                .unwrap(),
            "failed" => database
                .db
                .progress(
                    claim.as_ref().unwrap(),
                    Progress::Failed(nftbk::server::snapshot::failure(
                        "cleanup_failed",
                        "Removal failed",
                    )),
                )
                .await
                .unwrap(),
            _ => {}
        }
        let before = get_archive().await;
        if cleanup_state == "succeeded" {
            assert_eq!(before.state, State::Expired);
            assert!(before.deleted_at.is_some());
        }

        let deletion = delete_archive().await;
        assert_eq!(deletion.id, expiry_id);
        assert_eq!(deletion.state, cleanup_state);
        let requested = get_archive().await;
        assert!(requested.deletion_requested_at.is_some());
        if cleanup_state == "succeeded" {
            assert_eq!(requested.state, State::Deleted);
            assert_eq!(requested.deleted_at, before.deleted_at);
        } else {
            assert_eq!(requested.state, State::Deleting);
            assert!(requested.deleted_at.is_none());
            if cleanup_state == "failed" {
                assert_eq!(requested.error.unwrap().code, "cleanup_failed");
                database.db.retry(&owner, &expiry_id).await.unwrap();
            }
            let claim = if cleanup_state == "running" {
                claim.unwrap()
            } else {
                database.db.claim().await.unwrap().unwrap()
            };
            assert_eq!(claim.operation.id, expiry_id);
            workers::execute(&state, &claim).await.unwrap();
        }

        let repeated = delete_archive().await;
        assert_eq!(repeated.id, expiry_id);
        assert_eq!(repeated.state, "succeeded");
        let deleted = get_archive().await;
        assert_eq!(deleted.state, State::Deleted);
        assert!(deleted.deleted_at.is_some());
        assert_eq!(
            deleted.deletion_requested_at,
            requested.deletion_requested_at
        );
        assert!(database.db.claim().await.unwrap().is_none());
    }
    drop(app);
    drop(state);
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn fences_stale_workers_and_scopes_resource_reads_to_the_owner() {
    let database = TestDatabase::new(false).await;
    let owner = database
        .db
        .owner(&Principal {
            issuer: "issuer-a".into(),
            subject: "same-subject".into(),
        })
        .await
        .unwrap();
    let other = database
        .db
        .owner(&Principal {
            issuer: "issuer-b".into(),
            subject: "same-subject".into(),
        })
        .await
        .unwrap();
    assert_ne!(owner, other);
    let specification = specification();
    let created = database
        .db
        .create(Create {
            owner_id: owner.clone(),
            key: "lease-test".into(),
            payload_hash: specification.hash(),
            resource: Resource::Backup,
            creation: Creation::Backup {
                specification,
                quote_id: None,
                pricing_version: None,
                provider_ids: vec![],
            },
        })
        .await
        .unwrap();
    let id = created["id"].as_str().unwrap();
    assert!(
        database
            .db
            .get(Resource::Backup, &other, id)
            .await
            .unwrap()
            .is_none()
    );
    let first = database.db.claim().await.unwrap().unwrap();
    sqlx::query(
        "UPDATE operations SET lease_until=now()-interval '1 second' WHERE id=$1::text::uuid",
    )
    .bind(&first.operation.id)
    .execute(&database.db.pool)
    .await
    .unwrap();
    database.db.maintenance().await.unwrap();
    let second = database.db.claim().await.unwrap().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let storage = BlobStore::new(directory.path());
    let abandoned = storage.stage(&first).await.unwrap();
    let active = storage.stage(&second).await.unwrap();
    storage.cleanup_staging(&database.db).await.unwrap();
    assert!(!abandoned.exists());
    assert!(active.exists());
    assert_eq!(first.operation.id, second.operation.id);
    assert_ne!(first.lease_token, second.lease_token);
    assert_matches!(
        database
            .db
            .progress(
                &first,
                Progress::Captured {
                    manifest_sha256: "0".repeat(64),
                    state: State::Ready
                }
            )
            .await,
        Err(DatabaseError::LostLease)
    );
    assert_eq!(
        database
            .db
            .attempts(&owner, &second.operation.id)
            .await
            .unwrap()
            .len(),
        2
    );
    database.close().await;
}

async fn create_for_owner(
    db: &Db,
    owner: &str,
    specification: Specification,
    providers: Vec<String>,
) -> Backup {
    let value = db
        .create(Create {
            owner_id: owner.into(),
            key: Uuid::new_v4().to_string(),
            payload_hash: specification.hash(),
            resource: Resource::Backup,
            creation: Creation::Backup {
                specification,
                quote_id: None,
                pricing_version: None,
                provider_ids: providers,
            },
        })
        .await
        .unwrap();
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn reports_the_failed_metadata_source_only_when_the_token_uri_resolved() {
    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let rpc = MockServer::start().await;
    // The production HTTP client rejects a loopback metadata destination.
    let uri = format!("{}/metadata?id=42", rpc.uri());
    Mock::given(method("POST"))
        .and(path("/rpc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0", "id": 0, "result": format!("0x{}", hex::encode(uri.abi_encode()))
        })))
        .mount(&rpc)
        .await;
    let mut state = state(
        &database.db,
        directory.path(),
        &format!("{}/rpc?api_key=rpc-secret", rpc.uri()),
    );
    let app = build_router(state.clone());
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/v2/backups",
        json!(specification()),
        Some("capture"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let backup: Backup = serde_json::from_slice(&body).unwrap();
    let claim = database.db.claim().await.unwrap().unwrap();
    let path = format!("/v2/backups/{}/items?issue=capture_failed", backup.id);
    let failed_item = async || {
        let (status, _, body) = request(&app, Method::GET, &path, Value::Null, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!std::str::from_utf8(&body).unwrap().contains("rpc-secret"));
        let mut items: Collection<Item> = serde_json::from_slice(&body).unwrap();
        assert_eq!(items.data.len(), 1);
        items.data.pop().unwrap()
    };

    assert!(workers::execute(&state, &claim).await.is_err());
    let item = failed_item().await;
    assert_eq!(item.metadata_uri, Some(uri));
    assert_eq!(item.error.unwrap().code, "metadata_capture_failed");

    Arc::make_mut(&mut state.chain_config).0.clear();
    assert!(workers::execute(&state, &claim).await.is_err());
    assert_eq!(failed_item().await.metadata_uri, None);
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn counts_failed_files_and_pages_affected_nfts_separately() {
    let database = TestDatabase::new(false).await;
    let db = &database.db;
    let directory = tempfile::tempdir().unwrap();
    let app = build_router(state(db, directory.path(), "https://rpc.example"));
    let owner = db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let mut spec = specification();
    spec.nfts = (1..=3)
        .map(|id| Nft {
            token_id: id.to_string(),
            ..nft()
        })
        .collect();
    let backup = create_for_owner(db, &owner, spec, vec![]).await;
    assert_eq!(backup.failed_file_count, 0);

    sqlx::query(
        "UPDATE backup_items SET state=CASE token_id
        WHEN '1' THEN 'failed' WHEN '2' THEN 'partial' ELSE 'ready' END
        WHERE backup_id=$1::text::uuid",
    )
    .bind(&backup.id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO item_assets(item_id,role,path,state,cid)
        SELECT i.id,a.role,a.role,a.state,a.cid FROM backup_items i
        JOIN (VALUES ('2','image','failed',NULL),('2','video','failed',NULL),
                     ('2','metadata','ready','cid'),('3','image','unsupported',NULL))
             a(token_id,role,state,cid) USING (token_id)
        WHERE i.backup_id=$1::text::uuid",
    )
    .bind(&backup.id)
    .execute(&db.pool)
    .await
    .unwrap();

    let (_, _, bytes) = request(&app, Method::GET, "/v2/backups", Value::Null, None).await;
    let backups: Collection<Backup> = serde_json::from_slice(&bytes).unwrap();
    let summary = &backups.data[0];
    assert_eq!(summary.captured_count, 1);
    assert_eq!(summary.failed_count, 2);
    assert_eq!(summary.failed_file_count, 3);

    let items = async |query: &str| {
        let path = format!("/v2/backups/{}/items?{query}", backup.id);
        let (status, _, bytes) = request(&app, Method::GET, &path, Value::Null, None).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice::<Collection<Item>>(&bytes).unwrap()
    };
    let first = items("issue=capture_failed&limit=1").await;
    let cursor = first.next_cursor.unwrap();
    let second = items(&format!("issue=capture_failed&limit=1&cursor={cursor}")).await;
    assert_eq!(second.next_cursor, None);
    assert_eq!(first.data.len(), 1);
    assert_eq!(second.data.len(), 1);
    let mut failed = [
        first.data[0].nft.token_id.as_str(),
        second.data[0].nft.token_id.as_str(),
    ];
    failed.sort();
    assert_eq!(failed, ["1", "2"]);
    for (query, expected) in [
        ("state=ready", vec!["3"]),
        ("issue=no_ipfs", vec!["1", "3"]),
        ("ipfs_only=true", vec!["2"]),
        ("issue=capture_failed&ipfs_only=true", vec!["2"]),
    ] {
        let page = items(query).await;
        let mut ids: Vec<_> = page
            .data
            .iter()
            .map(|item| item.nft.token_id.as_str())
            .collect();
        ids.sort();
        assert_eq!(ids, expected, "{query}");
    }
    let other_owner = db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "another".into(),
        })
        .await
        .unwrap();
    let other = create_for_owner(db, &other_owner, specification(), vec![]).await;
    let path = format!("/v2/backups/{}/items?issue=no_ipfs", other.id);
    let (status, _, _) = request(&app, Method::GET, &path, Value::Null, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    database.close().await;
}

async fn complete_capture(db: &Db, cids: &[Option<&str>]) {
    let claim = db.claim().await.unwrap().unwrap();
    assert_eq!(claim.operation.kind, "capture");
    let context = db.context(&claim).await.unwrap();
    let mut items: Vec<Item> = serde_json::from_value(context["items"].clone()).unwrap();
    for (item, cid) in items.iter_mut().zip(cids) {
        item.state = State::Ready;
        if let Some(cid) = cid {
            item.assets.push(Asset {
                id: Uuid::new_v4().to_string(),
                item_id: item.id.clone(),
                role: "image".into(),
                source_uri: Some(format!("ipfs://{cid}")),
                filename: None,
                fallback_filename: None,
                observed_at: Some(chrono::Utc::now()),
                path: format!("{}/image", item.nft.directory()),
                sha256: None,
                cid: Some((*cid).into()),
                size_bytes: Some(10),
                state: State::Ready,
                error: None,
            });
        }
    }
    db.progress(&claim, Progress::Items(items)).await.unwrap();
    db.progress(
        &claim,
        Progress::Captured {
            manifest_sha256: "0".repeat(64),
            state: State::Ready,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn shares_pins_and_unpins_only_the_last_reference_with_truthful_filtered_counts() {
    use nftbk::ipfs::pinning_service::IpfsPinningClient;
    use nftbk::server::database::r#trait::Page;

    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let provider = MockServer::start().await;
    let cid = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
    let observed = json!({"requestid":"remote-1","status":"pinned","created":"2026-01-01T00:00:00Z","pin":{"cid":cid}});
    Mock::given(method("POST"))
        .and(path("/pins"))
        .respond_with(ResponseTemplate::new(200).set_body_json(observed.clone()))
        .expect(1)
        .mount(&provider)
        .await;
    Mock::given(method("GET"))
        .and(path("/pins/remote-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(observed))
        .mount(&provider)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/pins/remote-1"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&provider)
        .await;
    let provider_id = database
        .db
        .register_provider("test", "pinning-service", &provider.uri(), None, false)
        .await
        .unwrap();
    let mut state = state(&database.db, directory.path(), "https://rpc.example");
    Arc::make_mut(&mut state.providers).insert(
        provider_id.clone(),
        Arc::new(IpfsPinningClient::new(provider.uri(), None)),
    );
    let owner = database
        .db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let mut second_nft = nft();
    second_nft.token_id = "43".into();
    let specification = Specification {
        nfts: vec![nft(), second_nft],
        outputs: vec![OutputRequest::Ipfs],
    };
    let mut backups = vec![];
    for _ in 0..2 {
        let backup = create_for_owner(
            &database.db,
            &owner,
            specification.clone(),
            vec![provider_id.clone()],
        )
        .await;
        complete_capture(&database.db, &[Some(cid), None]).await;
        let pin = database.db.claim().await.unwrap().unwrap();
        workers::execute(&state, &pin).await.unwrap();
        let set: PinSet = serde_json::from_value(
            database
                .db
                .get(Resource::PinSet, &owner, &backup.pin_sets[0].id)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                set.requested_nft_count,
                set.eligible_nft_count,
                set.protected_nft_count,
                set.skipped_nft_count
            ),
            (2, 1, 1, 1)
        );
        assert_eq!(set.state, State::Partial);
        let eligible = database
            .db
            .list(
                Resource::Item,
                &owner,
                &Page {
                    backup_id: Some(backup.id.clone()),
                    ipfs_only: Some(true),
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(eligible.data.len(), 1);
        assert_eq!(eligible.next_cursor, None);
        backups.push(backup);
    }
    let pins = database
        .db
        .list(
            Resource::Pin,
            &owner,
            &Page {
                chain_id: Some("eip155:1".into()),
                contract_address: Some(nft().contract_address),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pins.data.len(), 1);
    for (index, backup) in backups.into_iter().enumerate() {
        let operation = database
            .db
            .delete(Resource::PinSet, &owner, &backup.pin_sets[0].id)
            .await
            .unwrap();
        let deletion = database.db.claim().await.unwrap().unwrap();
        assert_eq!(deletion.operation.id, operation.id);
        workers::execute(&state, &deletion).await.unwrap();
        let deletes = provider
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .count();
        assert_eq!(deletes, index);
    }
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn retry_creates_a_readable_attempt_and_deletion_failures_retain_history() {
    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let state = state(&database.db, directory.path(), "https://rpc.example");
    let owner = database
        .db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let backup = create_for_owner(&database.db, &owner, specification(), vec![]).await;
    complete_capture(&database.db, &[None]).await;
    let archive = database.db.claim().await.unwrap().unwrap();
    // Progress is stored without finishing the operation, so the lease still fails it below.
    database
        .db
        .progress(&archive, Progress::Archiving { percent: 40 })
        .await
        .unwrap();
    let building: Archive = serde_json::from_value(
        database
            .db
            .get(Resource::Archive, &owner, &backup.archives[0].id)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(building.state, State::Running);
    assert_eq!(building.progress_percent, 40);
    database
        .db
        .progress(
            &archive,
            Progress::Failed(nftbk::server::snapshot::failure(
                "disk_full",
                "Not enough disk space",
            )),
        )
        .await
        .unwrap();
    let app = build_router(state);
    let (status, headers, body) = request(
        &app,
        Method::POST,
        &format!("/v2/operations/{}/attempts", archive.operation.id),
        json!({}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let attempt: Attempt = serde_json::from_slice(&body).unwrap();
    assert_eq!(attempt.number, 2);
    assert_eq!(attempt.started_at, None);
    let (status, _, stored) = request(
        &app,
        Method::GET,
        headers["location"].to_str().unwrap(),
        Value::Null,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&stored).unwrap(),
        serde_json::from_slice::<Value>(&body).unwrap()
    );
    let resumed = database.db.claim().await.unwrap().unwrap();
    assert_eq!(resumed.operation.attempts, 2);
    let attempts = database
        .db
        .attempts(&owner, &archive.operation.id)
        .await
        .unwrap();
    assert!(attempts[1].started_at.is_some());
    assert_eq!(attempts[0].error.as_ref().unwrap().code, "disk_full");
    database
        .db
        .progress(
            &resumed,
            Progress::Failed(nftbk::server::snapshot::failure("disk_full", "Still full")),
        )
        .await
        .unwrap();
    let deletion = database
        .db
        .delete(Resource::Archive, &owner, &backup.archives[0].id)
        .await
        .unwrap();
    let claim = database.db.claim().await.unwrap().unwrap();
    assert_eq!(claim.operation.id, deletion.id);
    database
        .db
        .progress(
            &claim,
            Progress::Failed(nftbk::server::snapshot::failure(
                "cleanup_failed",
                "File removal failed",
            )),
        )
        .await
        .unwrap();
    let output: Archive = serde_json::from_value(
        database
            .db
            .get(Resource::Archive, &owner, &backup.archives[0].id)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(output.state, State::Deleting);
    assert_eq!(output.deleted_at, None);
    assert!(output.deletion_requested_at.is_some());
    assert_eq!(
        database
            .db
            .delete(Resource::Archive, &owner, &output.id)
            .await
            .unwrap()
            .id,
        deletion.id
    );
    database.db.retry(&owner, &deletion.id).await.unwrap();
    let retry = database.db.claim().await.unwrap().unwrap();
    database
        .db
        .progress(&retry, Progress::Deleted)
        .await
        .unwrap();
    let output: Archive = serde_json::from_value(
        database
            .db
            .get(Resource::Archive, &owner, &output.id)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(output.state, State::Deleted);
    assert!(output.deleted_at.is_some());
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn binds_quotes_and_payments_and_never_reuses_an_ambiguous_authorization() {
    use nftbk::server::database::r#trait::{PaymentUpdate, QuoteTerms};
    let database = TestDatabase::new(false).await;
    let owner = database
        .db
        .owner(&Principal {
            issuer: "issuer".into(),
            subject: "alice".into(),
        })
        .await
        .unwrap();
    let spec = specification();
    let quote = database
        .db
        .create(Create {
            owner_id: owner.clone(),
            key: "quote".into(),
            payload_hash: spec.hash(),
            resource: Resource::Quote,
            creation: Creation::Quote {
                specification: spec.clone(),
                backup_id: None,
                terms: QuoteTerms {
                    asset_symbol: "USDC".into(),
                    chain_id: "eip155:84532".into(),
                    asset_address: "0xasset".into(),
                    pay_to: "0x0000000000000000000000000000000000000002".into(),
                    asset_decimals: 6,
                    pricing_version: "policy-2".into(),
                    lifetime_seconds: 300,
                },
            },
        })
        .await
        .unwrap();
    assert_eq!(
        quote["pay_to"],
        "0x0000000000000000000000000000000000000002"
    );
    let stored = database
        .db
        .get(Resource::Quote, &owner, quote["id"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(stored.unwrap()["pay_to"], quote["pay_to"]);
    let claim = database.db.claim().await.unwrap().unwrap();
    database
        .db
        .progress(
            &claim,
            Progress::Quoted {
                plan: vec![],
                amount_atomic: "123".into(),
                estimated_size_bytes: 100,
                lifetime_seconds: 300,
            },
        )
        .await
        .unwrap();
    let creation = |key: &str, specification: Specification, version: &str| Create {
        owner_id: owner.clone(),
        key: key.into(),
        payload_hash: specification.hash(),
        resource: Resource::Backup,
        creation: Creation::Backup {
            specification,
            quote_id: Some(quote["id"].as_str().unwrap().into()),
            pricing_version: Some(version.into()),
            provider_ids: vec![],
        },
    };
    let mut wrong = spec.clone();
    wrong.outputs = vec![OutputRequest::Ipfs];
    assert_matches!(
        database
            .db
            .create(creation("wrong-output", wrong, "policy-2"))
            .await,
        Err(DatabaseError::Conflict(_))
    );
    assert_matches!(
        database
            .db
            .create(creation("wrong-policy", spec.clone(), "policy-3"))
            .await,
        Err(DatabaseError::Conflict(_))
    );
    let backup = database
        .db
        .create(creation("payment", spec.clone(), "policy-2"))
        .await
        .unwrap();
    let id = backup["id"].as_str().unwrap();
    assert_eq!(backup["state"], "awaiting_payment");
    assert!(database.db.claim().await.unwrap().is_none());
    let proof = PaymentUpdate::Begin {
        proof_hash: "proof".into(),
        settle_request: json!({"proof":"durably stored"}),
    };
    database
        .db
        .payment(Resource::Backup, &owner, id, Some(proof.clone()))
        .await
        .unwrap();
    assert_matches!(
        database
            .db
            .payment(Resource::Backup, &owner, id, Some(proof.clone()))
            .await,
        Err(DatabaseError::Conflict(_))
    );
    assert_matches!(
        database.db.delete(Resource::Backup, &owner, id).await,
        Err(DatabaseError::Conflict(_))
    );
    database
        .db
        .payment(
            Resource::Backup,
            &owner,
            id,
            Some(PaymentUpdate::Failed {
                detail: "Connection closed".into(),
                ambiguous: true,
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        database
            .db
            .payment(Resource::Backup, &owner, id, None)
            .await
            .unwrap()
            .unwrap()["state"],
        "reconciliation_required"
    );
    assert_matches!(
        database
            .db
            .payment(Resource::Backup, &owner, id, Some(proof.clone()))
            .await,
        Err(DatabaseError::Conflict(_))
    );
    let second = database
        .db
        .create(creation("other-request", spec, "policy-2"))
        .await
        .unwrap();
    assert_matches!(
        database
            .db
            .payment(
                Resource::Backup,
                &owner,
                second["id"].as_str().unwrap(),
                Some(proof)
            )
            .await,
        Err(DatabaseError::Conflict(_))
    );
    database
        .db
        .payment(
            Resource::Backup,
            &owner,
            id,
            Some(PaymentUpdate::Settled(
                json!({"success":true,"transaction":"verified-tx"}),
            )),
        )
        .await
        .unwrap();
    assert_eq!(
        database
            .db
            .get(Resource::Backup, &owner, id)
            .await
            .unwrap()
            .unwrap()["state"],
        "queued"
    );
    assert_eq!(
        database.db.claim().await.unwrap().unwrap().operation.kind,
        "capture"
    );
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn a_paid_snapshot_reuses_the_raw_metadata_observed_by_its_quote() {
    use nftbk::server::database::r#trait::PaymentUpdate;
    use nftbk::server::{
        billing,
        x402::{PricingRaw, X402Config, X402ConfigRaw, X402FacilitatorConfigRaw},
    };

    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let rpc = MockServer::start().await;
    let original = br#"{ "name":"Quoted observation", "additional": {"preserved":true} }"#;
    let uri = format!(
        "data:application/json;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(original)
    );
    Mock::given(method("POST"))
        .and(path("/rpc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"jsonrpc":"2.0","id":0,"result":format!("0x{}",hex::encode(uri.abi_encode()))}),
        ))
        .expect(1)
        .mount(&rpc)
        .await;
    let mut state = state(
        &database.db,
        directory.path(),
        &format!("{}/rpc", rpc.uri()),
    );
    state.x402_config = Some(
        X402Config::compile(X402ConfigRaw {
            asset_symbol: "USDC".into(),
            base_url: "https://nftbk.example".into(),
            recipient_address: "0x0000000000000000000000000000000000000002".into(),
            max_timeout_seconds: 300,
            facilitator: X402FacilitatorConfigRaw {
                url: rpc.uri(),
                network: "eip155:84532".into(),
                api_key_id_env: None,
                api_key_secret_env: None,
            },
            pricing: PricingRaw {
                archive_price_per_gb: Some("0.05".into()),
                pin_price_per_gb: None,
            },
        })
        .unwrap(),
    );
    let owner = database
        .db
        .owner(&Principal {
            issuer: "nftbk:local".into(),
            subject: "local".into(),
        })
        .await
        .unwrap();
    let spec = specification();
    let quote = database
        .db
        .create(Create {
            owner_id: owner.clone(),
            key: "quoted-raw".into(),
            payload_hash: spec.hash(),
            resource: Resource::Quote,
            creation: Creation::Quote {
                specification: spec.clone(),
                terms: billing::terms(&state).unwrap(),
                backup_id: None,
            },
        })
        .await
        .unwrap();
    let quote_claim = database.db.claim().await.unwrap().unwrap();
    workers::execute(&state, &quote_claim).await.unwrap();
    let ready: Quote = serde_json::from_value(
        database
            .db
            .get(Resource::Quote, &owner, quote["id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ready.state, "ready");
    assert_eq!(ready.amount_atomic.as_deref(), Some("1"));
    let app = build_router(state.clone());
    let (status, _, _) = request(
        &app,
        Method::POST,
        "/v2/backups",
        json!({"nfts":spec.nfts,"outputs":spec.outputs,"quote_id":ready.id}),
        Some("quoted-creation"),
    )
    .await;
    assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    assert!(database.db.claim().await.unwrap().is_none());
    let backups = database
        .db
        .list(Resource::Backup, &owner, &Default::default())
        .await
        .unwrap();
    let id = backups.data[0]["id"].as_str().unwrap();
    database
        .db
        .payment(
            Resource::Backup,
            &owner,
            id,
            Some(PaymentUpdate::Settled(
                json!({"success":true,"transaction":"fixture"}),
            )),
        )
        .await
        .unwrap();
    let capture = database.db.claim().await.unwrap().unwrap();
    workers::execute(&state, &capture).await.unwrap();
    let items = database
        .db
        .list(
            Resource::Item,
            &owner,
            &nftbk::server::database::r#trait::Page {
                backup_id: Some(id.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let digest = items.data[0]["metadata_sha256"].as_str().unwrap();
    assert_eq!(state.storage.read(digest).await.unwrap(), original);
    assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn an_old_garbage_collector_cannot_delete_a_reused_digest() {
    let database = TestDatabase::new(false).await;
    let directory = tempfile::tempdir().unwrap();
    let state = state(&database.db, directory.path(), "https://rpc.example");
    let owner = database
        .db
        .owner(&Principal {
            issuer: "issuer".into(),
            subject: "alice".into(),
        })
        .await
        .unwrap();
    let backup = create_for_owner(&database.db, &owner, specification(), vec![]).await;
    let capture = database.db.claim().await.unwrap().unwrap();
    let source = state
        .storage
        .put(&database.db, &capture, b"source inventory")
        .await
        .unwrap();
    database
        .db
        .progress(
            &capture,
            Progress::Captured {
                manifest_sha256: source.sha256.clone(),
                state: State::Ready,
            },
        )
        .await
        .unwrap();
    let archive = database.db.claim().await.unwrap().unwrap();
    let artifact = state
        .storage
        .put(&database.db, &archive, b"reusable artifact")
        .await
        .unwrap();
    database
        .db
        .progress(&archive, Progress::Archived(artifact.clone()))
        .await
        .unwrap();
    database
        .db
        .delete(Resource::Archive, &owner, &backup.archives[0].id)
        .await
        .unwrap();
    let deletion = database.db.claim().await.unwrap().unwrap();
    workers::execute(&state, &deletion).await.unwrap();
    let garbage = database.db.garbage(None).await.unwrap();
    assert_eq!(garbage.len(), 1);
    assert_eq!(garbage[0].sha256, artifact.sha256);
    state
        .storage
        .collect(&database.db, &garbage[0])
        .await
        .unwrap();
    assert!(!state.storage.blob_path(&artifact.sha256).unwrap().exists());
    create_for_owner(&database.db, &owner, specification(), vec![]).await;
    let fresh = database.db.claim().await.unwrap().unwrap();
    state
        .storage
        .put(&database.db, &fresh, b"reusable artifact")
        .await
        .unwrap();
    state
        .storage
        .collect(&database.db, &garbage[0])
        .await
        .unwrap();
    assert_eq!(
        state.storage.read(&artifact.sha256).await.unwrap(),
        b"reusable artifact"
    );
    assert_eq!(
        state.storage.read(&source.sha256).await.unwrap(),
        b"source inventory"
    );
    assert!(database.db.garbage(None).await.unwrap().is_empty());
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn expires_unpaid_reservations_without_releasing_uncertain_settlements() {
    use nftbk::server::database::r#trait::{PaymentUpdate, QuoteTerms};
    let database = TestDatabase::new(false).await;
    let owner = database
        .db
        .owner(&Principal {
            issuer: "issuer".into(),
            subject: "alice".into(),
        })
        .await
        .unwrap();
    let spec = specification();
    let quote = database
        .db
        .create(Create {
            owner_id: owner.clone(),
            key: "quote-expiry".into(),
            payload_hash: spec.hash(),
            resource: Resource::Quote,
            creation: Creation::Quote {
                specification: spec.clone(),
                backup_id: None,
                terms: QuoteTerms {
                    asset_symbol: "USDC".into(),
                    chain_id: "eip155:84532".into(),
                    asset_address: "0xasset".into(),
                    pay_to: "0x0000000000000000000000000000000000000002".into(),
                    asset_decimals: 6,
                    pricing_version: "test".into(),
                    lifetime_seconds: 300,
                },
            },
        })
        .await
        .unwrap();
    let quote_claim = database.db.claim().await.unwrap().unwrap();
    database
        .db
        .progress(
            &quote_claim,
            Progress::Quoted {
                plan: vec![],
                amount_atomic: "123".into(),
                estimated_size_bytes: 100,
                lifetime_seconds: 300,
            },
        )
        .await
        .unwrap();
    let mut ids = vec![];
    for key in ["abandoned", "unknown"] {
        let created = database
            .db
            .create(Create {
                owner_id: owner.clone(),
                key: key.into(),
                payload_hash: spec.hash(),
                resource: Resource::Backup,
                creation: Creation::Backup {
                    specification: spec.clone(),
                    quote_id: Some(quote["id"].as_str().unwrap().into()),
                    pricing_version: Some("test".into()),
                    provider_ids: vec![],
                },
            })
            .await
            .unwrap();
        ids.push(created["id"].as_str().unwrap().to_string());
    }
    database
        .db
        .payment(
            Resource::Backup,
            &owner,
            &ids[1],
            Some(PaymentUpdate::Begin {
                proof_hash: "unknown-outcome".into(),
                settle_request: json!({}),
            }),
        )
        .await
        .unwrap();
    database
        .db
        .payment(
            Resource::Backup,
            &owner,
            &ids[1],
            Some(PaymentUpdate::Failed {
                detail: "No response".into(),
                ambiguous: true,
            }),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE quotes SET expires_at=now()-interval '1 second' WHERE id=$1::text::uuid")
        .bind(quote["id"].as_str().unwrap())
        .execute(&database.db.pool)
        .await
        .unwrap();
    database.db.maintenance().await.unwrap();
    let abandoned = database
        .db
        .get(Resource::Backup, &owner, &ids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(abandoned["state"], "deleting");
    assert_eq!(
        database
            .db
            .get(Resource::Backup, &owner, &ids[1])
            .await
            .unwrap()
            .unwrap()["state"],
        "awaiting_payment"
    );
    assert_matches!(
        database
            .db
            .payment(
                Resource::Backup,
                &owner,
                &ids[0],
                Some(PaymentUpdate::Begin {
                    proof_hash: "new-proof".into(),
                    settle_request: json!({})
                })
            )
            .await,
        Err(DatabaseError::Conflict(_))
    );
    let deletion = database.db.claim().await.unwrap().unwrap();
    assert_eq!(deletion.operation.kind, "delete_backup");
    assert_eq!(deletion.operation.target_id, ids[0]);
    database.close().await;
}

#[tokio::test]
#[ignore = "Requires isolated PostgreSQL; run with NFTBK_INTEGRATION_DATABASE_URL"]
async fn streams_owner_scoped_backup_and_archive_status_without_exposing_ticket_or_output_details()
{
    use axum::http::header;
    use futures_util::StreamExt;
    use josekit::jws::{ES256, JwsHeader};
    use josekit::jwt::{JwtPayload, encode_with_signer};
    use nftbk::server::auth::jwt::JwtCredential;
    use nftbk::server::router::build_router_with_websocket_origins;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use std::time::{Duration, SystemTime};
    use tokio_tungstenite::tungstenite::{Error as WsError, client::IntoClientRequest};

    const ORIGIN: &str = "https://app.example";
    const OTHER_ORIGIN: &str = "https://another.example";
    const PROTOCOL: &str = "nftbk.backup-status.v1";
    let test = TestDatabase::new(false).await;
    let base = tempfile::tempdir().unwrap();
    let signing = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let public_pem = signing
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let private_pem = signing.to_pkcs8_pem(LineEnding::LF).unwrap();
    let signer = ES256.signer_from_pem(private_pem.as_bytes()).unwrap();
    let auth = |subject: &str| {
        let mut payload = JwtPayload::new();
        payload.set_issuer("test");
        payload.set_subject(subject);
        payload.set_audience(vec!["api"]);
        payload.set_expires_at(&(SystemTime::now() + Duration::from_secs(60)));
        let mut header = JwsHeader::new();
        header.set_algorithm("ES256");
        encode_with_signer(&payload, &header, &signer).unwrap()
    };
    let alice = test
        .db
        .owner(&Principal {
            issuer: "test".into(),
            subject: "alice".into(),
        })
        .await
        .unwrap();
    let bob = test
        .db
        .owner(&Principal {
            issuer: "test".into(),
            subject: "bob".into(),
        })
        .await
        .unwrap();
    let backup = create_for_owner(&test.db, &alice, specification(), vec![]).await;
    let other = create_for_owner(&test.db, &bob, specification(), vec![]).await;
    let mut app_state = state(&test.db, base.path(), "https://rpc.example");
    app_state.jwt_credentials = Arc::new(vec![JwtCredential {
        issuer: "test".into(),
        audience: "api".into(),
        verification_key: public_pem,
    }]);
    let app =
        build_router_with_websocket_origins(app_state, vec![ORIGIN.into(), OTHER_ORIGIN.into()])
            .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let api = reqwest::Client::new();
    let ticket_uri = format!("http://{addr}/v2/backups/{}/events/ticket", backup.id);
    assert_eq!(
        api.post(&ticket_uri)
            .json(&json!({"origin": ORIGIN}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(
        api.post(&ticket_uri)
            .bearer_auth(auth("bob"))
            .json(&json!({"origin": ORIGIN}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
    );
    let response = api
        .post(&ticket_uri)
        .bearer_auth(auth("alice"))
        .json(&json!({"origin": ORIGIN}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let issued: Value = response.json().await.unwrap();
    assert_eq!(issued["expires_in"], 30);
    let ticket = issued["ticket"].as_str().unwrap();

    let upgrade = |backup_id: &str, origin: &str, ticket: &str| {
        let mut request = format!("ws://{addr}/v2/backups/{backup_id}/events")
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            format!("{PROTOCOL}, ticket.{ticket}").parse().unwrap(),
        );
        tokio_tungstenite::connect_async(request)
    };
    for (id, origin) in [(&other.id, ORIGIN), (&backup.id, OTHER_ORIGIN)] {
        assert_matches!(
            upgrade(id, origin, ticket).await,
            Err(WsError::Http(response)) if response.status() == StatusCode::UNAUTHORIZED
        );
    }

    let (mut socket, handshake) = upgrade(&backup.id, ORIGIN, ticket).await.unwrap();
    assert_eq!(
        handshake.headers()[header::SEC_WEBSOCKET_PROTOCOL],
        PROTOCOL
    );
    let frame = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let initial: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
    assert_eq!(initial["type"], "backup.status");
    assert_eq!(initial["backup_id"], backup.id);
    assert_eq!(initial["state"], "queued");
    assert_eq!(initial["nft_count"], 1);
    let fields = initial.as_object().unwrap();
    assert_eq!(fields.len(), 7);
    assert!(!fields.contains_key("archives"));

    // Change only an output while the parent state remains unchanged.
    sqlx::query("UPDATE archives SET state='running' WHERE backup_id=$1::text::uuid")
        .bind(&backup.id)
        .execute(&test.db.pool)
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(7), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let changed: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
    assert_eq!(changed["state"], initial["state"]);
    assert_eq!(changed["backup_id"], initial["backup_id"]);
    assert_ne!(changed["outputs_revision"], initial["outputs_revision"]);

    // Archive progress, a new pin set and its later transition each change the revision.
    let mut changed = changed;
    for statement in [
        "UPDATE archives SET progress_percent=40
         WHERE backup_id=$1::text::uuid AND owner_id=$2::text::uuid",
        "INSERT INTO pin_sets(backup_id,owner_id,state,provider_ids)
         VALUES($1::text::uuid,$2::text::uuid,'queued','{}')",
        "UPDATE pin_sets SET state='running'
         WHERE backup_id=$1::text::uuid AND owner_id=$2::text::uuid",
    ] {
        sqlx::query(statement)
            .bind(&backup.id)
            .bind(&alice)
            .execute(&test.db.pool)
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(7), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let next: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
        assert_eq!(next["state"], initial["state"]);
        assert_ne!(next["outputs_revision"], changed["outputs_revision"]);
        let fields = next.as_object().unwrap();
        assert_eq!(fields.len(), 7);
        assert!(!fields.contains_key("pin_sets"));
        changed = next;
    }

    socket.close(None).await.unwrap();
    let rest: Backup = api
        .get(format!("http://{addr}/v2/backups/{}", backup.id))
        .bearer_auth(auth("alice"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rest.archives[0].state, State::Running);
    let (mut reconnect, _) = upgrade(&backup.id, ORIGIN, ticket).await.unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(5), reconnect.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(snapshot.to_text().unwrap()).unwrap(),
        changed
    );
    reconnect.close(None).await.unwrap();
    server.abort();
    test.close().await;
}
