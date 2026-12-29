use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use tokio::fs;
use tokio::time::{self, MissedTickBehavior};
use tracing::debug;
use url::Url;
use uuid::Uuid;

use crate::StorageConfig;
use crate::chain::NFTChainProcessor;
use crate::chain::common::ContractTokenId;
use crate::chain::evm::EvmBackupProcessor;
use crate::chain::tezos::TezosSnapshot;
use crate::httpclient::HttpClient;
use crate::ipfs::url::{extract_ipfs_cid, is_valid_cid};
use crate::server::AppState;
use crate::server::database::r#trait::{Database, Progress};
use crate::server::model::*;

pub fn failure(code: &str, message: &str) -> Failure {
    Failure {
        code: code.into(),
        message: crate::errors::redact_urls(message),
        retryable: true,
    }
}

fn token(nft: &Nft) -> ContractTokenId {
    ContractTokenId {
        address: nft.contract_address.clone(),
        token_id: nft.token_id.clone(),
        chain_name: nft.chain_id.clone(),
    }
}

pub fn new_item(backup_id: &str, nft: Nft) -> Item {
    Item {
        links: Default::default(),
        id: Uuid::new_v4().to_string(),
        backup_id: backup_id.into(),
        nft,
        state: State::Queued,
        metadata_uri: None,
        metadata_sha256: None,
        observed_at: None,
        block_reference: None,
        error: None,
        assets: vec![],
    }
}

pub async fn observe(state: &AppState, claim: &Claim, item: &mut Item) -> Result<()> {
    let client = HttpClient::new().with_max_retries(state.max_content_request_retries);
    observe_item(state, claim, item, &client, &mut HashMap::new(), 1).await
}

async fn observe_item<'a>(
    state: &'a AppState,
    claim: &Claim,
    item: &mut Item,
    client: &HttpClient,
    tezos: &mut HashMap<&'a str, TezosSnapshot>,
    token_count: usize,
) -> Result<()> {
    let (chain_id, rpc) = state
        .chain_config
        .0
        .get_key_value(&item.nft.chain_id)
        .context("Chain is not configured")?;
    let storage = StorageConfig {
        output_path: None,
        prune_redundant: false,
        ipfs_pinning_configs: vec![],
    };
    if chain_id.starts_with("tezos:") {
        let processor = match tezos.entry(chain_id.as_str()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(TezosSnapshot::new(
                rpc,
                storage,
                state.max_content_request_retries,
                token_count,
            )?),
        };
        observe_with(state, claim, item, processor, client).await?;
        item.block_reference = processor.block_reference();
        Ok(())
    } else {
        let processor =
            EvmBackupProcessor::new(rpc, storage, state.max_content_request_retries).await?;
        observe_with(state, claim, item, &processor, client).await
    }
}

async fn observe_with<C>(
    state: &AppState,
    claim: &Claim,
    item: &mut Item,
    processor: &C,
    client: &HttpClient,
) -> Result<()>
where
    C: NFTChainProcessor<ContractTokenId = ContractTokenId>,
    C::Metadata: serde::de::DeserializeOwned,
{
    let uri = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        processor.get_uri(&token(&item.nft)),
    )
    .await
    .context("NFT RPC observation timed out")??;
    // Record the token URI before HTTP resolution can substitute a gateway.
    let uri = item.metadata_uri.insert(uri);
    let raw = client.fetch(uri).await?;
    let metadata: C::Metadata = serde_json::from_slice(&raw)?;
    let blob = state.storage.put(state.db.as_ref(), claim, &raw).await?;
    item.metadata_sha256 = Some(blob.sha256.clone());
    item.observed_at = Some(Utc::now());
    item.assets.push(Asset {
        id: Uuid::new_v4().to_string(),
        item_id: item.id.clone(),
        role: "metadata".into(),
        source_uri: Some(uri.clone()),
        filename: None,
        fallback_filename: None,
        observed_at: item.observed_at,
        path: format!("{}/metadata.json", item.nft.directory()),
        sha256: Some(blob.sha256),
        cid: extract_ipfs_cid(uri),
        size_bytes: Some(blob.size_bytes),
        state: State::Ready,
        error: None,
    });
    let mut seen = HashSet::new();
    for (uri, options) in C::collect_urls(&metadata) {
        if !seen.insert(uri.clone()) {
            continue;
        }
        item.assets.push(Asset {
            id: Uuid::new_v4().to_string(),
            item_id: item.id.clone(),
            role: options
                .fallback_filename
                .clone()
                .unwrap_or_else(|| "content".into()),
            source_uri: Some(uri.clone()),
            filename: options.overriden_filename,
            fallback_filename: options.fallback_filename,
            observed_at: None,
            path: format!(
                "{}/assets/{}/content",
                item.nft.directory(),
                item.assets.len()
            ),
            sha256: None,
            cid: extract_ipfs_cid(&uri),
            size_bytes: None,
            state: State::Queued,
            error: None,
        });
    }
    Ok(())
}

fn is_remote_source(uri: &str) -> bool {
    // Limit failed observations to a URI (RFC 9110 §4.1), never an inline payload.
    if uri.len() > 8_000 || uri.chars().any(char::is_control) {
        return false;
    }
    match Url::parse(uri) {
        Ok(url) => {
            matches!(url.scheme(), "http" | "https" | "ipfs" | "ar")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
        }
        Err(_) => uri.split(['/', '?', '#']).next().is_some_and(is_valid_cid),
    }
}

pub async fn capture(state: &AppState, claim: &Claim) -> Result<()> {
    let context = state.db.context(claim).await?;
    let mut items: Vec<Item> = serde_json::from_value(context["items"].clone())?;
    let download = claim
        .specification
        .as_ref()
        .context("Missing specification")?
        .outputs
        .iter()
        .any(|o| matches!(o, OutputRequest::Archive { .. }));
    let staging = state.storage.stage(claim).await?;
    let client = HttpClient::new().with_max_retries(state.max_content_request_retries);
    let mut tezos = HashMap::new();
    let token_count = items.len();
    for item in &mut items {
        if state.shutdown_flag.load(Ordering::SeqCst) {
            bail!("Server is shutting down");
        }
        if item.state == State::Ready {
            continue;
        }
        if item.metadata_sha256.is_none() {
            // A retry can fail before it resolves the token URI.
            item.metadata_uri = None;
            if let Err(error) =
                observe_item(state, claim, item, &client, &mut tezos, token_count).await
            {
                item.state = State::Failed;
                item.metadata_uri = item.metadata_uri.take().filter(|uri| is_remote_source(uri));
                item.error = Some(failure(
                    "metadata_capture_failed",
                    &format!("NFT metadata could not be captured: {error:#}"),
                ));
                state
                    .db
                    .progress(claim, Progress::Items(vec![item.clone()]))
                    .await?;
                continue;
            }
            state
                .db
                .progress(claim, Progress::Items(vec![item.clone()]))
                .await?;
        }
        let mut additions = vec![];
        for (index, asset) in item.assets.iter_mut().enumerate() {
            if asset.sha256.is_some() || asset.role == "dependency" {
                continue;
            }
            if !download {
                asset.state = if asset.cid.is_some() {
                    State::Ready
                } else {
                    State::Unsupported
                };
                continue;
            }
            if asset.source_uri.is_none() {
                continue;
            }
            let root = staging.join(&item.id).join(index.to_string());
            let result =
                download_asset(state, claim, &client, &item.nft, asset, &root, index).await;
            match result {
                Ok((primary, dependencies)) => {
                    *asset = primary;
                    additions.extend(dependencies);
                }
                Err(error) => {
                    asset.state = State::Failed;
                    asset.error = Some(failure(
                        "asset_capture_failed",
                        &format!("Asset could not be captured: {error:#}"),
                    ));
                }
            }
        }
        item.assets.extend(additions);
        item.state = if item.assets.iter().any(|a| a.state == State::Failed) {
            State::Partial
        } else {
            State::Ready
        };
        item.error = None;
        state
            .db
            .progress(claim, Progress::Items(vec![item.clone()]))
            .await?;
    }
    // Read persisted IDs so the manifest and subsequent pin memberships agree.
    let context = state.db.context(claim).await?;
    let items: Vec<Item> = serde_json::from_value(context["items"].clone())?;
    let backup: Backup = serde_json::from_value(
        state
            .db
            .get(
                Resource::Backup,
                &claim.owner_id,
                &claim.operation.target_id,
            )
            .await?
            .context("Backup missing")?,
    )?;
    let manifest = Manifest {
        version: 2,
        backup_id: backup.id,
        created_at: backup.created_at,
        provenance: backup.provenance,
        items,
    };
    let (_, failed) = manifest.coverage();
    if manifest.items.iter().all(|i| i.metadata_sha256.is_none()) {
        bail!("No NFT metadata could be captured");
    }
    let blob = state
        .storage
        .put(
            state.db.as_ref(),
            claim,
            &serde_json::to_vec_pretty(&manifest)?,
        )
        .await?;
    state
        .db
        .progress(
            claim,
            Progress::Captured {
                manifest_sha256: blob.sha256,
                state: if failed == 0 {
                    State::Ready
                } else {
                    State::Partial
                },
            },
        )
        .await?;
    fs::remove_dir_all(staging).await.ok();
    Ok(())
}

async fn download_asset(
    state: &AppState,
    claim: &Claim,
    client: &HttpClient,
    nft: &Nft,
    asset: &Asset,
    root: &Path,
    index: usize,
) -> Result<(Asset, Vec<Asset>)> {
    let uri = asset.source_uri.as_deref().context("Asset URI missing")?;
    let primary = client
        .fetch_and_write(
            uri,
            &token(nft),
            root,
            crate::content::Options {
                overriden_filename: asset.filename.clone(),
                fallback_filename: asset
                    .fallback_filename
                    .clone()
                    .or_else(|| Some("content".into())),
            },
        )
        .await?;
    if matches!(asset.role.as_str(), "animation" | "artifact") {
        crate::content::extra::fetch_and_write_extra(&token(nft), root, Some(uri)).await?;
    }
    let content_root = root.join(nft.directory());
    let mut paths = files(&content_root).await?;
    paths.sort();
    let mut retained = asset.clone();
    let mut dependencies = vec![];
    for path in paths {
        let blob = state
            .storage
            .import(state.db.as_ref(), claim, &path)
            .await?;
        let relative = path
            .strip_prefix(&content_root)?
            .to_string_lossy()
            .to_string();
        let mut entry = if path == primary {
            asset.clone()
        } else {
            Asset {
                id: Uuid::new_v4().to_string(),
                item_id: asset.item_id.clone(),
                role: "dependency".into(),
                source_uri: None,
                filename: None,
                fallback_filename: None,
                observed_at: None,
                path: String::new(),
                sha256: None,
                cid: None,
                size_bytes: None,
                state: State::Queued,
                error: None,
            }
        };
        entry.observed_at = Some(Utc::now());
        entry.path = format!("{}/assets/{index}/{relative}", nft.directory());
        entry.sha256 = Some(blob.sha256);
        entry.size_bytes = Some(blob.size_bytes);
        entry.state = State::Ready;
        entry.error = None;
        if path == primary {
            retained = entry;
        } else {
            dependencies.push(entry);
        }
    }
    Ok((retained, dependencies))
}

pub async fn files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut pending = vec![directory.to_path_buf()];
    let mut result = vec![];
    while let Some(path) = pending.pop() {
        let mut entries = fs::read_dir(path).await?;
        while let Some(entry) = entries.next_entry().await? {
            let kind = entry.file_type().await?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                result.push(entry.path());
            }
        }
    }
    Ok(result)
}

pub async fn quote(state: &AppState, claim: &Claim) -> Result<()> {
    let specification = claim
        .specification
        .as_ref()
        .context("Missing quote specification")?;
    let context = state.db.context(claim).await?;
    let existing: Vec<Item> = serde_json::from_value(context["items"].clone())?;
    let mut plan = vec![];
    let client = HttpClient::new().with_max_retries(state.max_content_request_retries);
    let mut tezos = HashMap::new();
    let token_count = specification.nfts.len();
    for nft in &specification.nfts {
        let mut item = if let Some(item) = existing.iter().find(|i| i.nft == *nft) {
            item.clone()
        } else {
            let mut item = new_item("", nft.clone());
            observe_item(state, claim, &mut item, &client, &mut tezos, token_count).await?;
            item
        };
        for asset in &mut item.assets {
            if asset.size_bytes.is_none() {
                if asset.cid.is_none()
                    && !specification
                        .outputs
                        .iter()
                        .any(|o| matches!(o, OutputRequest::Archive { .. }))
                {
                    asset.size_bytes = Some(0);
                    continue;
                }
                let uri = asset.source_uri.as_deref().context("Asset URI missing")?;
                asset.size_bytes = Some(client.estimate_content_size(uri).await?);
            }
        }
        plan.push(item);
    }
    let pricing = state.x402_config.as_ref().context("Pricing is disabled")?;
    let pins = if specification.outputs.contains(&OutputRequest::Ipfs) {
        pin_sizes(&client, &plan).await?
    } else {
        BTreeMap::new()
    };
    let (amount, bytes) = estimate_price(&pricing.pricing, specification, &plan, &pins)?;
    state
        .db
        .progress(
            claim,
            Progress::Quoted {
                plan,
                amount_atomic: amount.to_string(),
                estimated_size_bytes: bytes,
                lifetime_seconds: u32::try_from(pricing.max_timeout_seconds)?,
            },
        )
        .await?;
    Ok(())
}

/// Size of each root CID the plan would pin. A pin holds everything under the
/// root, so an asset addressing one file of a directory pins the directory.
async fn pin_sizes(client: &HttpClient, plan: &[Item]) -> Result<BTreeMap<String, u64>> {
    let mut sizes = BTreeMap::new();
    for asset in plan.iter().flat_map(|i| &i.assets) {
        if let Some(cid) = &asset.cid
            && !sizes.contains_key(cid)
        {
            let root = format!("ipfs://{cid}");
            sizes.insert(cid.clone(), client.estimate_content_size(&root).await?);
        }
    }
    Ok(sizes)
}

pub fn estimate_price(
    pricing: &crate::server::x402::PricingConfig,
    specification: &Specification,
    plan: &[Item],
    pin_sizes: &BTreeMap<String, u64>,
) -> Result<(u64, u64)> {
    let pinning = specification.outputs.contains(&OutputRequest::Ipfs);
    let mut archive_bytes = 0u64;
    let mut pin_bytes = 0u64;
    let mut seen_archive = BTreeSet::new();
    let mut seen_pins = BTreeSet::new();
    for asset in plan.iter().flat_map(|i| &i.assets) {
        let size = asset.size_bytes.context("Asset size is unavailable")?;
        let key = asset
            .sha256
            .as_deref()
            .or(asset.source_uri.as_deref())
            .context("Asset identity unavailable")?;
        if seen_archive.insert(key) {
            archive_bytes = archive_bytes.checked_add(size).context("Size overflow")?;
        }
        if pinning
            && let Some(cid) = &asset.cid
            && seen_pins.insert(cid)
        {
            let size = *pin_sizes.get(cid).context("Pin size is unavailable")?;
            pin_bytes = pin_bytes.checked_add(size).context("Size overflow")?;
        }
    }
    let mut total = 0u128;
    for output in &specification.outputs {
        let (rate, bytes) = match output {
            OutputRequest::Archive { .. } => (
                pricing
                    .archive_price_per_gb
                    .context("Archive pricing is unavailable")?,
                archive_bytes,
            ),
            OutputRequest::Ipfs => (
                pricing
                    .pin_price_per_gb
                    .context("IPFS pricing is unavailable")?,
                pin_bytes,
            ),
        };
        total = total
            .checked_add((u128::from(rate) * u128::from(bytes)).div_ceil(1024 * 1024 * 1024))
            .context("Price overflow")?;
    }
    Ok((
        u64::try_from(total)?,
        if specification
            .outputs
            .iter()
            .any(|o| matches!(o, OutputRequest::Archive { .. }))
        {
            archive_bytes
        } else {
            pin_bytes
        },
    ))
}

/// An archive build stages blobs, writes the archive, then checksums and
/// imports it. Only the first two report bytes, so they share this much of the
/// range and the rest is reached when the archive becomes ready. Staging 1 GiB
/// of incompressible media took about a tenth as long as writing it; the
/// import is bound by how fast the disk flushes and ranged far wider.
const ARCHIVE_STAGED_PERCENT: u64 = 5;
const ARCHIVE_WRITTEN_PERCENT: u64 = 75;
const ARCHIVE_PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

struct ArchiveProgress {
    content_bytes: u64,
    staged_bytes: AtomicU64,
    archived_bytes: Arc<AtomicU64>,
}

impl ArchiveProgress {
    fn new(manifest: &Manifest) -> Self {
        Self {
            content_bytes: manifest
                .items
                .iter()
                .flat_map(|i| &i.assets)
                .filter(|a| a.sha256.is_some())
                .filter_map(|a| a.size_bytes)
                .fold(0, u64::saturating_add),
            staged_bytes: AtomicU64::new(0),
            archived_bytes: Arc::default(),
        }
    }

    fn percent(&self) -> u8 {
        if self.content_bytes == 0 {
            return 0;
        }
        // The counters can pass the content size: tar counts its headers too.
        let share = |bytes: &AtomicU64, percent: u64| {
            let done = bytes.load(Ordering::Relaxed).min(self.content_bytes);
            u128::from(done) * u128::from(percent) / u128::from(self.content_bytes)
        };
        let percent = share(&self.staged_bytes, ARCHIVE_STAGED_PERCENT)
            + share(
                &self.archived_bytes,
                ARCHIVE_WRITTEN_PERCENT - ARCHIVE_STAGED_PERCENT,
            );
        u8::try_from(percent).expect("Archive progress stays within its range")
    }
}

/// Stores the build's progress whenever its percentage moves off the zero the
/// build started from. That bounds the writes of one build to one per
/// percentage point. A failed write is retried on the next tick: the value is
/// advisory and the heartbeat decides whether the operation goes on.
async fn report_archive_progress(
    db: &dyn Database,
    claim: &Claim,
    progress: &ArchiveProgress,
) -> Infallible {
    let mut interval = time::interval(ARCHIVE_PROGRESS_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut reported = 0;
    loop {
        interval.tick().await;
        let percent = progress.percent();
        if reported == percent {
            continue;
        }
        match db.progress(claim, Progress::Archiving { percent }).await {
            Ok(()) => reported = percent,
            Err(error) => debug!(%error, "Failed to store archive progress"),
        }
    }
}

pub async fn build_archive(state: &AppState, claim: &Claim) -> Result<()> {
    let context = state.db.context(claim).await?;
    let archive: Archive = serde_json::from_value(context["archive"].clone())?;
    let backup: Backup = serde_json::from_value(
        state
            .db
            .get(Resource::Backup, &claim.owner_id, &archive.backup_id)
            .await?
            .context("Backup missing")?,
    )?;
    let digest = backup.manifest_sha256.as_deref().context(
        "Legacy backup has no captured manifest; create a fresh snapshot to generate an archive",
    )?;
    let raw = state.storage.read(digest).await?;
    let manifest: Manifest = serde_json::from_slice(&raw)?;
    let staging = state.storage.stage(claim).await?;
    let contents = staging.join("contents");
    fs::create_dir_all(&contents).await?;
    // A retried archive starts over from the progress of its failed attempt.
    state
        .db
        .progress(claim, Progress::Archiving { percent: 0 })
        .await?;
    let progress = ArchiveProgress::new(&manifest);
    let build = async {
        for asset in manifest.items.iter().flat_map(|i| &i.assets) {
            let Some(digest) = asset.sha256.as_deref() else {
                continue;
            };
            let target = contents.join(&asset.path);
            anyhow::ensure!(
                Path::new(&asset.path)
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_))),
                "Invalid manifest path"
            );
            fs::create_dir_all(target.parent().context("Missing parent")?).await?;
            let copied = fs::copy(state.storage.blob_path(digest)?, target).await?;
            progress.staged_bytes.fetch_add(copied, Ordering::Relaxed);
        }
        fs::write(contents.join("manifest.json"), &raw).await?;
        state
            .storage
            .build_and_import_archive(
                state.db.as_ref(),
                claim,
                contents.clone(),
                archive.format,
                state.shutdown_flag.clone(),
                progress.archived_bytes.clone(),
            )
            .await
    };
    let blob = tokio::select! {
        blob = build => blob?,
        never = report_archive_progress(state.db.as_ref(), claim, &progress) => match never {},
    };
    state.db.progress(claim, Progress::Archived(blob)).await?;
    fs::remove_dir_all(staging).await.ok();
    Ok(())
}

#[cfg(test)]
mod percent_tests {
    use super::*;

    fn progress(content_bytes: u64, staged_bytes: u64, archived_bytes: u64) -> ArchiveProgress {
        ArchiveProgress {
            content_bytes,
            staged_bytes: AtomicU64::new(staged_bytes),
            archived_bytes: Arc::new(AtomicU64::new(archived_bytes)),
        }
    }

    #[test]
    fn weighs_staging_and_writing_and_leaves_the_rest_for_the_import() {
        assert_eq!(progress(1000, 0, 0).percent(), 0);
        assert_eq!(progress(1000, 600, 0).percent(), 3);
        assert_eq!(progress(1000, 1000, 0).percent(), 5);
        assert_eq!(progress(1000, 1000, 500).percent(), 40);
        assert_eq!(progress(1000, 1000, 1000).percent(), 75);
    }

    #[test]
    fn rounds_down_so_a_stage_completes_only_with_its_last_byte() {
        assert_eq!(progress(1000, 999, 0).percent(), 4);
        assert_eq!(progress(1000, 1000, 999).percent(), 74);
    }

    #[test]
    fn clamps_counters_that_pass_the_content_size() {
        assert_eq!(progress(1000, 2000, u64::MAX).percent(), 75);
        assert_eq!(progress(u64::MAX, u64::MAX, u64::MAX).percent(), 75);
    }

    #[test]
    fn reports_nothing_for_an_archive_without_content() {
        assert_eq!(progress(0, 0, 4096).percent(), 0);
    }
}

#[cfg(test)]
mod report_archive_progress_tests {
    use super::*;
    use crate::server::database::mock::MockDatabase;

    fn claim() -> Claim {
        let now = Utc::now();
        serde_json::from_value(serde_json::json!({
            "operation": {
                "id": "op", "kind": "archive", "target_id": "archive", "state": "running",
                "attempts": 1, "created_at": now, "updated_at": now,
            },
            "owner_id": "owner", "lease_token": "lease", "plan": [],
        }))
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn stores_each_change_once_and_retries_a_failed_write() {
        let db = MockDatabase::default();
        let claim = claim();
        let progress = ArchiveProgress {
            content_bytes: 100,
            staged_bytes: AtomicU64::new(0),
            archived_bytes: Arc::default(),
        };
        let steps = async {
            // Ticks without a change off the starting zero store nothing.
            time::sleep(ARCHIVE_PROGRESS_INTERVAL * 5 / 2).await;
            assert!(db.archive_progress.lock().unwrap().is_empty());

            progress.staged_bytes.store(100, Ordering::Relaxed);
            time::sleep(ARCHIVE_PROGRESS_INTERVAL * 2).await;
            assert_eq!(*db.archive_progress.lock().unwrap(), [5]);

            db.fail_archive_progress.store(true, Ordering::Relaxed);
            progress.archived_bytes.store(50, Ordering::Relaxed);
            time::sleep(ARCHIVE_PROGRESS_INTERVAL).await;
            assert_eq!(*db.archive_progress.lock().unwrap(), [5]);

            db.fail_archive_progress.store(false, Ordering::Relaxed);
            time::sleep(ARCHIVE_PROGRESS_INTERVAL).await;
            assert_eq!(*db.archive_progress.lock().unwrap(), [5, 40]);
        };

        tokio::select! {
            () = steps => {}
            never = report_archive_progress(&db, &claim, &progress) => match never {},
        }
    }
}

#[cfg(test)]
mod build_archive_tests {
    use std::sync::Arc;

    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::server::archive::ARCHIVE_INTERRUPTED_BY_SHUTDOWN;
    use crate::server::database::mock::{MockDatabase, state};

    async fn fixture(path: &Path, format: ArchiveFormat) -> (AppState, Arc<MockDatabase>, Claim) {
        let now = Utc::now();
        let media = b"archive media";
        let media_digest = format!("{:x}", Sha256::digest(media));
        let manifest = serde_json::to_vec(&json!({
            "version": 1, "backup_id": "snapshot", "created_at": now, "provenance": "observed",
            "items": [{
                "id": "item", "backup_id": "snapshot", "state": "ready",
                "chain_id": "eip155:1", "contract_address": "contract", "token_id": "1",
                "assets": [{
                    "id": "asset", "item_id": "item", "role": "image", "path": "assets/image",
                    "sha256": media_digest, "size_bytes": media.len(), "state": "ready",
                }],
            }],
        }))
        .unwrap();
        let digest = format!("{:x}", Sha256::digest(&manifest));
        let blobs = path.join("blobs");
        fs::create_dir(&blobs).await.unwrap();
        fs::write(blobs.join(media_digest), media).await.unwrap();
        fs::write(blobs.join(&digest), manifest).await.unwrap();
        let db = Arc::new(MockDatabase {
            document: Some(json!({
                "id": "snapshot", "created_at": now, "updated_at": now, "state": "ready",
                "nft_count": 1, "captured_count": 1, "failed_count": 0, "archives": [],
                "pin_sets": [], "manifest_sha256": digest, "provenance": "observed",
            })),
            operation_context: std::sync::Mutex::new(Some(json!({ "archive": {
                "id": "archive", "backup_id": "snapshot", "created_at": now, "state": "running",
                "format": format,
            }}))),
            ..Default::default()
        });
        let claim = serde_json::from_value(json!({
            "operation": {
                "id": "op", "kind": "archive", "target_id": "archive", "state": "running",
                "attempts": 1, "created_at": now, "updated_at": now,
            },
            "owner_id": "owner", "lease_token": "lease", "plan": [],
        }))
        .unwrap();
        (state(db.clone(), path), db, claim)
    }

    async fn assert_published_archive(format: ArchiveFormat, signature: &[u8]) {
        let directory = tempfile::tempdir().unwrap();
        let (state, db, claim) = fixture(directory.path(), format).await;

        build_archive(&state, &claim).await.unwrap();

        let blobs = db.blobs.lock().unwrap().clone();
        assert_eq!(blobs.len(), 1);
        let blob = &blobs[0];
        let bytes = fs::read(directory.path().join(&blob.storage_key))
            .await
            .unwrap();
        assert!(bytes.starts_with(signature));
        let digest = format!("{:x}", Sha256::digest(&bytes));
        assert_eq!(blob.sha256, digest);
        assert_eq!(blob.storage_key, format!("blobs/{digest}"));
        assert_eq!(blob.size_bytes, bytes.len() as u64);
        assert!(!directory.path().join("staging/op/lease").exists());
        // A build resets the progress of an earlier attempt before it reports any.
        assert_eq!(db.archive_progress.lock().unwrap()[0], 0);
        assert!(db.archive_progress.lock().unwrap().is_sorted());
    }

    #[tokio::test]
    async fn publishes_zip_under_the_sha256_of_its_stored_bytes() {
        assert_published_archive(ArchiveFormat::Zip, b"PK\x03\x04").await;
    }

    #[tokio::test]
    async fn publishes_tar_gz_under_the_sha256_of_its_stored_bytes() {
        assert_published_archive(ArchiveFormat::TarGz, b"\x1f\x8b").await;
    }

    #[tokio::test]
    async fn interrupted_archive_build_does_not_register_a_blob() {
        let directory = tempfile::tempdir().unwrap();
        let (state, db, claim) = fixture(directory.path(), ArchiveFormat::TarGz).await;
        state.shutdown_flag.store(true, Ordering::Relaxed);

        let error = build_archive(&state, &claim).await.unwrap_err();

        assert!(error.to_string().contains(ARCHIVE_INTERRUPTED_BY_SHUTDOWN));
        assert!(db.blobs.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod estimate_price_tests {
    use super::*;
    #[test]
    fn charges_atomic_units_proportionally_and_excludes_non_ipfs_assets_from_pinning() {
        let pricing = crate::server::x402::PricingConfig {
            archive_price_per_gb: Some(1_000_000),
            pin_price_per_gb: Some(2_000_000),
        };
        let mut specification = Specification {
            nfts: vec![],
            outputs: vec![OutputRequest::Ipfs],
        };
        let mut item = new_item(
            "",
            Nft {
                chain_id: "eip155:1".into(),
                contract_address: String::new(),
                token_id: "1".into(),
            },
        );
        item.assets.push(Asset {
            id: String::new(),
            item_id: String::new(),
            role: "content".into(),
            source_uri: Some("https://example.com/a".into()),
            filename: None,
            fallback_filename: None,
            observed_at: None,
            path: String::new(),
            sha256: None,
            cid: None,
            size_bytes: Some(1024 * 1024 * 1024),
            state: State::Queued,
            error: None,
        });
        item.assets.push(Asset {
            id: String::new(),
            item_id: String::new(),
            role: "content".into(),
            source_uri: Some("ipfs://cid/file".into()),
            filename: None,
            fallback_filename: None,
            observed_at: None,
            path: String::new(),
            sha256: None,
            cid: Some("cid".into()),
            size_bytes: Some(1024),
            state: State::Queued,
            error: None,
        });
        // The pin is charged for the whole root CID, not the 1024 byte file.
        let pins = BTreeMap::from([("cid".to_string(), 4096)]);
        assert_eq!(
            estimate_price(&pricing, &specification, &[item.clone()], &pins).unwrap(),
            (8, 4096)
        );
        let error = estimate_price(&pricing, &specification, &[item.clone()], &BTreeMap::new());
        assert_eq!(error.unwrap_err().to_string(), "Pin size is unavailable");
        let mut shared = item.clone();
        shared.assets.push(shared.assets[1].clone());
        shared.assets[2].source_uri = Some("ipfs://cid/other".into());
        assert_eq!(
            estimate_price(&pricing, &specification, &[shared], &pins).unwrap(),
            (8, 4096)
        );
        specification.outputs.push(OutputRequest::Archive {
            format: ArchiveFormat::Zip,
            retention_days: Some(3),
        });
        assert_eq!(
            estimate_price(&pricing, &specification, &[item.clone()], &pins).unwrap(),
            (1_000_009, 1024 * 1024 * 1024 + 1024)
        );
        specification.outputs.remove(0);
        assert_eq!(
            estimate_price(&pricing, &specification, &[item], &BTreeMap::new()).unwrap(),
            (1_000_001, 1024 * 1024 * 1024 + 1024)
        );
    }
}

#[cfg(test)]
mod pin_sizes_tests {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::ipfs::config::IpfsGatewayType;

    // IKB Cachet de Garantie links each 15 MB image as a file inside one
    // directory, and pinning that link pins the directory's 1.5 GB.
    #[tokio::test]
    async fn sizes_the_whole_ikb_directory_for_tokens_linking_files_inside_it() {
        const DIRECTORY: &str = "QmXSSmNpkRLhWmDEQEZoLqyfg5zzvEriAvsbDyc6iLcgac";
        let block = include_bytes!("../../tests/fixtures/ikb_image_directory.dagpb");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{DIRECTORY}")))
            .and(query_param("format", "raw"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(&block[..], "application/vnd.ipld.raw"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        let nft = Nft {
            chain_id: "eip155:1".into(),
            contract_address: "0x80f1ed6a1ac694317dc5719db099a440627d1ea7".into(),
            token_id: "0".into(),
        };
        let mut item = new_item("", nft);
        for edition in 0..2 {
            let uri = format!("https://ipfs.io/ipfs/{DIRECTORY}/{edition}.png");
            item.assets.push(Asset {
                id: String::new(),
                item_id: String::new(),
                role: "image".into(),
                cid: extract_ipfs_cid(&uri),
                source_uri: Some(uri),
                filename: None,
                fallback_filename: None,
                observed_at: None,
                path: String::new(),
                sha256: None,
                size_bytes: Some(15_179_310),
                state: State::Queued,
                error: None,
            });
        }
        assert_eq!(
            pin_sizes(&client, &[item]).await.unwrap(),
            BTreeMap::from([(DIRECTORY.to_string(), 1_533_057_445)])
        );
    }
}

#[cfg(test)]
mod is_remote_source_tests {
    use super::*;

    #[test]
    fn accepts_remote_content_locations_without_userinfo() {
        for uri in [
            "https://nft.example/metadata?id=42",
            "ipfs://cid/metadata.json",
            "ar://transaction/metadata",
            "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/42.json",
        ] {
            assert!(is_remote_source(uri));
        }
        for uri in [
            "data:application/json,{}",
            "{}",
            "file:///tmp/metadata",
            "https://user:secret@example.com/",
            "https://example.com/\0",
        ] {
            assert!(!is_remote_source(uri));
        }
    }

    #[test]
    fn bounds_the_uri_in_bytes() {
        let prefix = "https://nft.example/";
        let mut uri = format!("{prefix}{}", "x".repeat(8_000 - prefix.len()));
        assert!(is_remote_source(&uri));
        uri.push('x');
        assert!(!is_remote_source(&uri));
    }
}

#[cfg(test)]
mod capture_tests {
    use std::sync::Arc;

    use alloy_sol_types::SolValue;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::chain::tezos::rpc_fixture::*;
    use crate::server::database::mock::{MockDatabase, state};

    #[tokio::test]
    async fn captures_tezos_tokens_at_one_block_per_configured_chain() {
        const MAINNET: &str = "tezos:NetXdQprcVkpaWU";
        const GHOSTNET: &str = "tezos:NetXnHfVqm9iesp";
        let directory = tempfile::tempdir().unwrap();
        let mainnet = MockServer::start().await;
        let ghostnet = MockServer::start().await;
        head(BLOCK).mount(&mainnet).await;
        script(BLOCK, CONTRACT, 42).mount(&mainnet).await;
        key(BLOCK, 42, 0, &metadata_uri("mainnet 0"))
            .mount(&mainnet)
            .await;
        key(BLOCK, 42, 1, &metadata_uri("mainnet 1"))
            .mount(&mainnet)
            .await;
        head(NEXT_BLOCK).mount(&ghostnet).await;
        script(NEXT_BLOCK, CONTRACT, 42).mount(&ghostnet).await;
        key(NEXT_BLOCK, 42, 0, &metadata_uri("ghostnet 0"))
            .mount(&ghostnet)
            .await;

        let nfts = [(MAINNET, "0"), (MAINNET, "1"), (GHOSTNET, "0")].map(|(chain, id)| Nft {
            chain_id: chain.into(),
            contract_address: CONTRACT.into(),
            token_id: id.into(),
        });
        let items = nfts.clone().map(|nft| new_item("snapshot", nft));
        let db = Arc::new(MockDatabase {
            document: Some(json!({
                "id": "snapshot", "created_at": Utc::now(), "updated_at": Utc::now(),
                "state": "running", "nft_count": 3, "captured_count": 0, "failed_count": 0,
                "archives": [], "pin_sets": [], "operation_id": "op",
                "manifest_sha256": null, "provenance": "observed"
            })),
            operation_context: std::sync::Mutex::new(Some(json!({"items": items}))),
            ..Default::default()
        });
        let mut state = state(db.clone(), directory.path());
        Arc::make_mut(&mut state.chain_config).0.extend([
            (MAINNET.into(), mainnet.uri()),
            (GHOSTNET.into(), ghostnet.uri()),
        ]);
        let claim: Claim = serde_json::from_value(json!({
            "operation": {"id": "op", "kind": "capture", "target_id": "snapshot",
                "state": "running", "attempts": 1, "created_at": Utc::now(), "updated_at": Utc::now()},
            "owner_id": "owner", "lease_token": "lease",
            "specification": {"nfts": nfts, "outputs": [{"type": "archive", "format": "zip"}]},
            "plan": []
        })).unwrap();

        capture(&state, &claim).await.unwrap();
        let blobs = db.blobs.lock().unwrap().clone();
        assert_eq!(blobs.len(), 4); // Three metadata blobs plus the manifest.
        let manifest_bytes = state
            .storage
            .read(&blobs.last().unwrap().sha256)
            .await
            .unwrap();
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes).unwrap();
        let item = manifest.items.last().unwrap();
        assert_eq!(item.nft.chain_id, GHOSTNET);
        assert_eq!(item.block_reference.as_deref(), Some(NEXT_BLOCK));
    }

    async fn capture_failure(metadata_status: u16, asset_status: u16) -> (Item, bool, String) {
        let directory = tempfile::tempdir().unwrap();
        let server = MockServer::start().await;
        let uri = format!("{}/metadata?api_key=metadata-secret", server.uri());
        Mock::given(method("POST"))
            .and(path("/rpc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": 0,
                "result": format!("0x{}", hex::encode(uri.abi_encode()))
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/metadata"))
            .respond_with(ResponseTemplate::new(metadata_status).set_body_json(json!({
                "image": format!("{}/image.png?api_key=asset-secret", server.uri())
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/image.png"))
            .respond_with(ResponseTemplate::new(asset_status))
            .mount(&server)
            .await;

        let item = new_item(
            "snapshot",
            Nft {
                chain_id: "eip155:1".into(),
                contract_address: "0x00000000000000000000000000000000000000ab".into(),
                token_id: "42".into(),
            },
        );
        let db = Arc::new(MockDatabase {
            document: Some(json!({
                "id": "snapshot", "created_at": Utc::now(), "updated_at": Utc::now(),
                "state": "running", "nft_count": 1, "captured_count": 0, "failed_count": 0,
                "archives": [], "pin_sets": [], "operation_id": "op",
                "manifest_sha256": null, "provenance": "observed"
            })),
            operation_context: std::sync::Mutex::new(Some(json!({"items": [item]}))),
            ..Default::default()
        });
        let mut state = state(db.clone(), directory.path());
        Arc::make_mut(&mut state.chain_config).0.insert(
            "eip155:1".into(),
            format!("{}/rpc?api_key=rpc-secret", server.uri()),
        );
        let claim: Claim = serde_json::from_value(json!({
            "operation": {"id": "op", "kind": "capture", "target_id": "snapshot",
                "state": "running", "attempts": 1, "created_at": Utc::now(),
                "updated_at": Utc::now(), "error": null},
            "owner_id": "owner", "lease_token": "lease",
            "specification": {"nfts": [], "outputs": [{"type": "archive", "format": "zip"}]},
            "plan": []
        }))
        .unwrap();
        let succeeded = capture(&state, &claim).await.is_ok();
        let context = db.operation_context.lock().unwrap();
        let item = serde_json::from_value(context.as_ref().unwrap()["items"][0].clone()).unwrap();
        assert!(!serde_json::to_string(&item).unwrap().contains("rpc-secret"));
        (item, succeeded, server.uri())
    }

    #[tokio::test]
    async fn persists_metadata_failure_details_without_endpoint_credentials() {
        let (item, succeeded, origin) = capture_failure(404, 200).await;
        assert!(!succeeded);
        assert_eq!(item.state, State::Failed);
        assert_eq!(
            item.metadata_uri,
            Some(format!("{origin}/metadata?api_key=metadata-secret"))
        );
        let error = item.error.unwrap();
        assert_eq!(error.code, "metadata_capture_failed");
        assert!(error.message.contains("404 Not Found"));
        assert!(!error.message.contains("[redacted URL]"));
        assert!(!error.message.contains("secret"));
        assert!(!error.message.contains("127.0.0.1"));
    }

    #[tokio::test]
    async fn persists_asset_failure_details_without_endpoint_credentials() {
        let (item, succeeded, origin) = capture_failure(200, 403).await;
        assert!(succeeded);
        assert_eq!(item.state, State::Partial);
        let image = item
            .assets
            .iter()
            .find(|asset| asset.role == "image")
            .unwrap();
        assert_eq!(
            image.source_uri,
            Some(format!("{origin}/image.png?api_key=asset-secret"))
        );
        let error = image.error.as_ref().unwrap();
        assert_eq!(error.code, "asset_capture_failed");
        assert!(error.message.contains("403 Forbidden"));
        assert!(!error.message.contains("[redacted URL]"));
        assert!(!error.message.contains("secret"));
        assert!(!error.message.contains("127.0.0.1"));
    }
}

#[cfg(test)]
mod quote_tests {
    use std::sync::Arc;

    use serde_json::json;
    use wiremock::MockServer;

    use super::*;
    use crate::chain::tezos::rpc_fixture::*;
    use crate::server::database::mock::{MockDatabase, state};
    use crate::server::x402::X402Config;

    #[tokio::test]
    async fn shares_tezos_discovery_for_new_quote_items_and_reuses_existing_items() {
        const CHAIN: &str = "tezos:NetXdQprcVkpaWU";
        let directory = tempfile::tempdir().unwrap();
        let server = MockServer::start().await;
        head(NEXT_BLOCK).mount(&server).await;
        script(NEXT_BLOCK, CONTRACT, 42).mount(&server).await;
        key(NEXT_BLOCK, 42, 0, &metadata_uri("new 0"))
            .mount(&server)
            .await;
        key(NEXT_BLOCK, 42, 1, &metadata_uri("new 1"))
            .mount(&server)
            .await;

        let nfts = ["0", "1", "2"].map(|id| Nft {
            chain_id: CHAIN.into(),
            contract_address: CONTRACT.into(),
            token_id: id.into(),
        });
        let mut saved = new_item("snapshot", nfts[2].clone());
        saved.state = State::Ready;
        saved.block_reference = Some(BLOCK.into());
        let db = Arc::new(MockDatabase {
            operation_context: std::sync::Mutex::new(Some(json!({"items": [saved]}))),
            ..Default::default()
        });
        let mut state = state(db.clone(), directory.path());
        Arc::make_mut(&mut state.chain_config)
            .0
            .insert(CHAIN.into(), server.uri());
        state.x402_config = Some(X402Config::compile(serde_json::from_value(json!({
            "asset_symbol": "USDC", "base_url": "https://nftbk.example",
            "recipient_address": "0x0000000000000000000000000000000000000002",
            "max_timeout_seconds": 300,
            "facilitator": {"url": "https://facilitator.example", "network": "eip155:84532"},
            "pricing": {"archive_price_per_gb": "0.1"}
        })).unwrap()).unwrap());
        let claim: Claim = serde_json::from_value(json!({
            "operation": {"id": "op", "kind": "quote", "target_id": "quote",
                "state": "running", "attempts": 1, "created_at": Utc::now(), "updated_at": Utc::now()},
            "owner_id": "owner", "lease_token": "lease",
            "specification": {"nfts": nfts, "outputs": [{"type": "archive", "format": "zip"}]},
            "plan": []
        })).unwrap();

        quote(&state, &claim).await.unwrap();
        assert_eq!(db.blobs.lock().unwrap().len(), 2);
    }
}

#[cfg(test)]
mod observe_tests {
    use std::sync::Arc;

    use alloy_sol_types::SolValue;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::server::database::mock::{MockDatabase, state};

    #[tokio::test]
    async fn retains_original_metadata_and_html_filename_instructions() {
        let directory = tempfile::tempdir().unwrap();
        let db = Arc::new(MockDatabase::default());
        let mut state = state(db.clone(), directory.path());
        let server = MockServer::start().await;
        let uri = format!("{}/metadata", server.uri());
        Mock::given(method("POST")).and(path("/rpc")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":0,"result":format!("0x{}",hex::encode(uri.abi_encode()))}))).mount(&server).await;
        let original=br#"{ "unknown": {"must":"survive"}, "animation_url":"https://example.com/art", "animation_details":{"format":"html"} }"#;
        Mock::given(method("GET"))
            .and(path("/metadata"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(original.as_slice()))
            .expect(1)
            .mount(&server)
            .await;
        Arc::make_mut(&mut state.chain_config)
            .0
            .insert("eip155:1".into(), format!("{}/rpc", server.uri()));
        let mut item = new_item(
            "snapshot",
            Nft {
                chain_id: "eip155:1".into(),
                contract_address: "0x00000000000000000000000000000000000000ab".into(),
                token_id: "42".into(),
            },
        );
        let claim:Claim=serde_json::from_value(json!({"operation":{"id":"op","kind":"capture","target_id":"snapshot","state":"running","attempts":1,"created_at":Utc::now(),"updated_at":Utc::now(),"error":null},"owner_id":"owner","lease_token":"lease","specification":null,"plan":[]})).unwrap();
        observe(&state, &claim, &mut item).await.unwrap();
        let raw = state
            .storage
            .read(item.metadata_sha256.as_deref().unwrap())
            .await
            .unwrap();
        assert_eq!(raw, original);
        assert_eq!(item.assets.len(), 2);
        assert_eq!(item.assets[1].filename.as_deref(), Some("index.html"));
        assert_eq!(item.assets[1].role, "animation");
        assert_eq!(db.blobs.lock().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod observe_with_tests {
    use super::*;
    use crate::server::database::mock::{MockDatabase, state};
    use alloy_sol_types::SolValue;
    use serde_json::json;
    use std::sync::Arc;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[tokio::test]
    async fn retains_only_the_source_uri_when_metadata_is_invalid() {
        let directory = tempfile::tempdir().unwrap();
        let db = Arc::new(MockDatabase::default());
        let mut state = state(db.clone(), directory.path());
        let server = MockServer::start().await;
        let uri = format!("{}/metadata", server.uri());
        Mock::given(method("POST")).and(path("/rpc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0","id":0,"result":format!("0x{}",hex::encode(uri.abi_encode()))})))
            .mount(&server).await;
        Mock::given(method("GET"))
            .and(path("/metadata"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<html>upstream failure</html>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Arc::make_mut(&mut state.chain_config)
            .0
            .insert("eip155:1".into(), format!("{}/rpc", server.uri()));
        let mut item = new_item(
            "snapshot",
            Nft {
                chain_id: "eip155:1".into(),
                contract_address: "0x00000000000000000000000000000000000000ab".into(),
                token_id: "42".into(),
            },
        );
        let claim:Claim = serde_json::from_value(json!({"operation":{"id":"op","kind":"capture","target_id":"snapshot","state":"running","attempts":1,"created_at":Utc::now(),"updated_at":Utc::now(),"error":null},"owner_id":"owner","lease_token":"lease","specification":null,"plan":[]})).unwrap();
        assert!(observe(&state, &claim, &mut item).await.is_err());
        assert_eq!(item.metadata_uri, Some(uri));
        assert!(item.metadata_sha256.is_none());
        assert!(item.observed_at.is_none());
        assert!(item.assets.is_empty());
        assert!(db.blobs.lock().unwrap().is_empty());
    }
}
