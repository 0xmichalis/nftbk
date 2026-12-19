use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use serde::{Deserialize, Serialize};
use tezos_contract::{BigMap, ContractFetcher, Error as ContractError};
use tezos_core::Tezos;
use tezos_core::types::encoded::{ContractHash, Encoded, ScriptExprHash};
use tezos_core::types::number::Int;
use tezos_michelson::michelson::{Michelson, data};
use tezos_rpc::Error as RpcError;
use tezos_rpc::client::TezosRpc;
use tezos_rpc::http::default::HttpClient as TezosHttpClient;
use tezos_rpc::models::block::BlockId;
use tokio::sync::OnceCell;
use tracing::debug;

use crate::chain::common::ContractTokenId;
use crate::chain::id::canonical_chain_id;
use crate::chain::{ContractTokenInfo, NFTChainProcessor};
use crate::content::Options;
use crate::content::extra::fisherman::fetch_fisherman;
use crate::errors::endpoint_host;
use crate::ipfs::IpfsPinningProvider;
use crate::types::StorageConfig;
use crate::url::resolve_url;

#[derive(Debug, Serialize, Deserialize)]
pub struct NFTMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub image: Option<String>,
    pub tags: Option<Vec<String>>,
    #[serde(rename = "artifactUri")]
    pub artifact_uri: Option<String>,
    #[serde(rename = "displayUri")]
    pub display_uri: Option<String>,
    #[serde(rename = "thumbnailUri")]
    pub thumbnail_uri: Option<String>,
    pub formats: Option<Vec<NFTFormat>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NFTFormat {
    pub uri: String,
    #[serde(rename = "fileName", default)]
    pub file_name: String,
}

pub struct TezosChainProcessor {
    pub rpc: TezosRpc<TezosHttpClient>,
    pub output_path: Option<PathBuf>,
    pub ipfs_pinning_providers: Vec<Box<dyn IpfsPinningProvider>>,
    pub http_client: crate::httpclient::HttpClient,
}

impl TezosChainProcessor {
    pub fn new(
        rpc_url: &str,
        storage_config: StorageConfig,
        max_content_request_retries: u32,
    ) -> anyhow::Result<Self> {
        let rpc = TezosRpc::<TezosHttpClient>::new(rpc_url.to_string());
        let ipfs_pinning_providers: Vec<Box<dyn IpfsPinningProvider>> = storage_config
            .ipfs_pinning_configs
            .iter()
            .map(|config| config.create_provider())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            rpc,
            output_path: storage_config.output_path,
            ipfs_pinning_providers,
            http_client: crate::httpclient::HttpClient::new()
                .with_max_retries(max_content_request_retries),
        })
    }

    async fn discover(&self, address: ContractHash, block: Option<&BlockId>) -> Result<BigMap> {
        let contract = self
            .rpc
            .contract_at(address, block)
            .await
            .map_err(contract_error)
            .context("Could not discover Tezos token metadata")?;
        contract
            .storage()
            .big_maps()
            .get_by_name("token_metadata")
            .cloned()
            .context("Contract does not have token_metadata big map")
    }

    async fn token_uri(
        &self,
        map: &BigMap,
        token_id: Int,
        block: Option<&BlockId>,
    ) -> Result<String> {
        let key = big_map_key(map, token_id).context("Could not read Tezos token metadata")?;
        // BigMap::get_value POSTs to .../normalized, which TzKT's public RPC
        // rejects at any block but head. The GET form serves any block and
        // returns the same Micheline for TZIP-12's pair nat (map string bytes).
        let mut request = self.rpc.get_big_map_value(map.id, &key);
        if let Some(block) = block {
            request = request.block_id(block);
        }
        let value = request
            .send()
            .await
            .map_err(rpc_error)
            .context("Could not read Tezos token metadata")?;

        // Convert to JSON to access the raw hex string
        let json_value = serde_json::to_value(value)?;
        Ok(get_uri_from_token_metadata(&json_value).unwrap_or_default())
    }
}

#[async_trait::async_trait]
impl NFTChainProcessor for TezosChainProcessor {
    type Metadata = NFTMetadata;
    type ContractTokenId = ContractTokenId;
    type RpcClient = tezos_rpc::client::TezosRpc<TezosHttpClient>;

    async fn fetch_metadata(&self, token_uri: &str) -> anyhow::Result<Self::Metadata> {
        debug!("Fetching metadata from {}", endpoint_host(token_uri));
        let bytes = self.http_client.fetch(token_uri).await?;
        let metadata: NFTMetadata = serde_json::from_slice(&bytes)?;
        Ok(metadata)
    }

    fn collect_urls(metadata: &Self::Metadata) -> Vec<(String, Options)> {
        let mut urls_to_download = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let nft_name = metadata.name.as_deref().unwrap_or("untitled");

        // Add URIs from formats array with their filenames
        if let Some(formats) = &metadata.formats {
            for format in formats {
                if format.uri.is_empty() {
                    continue;
                }
                let file_name = if format.file_name.is_empty() {
                    nft_name.to_string()
                } else {
                    format.file_name.clone()
                };
                if seen.insert(format.uri.clone()) {
                    urls_to_download.push((
                        format.uri.clone(),
                        Options {
                            fallback_filename: Some(file_name),
                            overriden_filename: None,
                        },
                    ));
                }
            }
        }

        // Helper function to add non-empty URLs
        let mut add_if_not_empty = |url: &Option<String>, name: &str| {
            if let Some(url) = url
                && !url.is_empty()
                && seen.insert(url.clone())
            {
                urls_to_download.push((
                    url.clone(),
                    Options {
                        fallback_filename: Some(name.to_string()),
                        overriden_filename: None,
                    },
                ));
            }
        };

        add_if_not_empty(&metadata.image, "image");
        add_if_not_empty(&metadata.artifact_uri, "artifact");
        add_if_not_empty(&metadata.display_uri, "display");
        add_if_not_empty(&metadata.thumbnail_uri, "thumbnail");

        urls_to_download
    }

    async fn fetch_extra_content(
        &self,
        token: &ContractTokenId,
        output_path: &Path,
        metadata: &NFTMetadata,
    ) -> Result<Vec<PathBuf>> {
        fetch_contract_extras(token, output_path, metadata.artifact_uri.as_deref()).await
    }

    async fn get_uri(&self, token: &Self::ContractTokenId) -> anyhow::Result<String> {
        let address = token.address.as_str().try_into()?;
        let token_id = Int::from(token.token_id.as_str())?;
        let map = self.discover(address, None).await?;
        self.token_uri(&map, token_id, None).await
    }

    fn ipfs_pinning_providers(&self) -> &[Box<dyn IpfsPinningProvider>] {
        &self.ipfs_pinning_providers
    }

    fn http_client(&self) -> &crate::httpclient::HttpClient {
        &self.http_client
    }

    fn output_path(&self) -> Option<&std::path::Path> {
        self.output_path.as_deref()
    }
}

/// One configured Tezos RPC and its first successfully resolved head for an operation.
pub(crate) struct TezosSnapshot {
    processor: TezosChainProcessor,
    block: OnceCell<BlockId>,
    maps: Mutex<HashMap<String, Arc<OnceCell<BigMap>>>>,
    token_count: usize,
}

impl TezosSnapshot {
    pub(crate) fn new(
        rpc_url: &str,
        storage: StorageConfig,
        max_content_request_retries: u32,
        token_count: usize,
    ) -> Result<Self> {
        Ok(Self {
            processor: TezosChainProcessor::new(rpc_url, storage, max_content_request_retries)?,
            block: OnceCell::new(),
            maps: Mutex::new(HashMap::new()),
            token_count,
        })
    }

    pub(crate) fn block_reference(&self) -> Option<String> {
        self.block.get().map(BlockId::value)
    }

    fn map_slot(&self, address: &ContractHash) -> Arc<OnceCell<BigMap>> {
        let mut maps = self.maps.lock().expect("Tezos discovery lock poisoned");
        if let Some(slot) = maps.get(address.value()) {
            return Arc::clone(slot);
        }
        // Each observed token can consume at most one slot, even if discovery fails.
        assert!(
            maps.len() < self.token_count,
            "Tezos contract count exceeds the operation's token count"
        );
        let slot = Arc::new(OnceCell::new());
        maps.insert(address.value().to_owned(), Arc::clone(&slot));
        slot
    }
}

#[async_trait::async_trait]
impl NFTChainProcessor for TezosSnapshot {
    type Metadata = NFTMetadata;
    type ContractTokenId = ContractTokenId;
    type RpcClient = TezosRpc<TezosHttpClient>;

    async fn get_uri(&self, token: &ContractTokenId) -> Result<String> {
        let address = token.address.as_str().try_into()?;
        let token_id = Int::from(token.token_id.as_str())?;
        let block = self
            .block
            .get_or_try_init(|| async {
                let hash = self
                    .processor
                    .rpc
                    .get_block_hash()
                    .send()
                    .await
                    .map_err(rpc_error)
                    .context("Could not resolve Tezos head")?;
                // The SDK's BlockHash deserializer only checks the prefix and length.
                hash.to_bytes().context("Invalid Tezos block hash")?;
                Ok::<_, anyhow::Error>(BlockId::Hash(hash))
            })
            .await?;

        // The slot lock never spans I/O. Failed or cancelled discovery leaves
        // the cell empty so a later token can try it again at the same block.
        let slot = self.map_slot(&address);
        let map = slot
            .get_or_try_init(|| self.processor.discover(address, Some(block)))
            .await?;
        self.processor.token_uri(map, token_id, Some(block)).await
    }

    async fn fetch_metadata(&self, token_uri: &str) -> Result<NFTMetadata> {
        self.processor.fetch_metadata(token_uri).await
    }

    fn collect_urls(metadata: &NFTMetadata) -> Vec<(String, Options)> {
        TezosChainProcessor::collect_urls(metadata)
    }

    async fn fetch_extra_content(
        &self,
        token: &ContractTokenId,
        output_path: &Path,
        metadata: &NFTMetadata,
    ) -> Result<Vec<PathBuf>> {
        self.processor
            .fetch_extra_content(token, output_path, metadata)
            .await
    }

    fn ipfs_pinning_providers(&self) -> &[Box<dyn IpfsPinningProvider>] {
        self.processor.ipfs_pinning_providers()
    }

    fn http_client(&self) -> &crate::httpclient::HttpClient {
        self.processor.http_client()
    }

    fn output_path(&self) -> Option<&std::path::Path> {
        self.processor.output_path()
    }
}

pub(crate) async fn fetch_contract_extras(
    token: &impl ContractTokenInfo,
    output_path: &Path,
    artifact_url: Option<&str>,
) -> Result<Vec<PathBuf>> {
    if canonical_chain_id(token.chain_name()) == "tezos:NetXdQprcVkpaWU"
        && token.address() == "KT1UcASzQxiWprSmsvpStsxtAZzaRJWR78gz"
        && let Some(url) = artifact_url
    {
        return fetch_fisherman(
            output_path,
            token.address(),
            token.token_id(),
            &resolve_url(url),
        )
        .await;
    }
    Ok(Vec::new())
}

/// Hashes the packed token ID the way BigMap::get_value does.
fn big_map_key(map: &BigMap, token_id: Int) -> Result<ScriptExprHash> {
    let key: Michelson = data::int(token_id);
    let packed = key.pack(Some(&map.key_type))?;
    let hash = Tezos::default().get_crypto().blake2b(&packed, 32)?;
    Ok(ScriptExprHash::try_from(&hash)?)
}

fn contract_error(error: ContractError) -> anyhow::Error {
    match error {
        ContractError::Rpc { source } => rpc_error(source),
        other => other.into(),
    }
}

fn rpc_error(error: RpcError) -> anyhow::Error {
    match error {
        RpcError::HttpError { source } => source.without_url().into(),
        // RPC gateways may echo credential-bearing paths in their error bodies.
        RpcError::RpcErrorPlain { .. } | RpcError::RpcErrors(_) => {
            anyhow!("Tezos RPC rejected the request")
        }
        RpcError::ParsingError { source } => anyhow!(
            "Invalid Tezos RPC JSON at line {}, column {}",
            source.line(),
            source.column()
        ),
        other => other.into(),
    }
}

fn get_uri_from_token_metadata(json_value: &serde_json::Value) -> Option<String> {
    // Navigate to the seq_arr
    let seq_arr = json_value
        .as_object()
        .and_then(|obj| obj.get("args"))
        .and_then(|args| args.as_array())
        .and_then(|arr| arr.get(1))
        .and_then(|seq| seq.as_array())?;

    match seq_arr.len().cmp(&1) {
        std::cmp::Ordering::Equal => {
            // Standard case: single item, extract bytes
            seq_arr
                .first()
                .and_then(|elt| elt.as_object())
                .and_then(|elt_obj| elt_obj.get("args"))
                .and_then(|elt_args| elt_args.as_array())
                .and_then(|elt_arr| elt_arr.get(1))
                .and_then(|bytes_obj| bytes_obj.as_object())
                .and_then(|bytes_map| bytes_map.get("bytes"))
                .and_then(|bytes_val| bytes_val.as_str())
                .and_then(|hex_str| {
                    let bytes = hex::decode(hex_str).ok()?;
                    String::from_utf8(bytes).ok()
                })
        }
        std::cmp::Ordering::Greater => {
            // Multiple items: treat as key-value pairs
            let mut map = serde_json::Map::new();
            for elt in seq_arr {
                if let Some(obj) = elt.as_object() {
                    let args = obj.get("args").and_then(|a| a.as_array());
                    if let Some(args) = args
                        && args.len() == 2
                    {
                        let key = args[0].as_object().and_then(|b| {
                            if let Some(s) = b.get("string").and_then(|v| v.as_str()) {
                                Some(s.to_string())
                            } else if let Some(bytes) = b.get("bytes").and_then(|v| v.as_str()) {
                                hex::decode(bytes)
                                    .ok()
                                    .and_then(|bytes| String::from_utf8(bytes).ok())
                            } else {
                                None
                            }
                        });
                        let value = args[1]
                            .as_object()
                            .and_then(|b| b.get("bytes"))
                            .and_then(|v| v.as_str())
                            .and_then(|hex_str| hex::decode(hex_str).ok())
                            .and_then(|bytes| String::from_utf8(bytes).ok());
                        if let (Some(key), Some(value)) = (key, value) {
                            // Try to parse as JSON, otherwise store as string
                            if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&value)
                            {
                                map.insert(key, json_val);
                            } else {
                                map.insert(key, serde_json::Value::String(value));
                            }
                        }
                    }
                }
            }
            let json = serde_json::to_string(&map).ok()?;
            let base64 = base64::engine::general_purpose::STANDARD.encode(json);
            Some(format!("data:application/json;base64,{base64}"))
        }
        std::cmp::Ordering::Less => None,
    }
}

#[cfg(test)]
pub(crate) mod rpc_fixture {
    use base64::Engine;
    use serde_json::json;
    use wiremock::{
        Mock, MockBuilder, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    use super::StorageConfig;

    pub(crate) const HEAD_PATH: &str = "/chains/main/blocks/head/hash";
    pub(crate) const BLOCK: &str = "BLsqrZ5VimZ5ZJf4s256PH9JP4GAsKnaLsb8BxTkZJN2ijq77KA";
    pub(crate) const NEXT_BLOCK: &str = "BMSEPKx3ZwUP1yowNc9nu39SxQo4bsuCeybRyokCTDaoZxCw1B3";
    pub(crate) const CONTRACT: &str = "KT1RJ6PbjHpwc3M5rw5s2Nbmefwbuwbdxton";

    pub(super) fn storage() -> StorageConfig {
        StorageConfig {
            output_path: None,
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        }
    }

    pub(crate) fn head(block: &str) -> Mock {
        Mock::given(method("GET"))
            .and(path(HEAD_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(block))
            .expect(1)
    }

    pub(crate) fn script_request(block: &str, contract: &str) -> MockBuilder {
        Mock::given(method("POST"))
            .and(path(format!(
                "/chains/main/blocks/{block}/context/contracts/{contract}/script/normalized"
            )))
            .and(body_json(json!({"unparsing_mode": "Optimized_legacy"})))
    }

    pub(crate) fn script(block: &str, contract: &str, id: u32) -> Mock {
        script_request(block, contract)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "code": [
                    {"prim": "parameter", "args": [{"prim": "unit"}]},
                    {"prim": "storage", "args": [{
                        "prim": "big_map", "annots": ["%token_metadata"], "args": [
                            {"prim": "nat"},
                            {"prim": "pair", "args": [
                                {"prim": "nat"},
                                {"prim": "map", "args": [{"prim": "string"}, {"prim": "bytes"}]}
                            ]}
                        ]
                    }]},
                    {"prim": "code", "args": [[]]}
                ],
                "storage": {"int": id.to_string()}
            })))
            .expect(1)
    }

    pub(crate) fn key_request(block: &str, id: u32, token: usize) -> MockBuilder {
        // Script-expression hashes of the packed Michelson nat keys 0 and 1.
        const KEYS: [&str; 2] = [
            "exprtZBwZUeYYYfUs9B9Rg2ywHezVHnCCnmF9WsDQVrs582dSK63dC",
            "expru2dKqDfZG8hu4wNGkiyunvq2hdSKuVYtcKta7BWP6Q18oNxKjS",
        ];
        Mock::given(method("GET")).and(path(format!(
            "/chains/main/blocks/{block}/context/big_maps/{id}/{}",
            KEYS[token]
        )))
    }

    pub(crate) fn key(block: &str, id: u32, token: usize, uri: &str) -> Mock {
        key_request(block, id, token)
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "prim": "Pair",
                "args": [
                    {"int": token.to_string()},
                    [{"prim": "Elt", "args": [{"string": ""}, {"bytes": hex::encode(uri)}]}]
                ]
            })))
            .expect(1)
    }

    pub(crate) fn metadata_uri(name: &str) -> String {
        let payload =
            base64::engine::general_purpose::STANDARD.encode(json!({"name":name}).to_string());
        format!("data:application/json;base64,{payload}")
    }
}

#[cfg(test)]
mod fetch_extra_content_tests {
    use super::*;
    use tempfile::tempdir;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn uses_the_fisherman_artifact_uri_from_metadata() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex("^/artifact/[^/]+$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"extra content"))
            .expect(15)
            .mount(&server)
            .await;
        let output = tempdir().unwrap();
        let snapshot = TezosSnapshot::new(&server.uri(), rpc_fixture::storage(), 0, 1).unwrap();
        let artifact = format!("{}/artifact", server.uri());
        let metadata =
            serde_json::from_value(serde_json::json!({"artifactUri": artifact})).unwrap();
        let token = ContractTokenId {
            chain_name: "tezos".into(),
            address: "KT1UcASzQxiWprSmsvpStsxtAZzaRJWR78gz".into(),
            token_id: "4".into(),
        };

        let paths = snapshot
            .fetch_extra_content(&token, output.path(), &metadata)
            .await
            .unwrap();
        let directory = output
            .path()
            .join("tezos:NetXdQprcVkpaWU")
            .join(&token.address)
            .join(&token.token_id);
        assert_eq!(paths.len(), 15);
        assert!(paths.contains(&directory.join("0.png")));
        assert!(paths.contains(&directory.join("IBMCGAthin.ttf")));
        assert_eq!(tokio::fs::read(&paths[0]).await.unwrap(), b"extra content");

        // Server capture can reuse the same files with just the asset URI.
        let saved = crate::content::extra::fetch_and_write_extra(
            &token,
            output.path(),
            metadata.artifact_uri.as_deref(),
        )
        .await
        .unwrap();
        assert_eq!(saved, paths);
    }
}

#[cfg(test)]
mod map_slot_tests {
    use super::rpc_fixture::storage;
    use super::*;

    #[test]
    #[should_panic(expected = "Tezos contract count exceeds the operation's token count")]
    fn admits_distinct_contracts_up_to_the_token_count() {
        // A server operation can contain up to 1,000 NFTs on one chain.
        const TOKEN_COUNT: u32 = 1_000;
        let snapshot =
            TezosSnapshot::new("https://rpc.example", storage(), 0, TOKEN_COUNT as usize).unwrap();
        let address = |index: u32| {
            let mut bytes = [0; 20];
            bytes[..4].copy_from_slice(&index.to_be_bytes());
            ContractHash::from_bytes(&bytes).unwrap()
        };
        let first = snapshot.map_slot(&address(0));
        for index in 1..TOKEN_COUNT {
            snapshot.map_slot(&address(index));
        }
        assert_eq!(snapshot.maps.lock().unwrap().len(), TOKEN_COUNT as usize);
        assert!(Arc::ptr_eq(&first, &snapshot.map_slot(&address(0))));

        snapshot.map_slot(&address(TOKEN_COUNT));
    }
}

#[cfg(test)]
mod get_uri_tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::sync::Notify;
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{method, path, path_regex},
    };

    use super::rpc_fixture::*;
    use super::*;

    fn token(contract: &str, id: usize) -> ContractTokenId {
        ContractTokenId {
            address: contract.into(),
            token_id: id.to_string(),
            chain_name: "tezos:NetXdQprcVkpaWU".into(),
        }
    }

    #[tokio::test]
    async fn rejects_malformed_token_ids_before_making_rpc_requests() {
        let server = MockServer::start().await;
        let snapshot = TezosSnapshot::new(&server.uri(), storage(), 0, 1).unwrap();
        let processor = TezosChainProcessor::new(&server.uri(), storage(), 0).unwrap();
        let mut invalid = token(CONTRACT, 0);
        invalid.token_id = "12abc".into();

        for result in [
            snapshot.get_uri(&invalid).await,
            processor.get_uri(&invalid).await,
        ] {
            let error = result.unwrap_err();
            assert!(matches!(
                error.downcast_ref::<tezos_core::Error>(),
                Some(tezos_core::Error::InvalidIntegerString)
            ));
        }
        assert!(snapshot.block_reference().is_none());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_tokens_share_discovery_for_their_contract_at_one_block() {
        const OTHER: &str = "KT1QTcAXeefhJ3iXLurRt81WRKdv7YqyYFmo";
        let server = MockServer::start().await;
        head(BLOCK).mount(&server).await;
        script(BLOCK, CONTRACT, 42).mount(&server).await;
        script(BLOCK, OTHER, 43).mount(&server).await;
        key(BLOCK, 42, 0, "ipfs://first").mount(&server).await;
        key(BLOCK, 42, 1, "ipfs://second").mount(&server).await;
        key(BLOCK, 43, 0, "ipfs://other").mount(&server).await;

        let snapshot = TezosSnapshot::new(&server.uri(), storage(), 0, 3).unwrap();
        let first = token(CONTRACT, 0);
        let second = token(CONTRACT, 1);
        let other = token(OTHER, 0);
        let (first, second, other) = tokio::try_join!(
            snapshot.get_uri(&first),
            snapshot.get_uri(&second),
            snapshot.get_uri(&other),
        )
        .unwrap();
        assert_eq!(
            (first.as_str(), second.as_str(), other.as_str()),
            ("ipfs://first", "ipfs://second", "ipfs://other")
        );
        assert_eq!(snapshot.block_reference().as_deref(), Some(BLOCK));
    }

    #[tokio::test]
    async fn retries_failed_discovery_at_the_pinned_block_and_keeps_it_on_key_failure() {
        let server = MockServer::start().await;
        head(BLOCK).mount(&server).await;
        script_request(BLOCK, CONTRACT)
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal error"))
            .up_to_n_times(1)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        script(BLOCK, CONTRACT, 42).mount(&server).await;
        key_request(BLOCK, 42, 0)
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        key(BLOCK, 42, 1, "ipfs://available").mount(&server).await;

        let snapshot = TezosSnapshot::new(&server.uri(), storage(), 0, 3).unwrap();
        let first = token(CONTRACT, 0);
        let other = token(CONTRACT, 1);
        assert!(
            snapshot
                .get_uri(&first)
                .await
                .unwrap_err()
                .to_string()
                .contains("discover")
        );
        assert!(
            snapshot
                .get_uri(&first)
                .await
                .unwrap_err()
                .to_string()
                .contains("read")
        );
        assert_eq!(snapshot.get_uri(&other).await.unwrap(), "ipfs://available");
    }

    #[tokio::test]
    async fn rejects_invalid_block_hash_then_resolves_head_again() {
        let server = MockServer::start().await;
        // The SDK accepts this prefix and length before decoding the hash.
        head(&format!("B{}", "/".repeat(50)))
            .up_to_n_times(1)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        head(BLOCK).mount(&server).await;
        script(BLOCK, CONTRACT, 42).mount(&server).await;
        key(BLOCK, 42, 1, "ipfs://available").mount(&server).await;

        let snapshot = TezosSnapshot::new(&server.uri(), storage(), 0, 2).unwrap();
        let error = snapshot.get_uri(&token(CONTRACT, 0)).await.unwrap_err();
        assert_eq!(error.to_string(), "Invalid Tezos block hash");
        assert!(snapshot.block_reference().is_none());
        assert_eq!(
            snapshot.get_uri(&token(CONTRACT, 1)).await.unwrap(),
            "ipfs://available"
        );
    }

    #[tokio::test]
    async fn cancellation_releases_the_discovery_slot_for_the_next_token() {
        let server = MockServer::start().await;
        let started = Arc::new(Notify::new());
        head(BLOCK).mount(&server).await;
        script_request(BLOCK, CONTRACT)
            .respond_with({
                let started = Arc::clone(&started);
                move |_: &Request| {
                    started.notify_one();
                    ResponseTemplate::new(503).set_delay(Duration::from_secs(30))
                }
            })
            .up_to_n_times(1)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        script(BLOCK, CONTRACT, 42).mount(&server).await;
        key(BLOCK, 42, 1, "ipfs://available").mount(&server).await;

        let snapshot = TezosSnapshot::new(&server.uri(), storage(), 0, 2).unwrap();
        {
            let first = token(CONTRACT, 0);
            let request = snapshot.get_uri(&first);
            tokio::pin!(request);
            tokio::select! {
                result = &mut request => panic!("Discovery completed before cancellation: {result:?}"),
                notified = tokio::time::timeout(Duration::from_secs(5), started.notified()) => notified.unwrap(),
            }
        }
        assert_eq!(
            snapshot.get_uri(&token(CONTRACT, 1)).await.unwrap(),
            "ipfs://available"
        );
    }

    #[tokio::test]
    async fn reads_token_metadata_with_get_where_the_rpc_rejects_normalized_posts() {
        let server = MockServer::start().await;
        head(BLOCK).mount(&server).await;
        script(BLOCK, CONTRACT, 42).mount(&server).await;
        // TzKT's public RPC answers this with an empty 401 at a block hash.
        Mock::given(method("POST"))
            .and(path_regex(r"/context/big_maps/.*/normalized$"))
            .respond_with(ResponseTemplate::new(401))
            .expect(0)
            .mount(&server)
            .await;
        key(BLOCK, 42, 0, "ipfs://available").mount(&server).await;

        let snapshot = TezosSnapshot::new(&server.uri(), storage(), 0, 1).unwrap();
        assert_eq!(
            snapshot.get_uri(&token(CONTRACT, 0)).await.unwrap(),
            "ipfs://available"
        );
    }

    #[tokio::test]
    async fn standalone_processor_uses_current_head_for_each_token() {
        let server = MockServer::start().await;
        head(BLOCK).expect(0).mount(&server).await;
        script("head", CONTRACT, 42).expect(2).mount(&server).await;
        key("head", 42, 0, "ipfs://first").mount(&server).await;
        key("head", 42, 1, "ipfs://second").mount(&server).await;

        let processor = TezosChainProcessor::new(&server.uri(), storage(), 0).unwrap();
        assert_eq!(
            processor.get_uri(&token(CONTRACT, 0)).await.unwrap(),
            "ipfs://first"
        );
        assert_eq!(
            processor.get_uri(&token(CONTRACT, 1)).await.unwrap(),
            "ipfs://second"
        );
    }

    #[tokio::test]
    async fn head_failure_does_not_expose_credentials_in_gateway_body_or_transport_error() {
        const KEY: &str = "not-a-real-tezos-key";
        let server = MockServer::start().await;
        let head_route = format!("/v2/{KEY}{HEAD_PATH}");
        Mock::given(method("GET"))
            .and(path(&head_route))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!([
                {"kind": "temporary", "id": "proxy.unavailable", "message": &head_route}
            ])))
            .expect(1)
            .mount(&server)
            .await;
        let snapshot =
            TezosSnapshot::new(&format!("{}/v2/{KEY}", server.uri()), storage(), 0, 1).unwrap();
        let token = token(CONTRACT, 0);
        let error = snapshot.get_uri(&token).await.unwrap_err();
        assert!(format!("{error:#}").contains("Tezos RPC rejected the request"));
        assert!(!format!("{error:?}").contains(KEY));

        drop(server);
        let error = snapshot.get_uri(&token).await.unwrap_err();
        assert!(format!("{error:#}").contains("Could not resolve Tezos head"));
        assert!(!format!("{error:?}").contains(KEY));
    }
}

#[cfg(test)]
mod big_map_key_tests {
    use serde_json::json;
    use tezos_michelson::micheline::Micheline;
    use tezos_michelson::michelson::types::Type;

    use super::*;

    fn map() -> BigMap {
        let key_type: Micheline = serde_json::from_value(json!({"prim": "nat"})).unwrap();
        let value_type: Micheline = serde_json::from_value(json!({"prim": "bytes"})).unwrap();
        BigMap {
            id: 42,
            name: Some("token_metadata".into()),
            key_type: Type::try_from(key_type).unwrap(),
            value_type: Type::try_from(value_type).unwrap(),
        }
    }

    #[test]
    fn hashes_packed_nat_token_ids() {
        // TzKT reports these hashes for the token_metadata nat keys on mainnet.
        for (token_id, expected) in [
            (
                "0",
                "exprtZBwZUeYYYfUs9B9Rg2ywHezVHnCCnmF9WsDQVrs582dSK63dC",
            ),
            (
                "805442",
                "expruKnov8iDeLaAf7iNMtf8NygcawKEnVrpfhPBHEJ3Pdq9ccad7a",
            ),
        ] {
            let key = big_map_key(&map(), Int::from(token_id).unwrap()).unwrap();
            assert_eq!(key.value(), expected);
        }
    }
}

#[cfg(test)]
mod get_uri_from_token_metadata_tests {
    use super::get_uri_from_token_metadata;
    use base64::Engine;

    #[test]
    fn extracts_single_item_bytes_uri() {
        // Michelson-like JSON structure with a single seq element containing bytes
        // bytes hex decodes to "ipfs://QmFoo"
        let json = serde_json::json!({
            "args": [
                { "prim": "pair" },
                [
                    {
                        "args": [ {"int": "0"}, {"bytes": "697066733a2f2f516d466f6f"} ]
                    }
                ]
            ]
        });

        let uri = get_uri_from_token_metadata(&json);
        assert_eq!(uri.as_deref(), Some("ipfs://QmFoo"));
    }

    #[test]
    fn builds_base64_data_uri_from_multiple_items() {
        // Two kv pairs: name => "Hello", attributes => JSON array
        // value bytes are hex-encoded strings
        let name_hex = hex::encode("Hello");
        let attrs_json = serde_json::json!([
            {"trait_type": "A", "value": "B"}
        ]);
        let attrs_hex = hex::encode(attrs_json.to_string());

        let json = serde_json::json!({
            "args": [
                { "prim": "pair" },
                [
                    { "args": [ {"string": "name"}, {"bytes": name_hex} ] },
                    { "args": [ {"string": "attributes"}, {"bytes": attrs_hex} ] }
                ]
            ]
        });

        let data_uri = get_uri_from_token_metadata(&json).expect("expected data uri");
        assert!(data_uri.starts_with("data:application/json;base64,"));
        let b64 = &data_uri["data:application/json;base64,".len()..];
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("valid base64");
        let decoded_json: serde_json::Value = serde_json::from_slice(&decoded).expect("json");

        assert_eq!(
            decoded_json.get("name").and_then(|v| v.as_str()),
            Some("Hello")
        );
        let attrs = decoded_json
            .get("attributes")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0]["trait_type"], "A");
        assert_eq!(attrs[0]["value"], "B");
    }
}

#[cfg(test)]
mod collect_urls_tests {
    use super::{NFTFormat, NFTMetadata, TezosChainProcessor};

    #[test]
    fn collects_urls_with_filenames_and_deduplicates() {
        let metadata = NFTMetadata {
            name: Some("MyNFT".to_string()),
            description: None,
            image: Some("ipfs://image-cid".to_string()),
            tags: None,
            artifact_uri: Some("ipfs://artifact-cid".to_string()),
            display_uri: Some("ipfs://display-cid".to_string()),
            thumbnail_uri: Some("ipfs://thumb-cid".to_string()),
            formats: Some(vec![
                NFTFormat {
                    uri: "ipfs://artifact-cid".to_string(),
                    file_name: "".to_string(),
                },
                NFTFormat {
                    uri: "ipfs://extra-cid".to_string(),
                    file_name: "file.mp4".to_string(),
                },
            ]),
        };

        let urls =
            <TezosChainProcessor as crate::chain::NFTChainProcessor>::collect_urls(&metadata);

        // Expect unique entries and proper filenames assigned
        // We don't assert order; collect into map for checks
        let mut map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for (u, opts) in urls {
            map.insert(u, opts.fallback_filename.unwrap());
        }

        assert_eq!(
            map.get("ipfs://image-cid").map(|s| s.as_str()),
            Some("image")
        );
        assert_eq!(
            map.get("ipfs://artifact-cid").map(|s| s.as_str()),
            Some("MyNFT")
        );
        assert_eq!(
            map.get("ipfs://display-cid").map(|s| s.as_str()),
            Some("display")
        );
        assert_eq!(
            map.get("ipfs://thumb-cid").map(|s| s.as_str()),
            Some("thumbnail")
        );
        assert_eq!(
            map.get("ipfs://extra-cid").map(|s| s.as_str()),
            Some("file.mp4")
        );
    }
}

#[cfg(test)]
mod new_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[test]
    fn constructs_with_valid_rpc_and_storage_config() {
        let storage = crate::StorageConfig {
            output_path: Some(std::path::PathBuf::from("/tmp")),
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        };
        let proc = TezosChainProcessor::new(
            "https://mainnet.tezos.marigold.dev",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .expect("new ok");
        let _ = proc.http_client();
        let _ = proc.ipfs_pinning_providers();
        assert!(proc.output_path().is_some());
    }
}

#[cfg(test)]
mod ipfs_pinning_providers_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[test]
    fn returns_configured_providers() {
        let storage = crate::StorageConfig {
            output_path: None,
            prune_redundant: false,
            ipfs_pinning_configs: vec![crate::ipfs::IpfsPinningConfig::IpfsPinningService {
                base_url: "http://example.com".to_string(),
                bearer_token_env: None,
            }],
        };
        let proc = TezosChainProcessor::new(
            "https://mainnet.tezos.marigold.dev",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .expect("new ok");
        assert_eq!(proc.ipfs_pinning_providers().len(), 1);
    }
}

#[cfg(test)]
mod http_client_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[test]
    fn returns_http_client_reference() {
        let storage = crate::StorageConfig {
            output_path: None,
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        };
        let proc = TezosChainProcessor::new(
            "https://mainnet.tezos.marigold.dev",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .expect("new ok");
        let _client_ref = proc.http_client();
    }
}

#[cfg(test)]
mod output_path_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[test]
    fn returns_configured_output_path() {
        let storage = crate::StorageConfig {
            output_path: Some(std::path::PathBuf::from("/tmp")),
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        };
        let proc = TezosChainProcessor::new(
            "https://mainnet.tezos.marigold.dev",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .expect("new ok");
        assert_eq!(proc.output_path().unwrap().to_str().unwrap(), "/tmp");
    }
}
