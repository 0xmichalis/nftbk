use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use alloy_primitives::{Address, Bytes, U256};
use alloy_rpc_client::{ClientBuilder, RpcClient};
use alloy_sol_types::{SolCall, sol};
use anyhow::{Error, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::sleep;
use tracing::debug;

use crate::chain::common::{ContractTokenId, NFTAttribute};
use crate::chain::id::canonical_chain_id;
use crate::chain::{ContractTokenInfo, NFTChainProcessor};
use crate::content::Options;
use crate::content::extra::croquet::fetch_croquet_challenge;
use crate::errors::endpoint_host;
use crate::httpclient::HttpClient;
use crate::ipfs::IpfsPinningProvider;
use crate::ipfs::url::is_valid_cid;
use crate::types::StorageConfig;

pub type EvmProvider = RpcClient;

pub async fn call_contract<C: SolCall>(
    rpc: &RpcClient,
    address: Address,
    call: C,
) -> Result<C::Return> {
    let result: Bytes = rpc
        .request(
            "eth_call",
            serde_json::json!([{"to":address,"data":alloy_primitives::hex::encode_prefixed(call.abi_encode())},"latest"]),
        )
        .await?;
    Ok(C::abi_decode_returns_validate(&result)?)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NFTMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub image: Option<String>,
    #[serde(alias = "imageUrl")]
    pub image_url: Option<String>,
    pub animation_url: Option<String>,
    pub animation_details: Option<AnimationDetails>,
    pub external_url: Option<String>,
    #[serde(default)]
    #[serde(deserialize_with = "deserialize_attributes")]
    pub attributes: Option<Vec<NFTAttribute>>,
    pub media: Option<Media>,
    pub content: Option<Media>,
    pub assets: Option<Assets>,
}

// Keep provider-specific backup fields out of the public metadata model.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct EvmBackupMetadata {
    #[serde(flatten)]
    metadata: NFTMetadata,
    #[serde(
        default,
        deserialize_with = "deserialize_image_hash",
        skip_serializing_if = "Option::is_none"
    )]
    image_hash: Option<String>,
}

fn deserialize_image_hash<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(cid) if is_valid_cid(&cid) => Ok(Some(cid)),
        _ => Ok(None),
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnimationDetails {
    String(String),
    Object { format: Option<String> },
}

// Helper struct for attributes with only value field (used by Primera)
#[derive(Deserialize)]
struct ValueOnlyAttribute {
    value: serde_json::Value,
}

// Helper enum to deserialize both formats
#[derive(Deserialize)]
#[serde(untagged)]
enum AttributesFormat {
    Array(Vec<NFTAttribute>),
    // Used by KnownOrigin
    Map(std::collections::HashMap<String, serde_json::Value>),
    // Used by Primera - attributes with only value field
    ValueOnlyArray(Vec<ValueOnlyAttribute>),
}

fn deserialize_attributes<'de, D>(deserializer: D) -> Result<Option<Vec<NFTAttribute>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<AttributesFormat>::deserialize(deserializer)? {
        Some(AttributesFormat::Map(map)) => {
            // Convert map to Vec<NFTAttribute>
            Ok(Some(
                map.into_iter()
                    .map(|(trait_type, value)| NFTAttribute { trait_type, value })
                    .collect(),
            ))
        }
        Some(AttributesFormat::Array(attrs)) => Ok(Some(attrs)),
        Some(AttributesFormat::ValueOnlyArray(attrs)) => {
            // Convert ValueOnlyAttribute to NFTAttribute with empty trait_type
            Ok(Some(
                attrs
                    .into_iter()
                    .map(|attr| NFTAttribute {
                        trait_type: String::new(),
                        value: attr.value,
                    })
                    .collect(),
            ))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Media {
    Uri { uri: String },
    String(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Assets {
    pub glb: Option<String>,
}

// ERC721/ERC1155 minimal ABI to get the token URI
sol! {
    #[allow(missing_docs)]
    interface INFT {
        function tokenURI(uint256 tokenId) external view returns (string);
        function uri(uint256 id) external view returns (string);
    }
}

#[async_trait::async_trait]
trait CryptoPunksContract: Sync {
    async fn punk_image_svg(&self, punk_id: u16) -> Result<String, Error>;
    async fn punk_attributes(&self, punk_id: u16) -> Result<String, Error>;
}

struct CryptoPunks<'a> {
    rpc: &'a EvmProvider,
    address: Address,
}

#[async_trait::async_trait]
impl<'a> CryptoPunksContract for CryptoPunks<'a> {
    async fn punk_image_svg(&self, punk_id: u16) -> Result<String, Error> {
        call_contract(
            self.rpc,
            self.address,
            ICryptoPunks::punkImageSvgCall { punkId: punk_id },
        )
        .await
    }

    async fn punk_attributes(&self, punk_id: u16) -> Result<String, Error> {
        call_contract(
            self.rpc,
            self.address,
            ICryptoPunks::punkAttributesCall { punkId: punk_id },
        )
        .await
    }
}

// CryptoPunks contract ABI
sol! {
    #[allow(missing_docs)]
    interface ICryptoPunks {
        function punkImageSvg(uint16 punkId) external view returns (string);
        function punkAttributes(uint16 punkId) external view returns (string);
    }
}

fn is_rate_limited(e: &Error) -> bool {
    e.to_string().contains("429") || e.to_string().contains("rate limit")
}

// Helper function to handle contract calls with retries
async fn try_call<Fut, T>(mut f: impl FnMut() -> Fut) -> Result<T, Error>
where
    Fut: Future<Output = Result<T, Error>> + Send,
{
    const MAX_RETRIES: u32 = 5;
    const RETRY_DELAY_MS: u64 = 1000;

    let mut attempts = 0;
    loop {
        match f().await {
            Ok(uri) => return Ok(uri),
            Err(e) if is_rate_limited(&e) && attempts < MAX_RETRIES => {
                attempts += 1;
                sleep(Duration::from_millis(RETRY_DELAY_MS * attempts as u64)).await;
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

pub struct EvmChainProcessor {
    pub rpc: EvmProvider,
    pub output_path: Option<PathBuf>,
    pub ipfs_pinning_providers: Vec<Box<dyn IpfsPinningProvider>>,
    pub http_client: HttpClient,
}

impl EvmChainProcessor {
    pub async fn new(
        rpc_url: &str,
        storage_config: StorageConfig,
        max_content_request_retries: u32,
    ) -> anyhow::Result<Self> {
        let rpc = ClientBuilder::default().connect(rpc_url).await?;
        let ipfs_pinning_providers: Vec<Box<dyn IpfsPinningProvider>> = storage_config
            .ipfs_pinning_configs
            .iter()
            .map(|config| config.create_provider())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            rpc,
            output_path: storage_config.output_path,
            ipfs_pinning_providers,
            http_client: HttpClient::new().with_max_retries(max_content_request_retries),
        })
    }

    async fn fetch_metadata_as<T: DeserializeOwned>(&self, token_uri: &str) -> Result<T> {
        debug!("Fetching metadata from {}", endpoint_host(token_uri));
        let bytes = self.http_client.fetch(token_uri).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn collect_metadata_urls(
        metadata: &NFTMetadata,
        image_hash: Option<&str>,
    ) -> Vec<(String, Options)> {
        let mut urls_to_download = Vec::new();
        let mut seen = std::collections::HashSet::new();

        let mut add_if_not_empty = |url: &str, options: Options| {
            if !url.is_empty() && seen.insert(url.to_string()) {
                urls_to_download.push((url.to_string(), options));
            }
        };

        if let Some(media) = &metadata.media {
            match media {
                Media::Uri { uri } => add_if_not_empty(
                    uri,
                    Options {
                        fallback_filename: Some("media".to_string()),
                        overriden_filename: None,
                    },
                ),
                Media::String(uri) => add_if_not_empty(
                    uri,
                    Options {
                        fallback_filename: Some("media".to_string()),
                        overriden_filename: None,
                    },
                ),
            }
        }
        if let Some(content) = &metadata.content {
            match content {
                Media::Uri { uri } => add_if_not_empty(
                    uri,
                    Options {
                        fallback_filename: Some("content".to_string()),
                        overriden_filename: None,
                    },
                ),
                Media::String(uri) => add_if_not_empty(
                    uri,
                    Options {
                        fallback_filename: Some("content".to_string()),
                        overriden_filename: None,
                    },
                ),
            }
        }
        if let Some(assets) = &metadata.assets
            && let Some(glb) = &assets.glb
        {
            add_if_not_empty(
                glb,
                Options {
                    fallback_filename: Some("glb".to_string()),
                    overriden_filename: None,
                },
            );
        }
        let image_hash_uri = image_hash.map(|cid| format!("ipfs://{cid}"));
        let animation_url = metadata
            .animation_url
            .as_deref()
            .filter(|url| !url.is_empty());
        let image = metadata.image.as_deref().filter(|url| !url.is_empty());
        let image_url = metadata.image_url.as_deref().filter(|url| !url.is_empty());
        let primary_image = image.or(image_url);
        let alternate_image = image_url.filter(|url| Some(*url) != primary_image);

        let preferred_image = if animation_url.is_none()
            && primary_image.is_none_or(|uri| niftygateway_media_path(uri).is_some())
        {
            image_hash_uri.as_deref().or(primary_image)
        } else {
            primary_image
        };
        for image in [preferred_image, alternate_image].into_iter().flatten() {
            add_if_not_empty(
                image,
                Options {
                    fallback_filename: Some("image".to_string()),
                    overriden_filename: None,
                },
            );
        }
        if let Some(animation_url) = animation_url {
            // Nifty Gateway uses image_hash for the video on animated tokens.
            let animation_url = if niftygateway_media_path(animation_url)
                .is_some_and(|path| path.starts_with("video/upload/"))
            {
                image_hash_uri.as_deref().unwrap_or(animation_url)
            } else {
                animation_url
            };
            let mut overriden_filename = None;
            if let Some(details) = &metadata.animation_details {
                match details {
                    AnimationDetails::String(s) => {
                        if let Ok(json) = serde_json::from_str::<serde_json::Value>(s)
                            && let Some(fmt) = json.get("format").and_then(|v| v.as_str())
                            && fmt.eq_ignore_ascii_case("html")
                        {
                            overriden_filename = Some("index.html".to_string());
                        }
                    }
                    AnimationDetails::Object { format, .. } => {
                        if let Some(fmt) = format
                            && fmt.eq_ignore_ascii_case("html")
                        {
                            overriden_filename = Some("index.html".to_string());
                        }
                    }
                }
            }
            add_if_not_empty(
                animation_url,
                Options {
                    fallback_filename: Some("animation".to_string()),
                    overriden_filename,
                },
            );
        }
        urls_to_download
    }
}

#[async_trait::async_trait]
impl NFTChainProcessor for EvmChainProcessor {
    type Metadata = NFTMetadata;
    type ContractTokenId = ContractTokenId;
    type RpcClient = EvmProvider;

    async fn fetch_metadata(&self, token_uri: &str) -> Result<NFTMetadata> {
        self.fetch_metadata_as(token_uri).await
    }

    fn collect_urls(metadata: &NFTMetadata) -> Vec<(String, Options)> {
        Self::collect_metadata_urls(metadata, None)
    }

    async fn fetch_extra_content(
        &self,
        token: &ContractTokenId,
        output_path: &Path,
        _metadata: &NFTMetadata,
    ) -> Result<Vec<PathBuf>> {
        fetch_contract_extras(token, output_path).await
    }

    async fn get_uri(&self, token: &Self::ContractTokenId) -> anyhow::Result<String> {
        let token_addr = token.address().parse::<Address>()?;
        let token_id = U256::from_str_radix(token.token_id(), 10)?;

        // Check for special contract handling first
        if let Some(special_uri) =
            handle_special_contract_uri(&self.rpc, token.chain_name(), token.address(), &token_id)
                .await?
        {
            return Ok(special_uri);
        }

        let uri = match try_call(|| {
            call_contract(
                &self.rpc,
                token_addr,
                INFT::tokenURICall { tokenId: token_id },
            )
        })
        .await
        {
            Ok(uri) => Ok(uri),
            Err(e) if !is_rate_limited(&e) => Ok(try_call(|| {
                call_contract(&self.rpc, token_addr, INFT::uriCall { id: token_id })
            })
            .await?),
            Err(e) => Err(e),
        }?;

        // Handle OpenSea's URI pattern
        if uri.contains("/api.opensea.io/") && uri.contains("{id}") {
            let hex_token_id = format!("{token_id:x}");
            return Ok(uri.replace("{id}", &hex_token_id));
        }

        // Handle URIs with {id} patterns
        if let Some(new_uri) = replace_id_pattern(&uri, &token_id) {
            return Ok(new_uri);
        }

        Ok(uri)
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

pub(crate) struct EvmBackupProcessor(EvmChainProcessor);

impl EvmBackupProcessor {
    pub(crate) async fn new(
        rpc_url: &str,
        storage_config: StorageConfig,
        max_content_request_retries: u32,
    ) -> Result<Self> {
        EvmChainProcessor::new(rpc_url, storage_config, max_content_request_retries)
            .await
            .map(Self)
    }
}

#[async_trait::async_trait]
impl NFTChainProcessor for EvmBackupProcessor {
    type Metadata = EvmBackupMetadata;
    type ContractTokenId = ContractTokenId;
    type RpcClient = EvmProvider;

    async fn get_uri(&self, token: &ContractTokenId) -> Result<String> {
        self.0.get_uri(token).await
    }

    async fn fetch_metadata(&self, token_uri: &str) -> Result<EvmBackupMetadata> {
        self.0.fetch_metadata_as(token_uri).await
    }

    fn collect_urls(metadata: &EvmBackupMetadata) -> Vec<(String, Options)> {
        EvmChainProcessor::collect_metadata_urls(&metadata.metadata, metadata.image_hash.as_deref())
    }

    async fn fetch_extra_content(
        &self,
        token: &ContractTokenId,
        output_path: &Path,
        metadata: &EvmBackupMetadata,
    ) -> Result<Vec<PathBuf>> {
        self.0
            .fetch_extra_content(token, output_path, &metadata.metadata)
            .await
    }

    fn ipfs_pinning_providers(&self) -> &[Box<dyn IpfsPinningProvider>] {
        self.0.ipfs_pinning_providers()
    }

    fn http_client(&self) -> &HttpClient {
        self.0.http_client()
    }

    fn output_path(&self) -> Option<&std::path::Path> {
        self.0.output_path()
    }
}

pub(crate) async fn fetch_contract_extras(
    token: &impl ContractTokenInfo,
    output_path: &Path,
) -> Result<Vec<PathBuf>> {
    if canonical_chain_id(token.chain_name()) == "eip155:1"
        && token
            .address()
            .eq_ignore_ascii_case("0x2A86C5466f088caEbf94e071a77669BAe371CD87")
    {
        return fetch_croquet_challenge(output_path, token.address(), token.token_id(), None).await;
    }
    Ok(Vec::new())
}

fn niftygateway_media_path(url: &str) -> Option<&str> {
    url.strip_prefix("https://media.niftygateway.com/")
        .or_else(|| url.strip_prefix("https://res.cloudinary.com/nifty-gateway/"))
}

fn replace_id_pattern(uri: &str, token_id: &U256) -> Option<String> {
    if let Some(idx) = uri.rfind("/0x{id}")
        && idx + 7 == uri.len()
    {
        let hex_token_id = format!("0x{token_id:x}");
        let new_uri = format!("{}{}", &uri[..idx + 1], hex_token_id);
        return Some(new_uri);
    }

    // Catch-all pattern: /{id} at end
    if let Some(idx) = uri.rfind("/{id}")
        && idx + 5 == uri.len()
    {
        let dec_token_id = token_id.to_string();
        let new_uri = format!("{}{}", &uri[..idx + 1], dec_token_id);
        return Some(new_uri);
    }
    None
}

/// Handle special contract URI generation for contracts that don't follow ERC-721/ERC-1155 standards
async fn handle_special_contract_uri(
    rpc: &EvmProvider,
    chain_name: &str,
    token_address: &str,
    token_id: &U256,
) -> anyhow::Result<Option<String>> {
    if canonical_chain_id(chain_name) != "eip155:1" {
        return Ok(None);
    }

    // Handle CryptoPunks on Ethereum mainnet
    if token_address.eq_ignore_ascii_case("0xb47e3cd837ddf8e4c57f05d70ab865de6e193bbb") {
        return generate_cryptopunks_data_uri(rpc, token_id).await.map(Some);
    }

    // Handle Beeple's contract on Ethereum mainnet
    if token_address.eq_ignore_ascii_case("0xd92e44ac213b9ebda0178e1523cc0ce177b7fa96") {
        return Ok(Some(generate_beeple_uri(token_id)));
    }

    // Hashmasks exposes metadata at getMask using the decimal token ID.
    if token_address.eq_ignore_ascii_case("0xc2c747e0f7004f9e8817db2ca4997657a7746928") {
        const HASHMASKS_SUPPLY: u64 = 16_384;
        ensure!(
            token_id < &U256::from(HASHMASKS_SUPPLY),
            "Hashmasks token ID must be below {HASHMASKS_SUPPLY}"
        );
        return Ok(Some(format!(
            "https://hashmap.azurewebsites.net/getMask/{token_id}"
        )));
    }

    Ok(None)
}

/// Generate a data URI for CryptoPunks metadata using contract calls
async fn generate_cryptopunks_data_uri(
    rpc: &EvmProvider,
    token_id: &U256,
) -> anyhow::Result<String> {
    // CryptoPunks contract address
    let cryptopunks_address = "0x16F5A35647D6F03D5D3da7b35409D65ba03aF3B2".parse::<Address>()?;

    let real = CryptoPunks {
        rpc,
        address: cryptopunks_address,
    };
    generate_cryptopunks_data_uri_from_contract(&real, token_id).await
}

async fn generate_cryptopunks_data_uri_from_contract(
    contract: &impl CryptoPunksContract,
    token_id: &U256,
) -> anyhow::Result<String> {
    // Convert token_id to u16 (CryptoPunks uses uint16)
    let punk_id = token_id.to::<u16>();

    // Fetch SVG data
    let svg_data = try_call(|| async {
        let svg = contract.punk_image_svg(punk_id).await?;
        Ok(svg)
    })
    .await?;

    // Fetch attributes
    let attributes_str = try_call(|| async {
        let attrs = contract.punk_attributes(punk_id).await?;
        Ok(attrs)
    })
    .await?;

    // Parse attributes string (comma-separated values)
    let attributes_list: Vec<String> = attributes_str
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Create attributes from the contract response
    let mut attributes = Vec::new();

    // The first attribute is typically the type (Male/Female/Zombie/Ape/Alien)
    if let Some(punk_type) = attributes_list.first() {
        attributes.push(NFTAttribute {
            trait_type: "Type".to_string(),
            value: serde_json::Value::String(punk_type.clone()),
        });
    }

    // Add remaining attributes as accessories
    for accessory in attributes_list.iter().skip(1) {
        attributes.push(NFTAttribute {
            trait_type: "Accessory".to_string(),
            value: serde_json::Value::String(accessory.clone()),
        });
    }

    // Use the SVG data URI directly from the contract (already properly formatted)
    let svg_data_uri = svg_data;

    // Create the metadata
    let metadata = NFTMetadata {
        name: Some(format!("CryptoPunk #{token_id}")),
        description: Some("CryptoPunks launched as a fixed set of 10,000 items in mid-2017 and became one of the inspirations for the ERC-721 standard. They have been featured in places like The New York Times, Christie's of London, Art|Basel Miami, and The PBS NewsHour.".to_string()),
        image: None,
        image_url: Some(svg_data_uri),
        animation_url: None,
        animation_details: None,
        external_url: None,
        attributes: Some(attributes),
        media: None,
        content: None,
        assets: None,
    };

    // Serialize to JSON and create data URI
    let metadata_json = serde_json::to_string(&metadata)?;
    Ok(format!("data:application/json;utf8,{metadata_json}"))
}

/// Generate the proper token URI for Beeple's contract
/// The contract returns malformed URIs, so we construct the correct Nifty Gateway API URL
fn generate_beeple_uri(token_id: &U256) -> String {
    // Convert token_id to string and construct the proper Nifty Gateway API URL
    // Based on the example: https://api.niftygateway.com/beeple/100010189/
    format!("https://api.niftygateway.com/beeple/{token_id}/")
}

#[cfg(test)]
mod deserialize_metadata_content_string_tests {
    use super::*;

    #[test]
    fn deserializes_content_string_and_basic_fields() {
        let json = r#"{
            "name": "Filmmaking in the Age of the Feed 1",
            "description": "https://mirror.xyz/10/0x84b4ee3c0b5d5da3f44c93814490270aec9af2e5",
            "content": "ar://YIhysXzc499Si_YLcGbzFyd-i5VsQRodP_DCPyc1B2Q",
            "animation_url": "https://mirror.xyz/10/0x84b4ee3c0b5d5da3f44c93814490270aec9af2e5/render",
            "image": "ipfs://QmYiudjqgZwma6siYmaMJELgPVjCJMzhu3cz3tsxaFUw8Q",
            "attributes": [ { "trait_type": "Serial", "value": 1 } ]
        }"#;
        let meta: NFTMetadata = serde_json::from_str(json).expect("Deserialization failed");
        assert_eq!(
            meta.name.as_deref(),
            Some("Filmmaking in the Age of the Feed 1")
        );
        assert_eq!(
            meta.description.as_deref(),
            Some("https://mirror.xyz/10/0x84b4ee3c0b5d5da3f44c93814490270aec9af2e5")
        );
        match meta.content {
            Some(Media::String(ref s)) => {
                assert_eq!(s, "ar://YIhysXzc499Si_YLcGbzFyd-i5VsQRodP_DCPyc1B2Q")
            }
            _ => panic!("content should be Media::String variant"),
        }
        assert_eq!(
            meta.animation_url.as_deref(),
            Some("https://mirror.xyz/10/0x84b4ee3c0b5d5da3f44c93814490270aec9af2e5/render")
        );
        assert_eq!(
            meta.image.as_deref(),
            Some("ipfs://QmYiudjqgZwma6siYmaMJELgPVjCJMzhu3cz3tsxaFUw8Q")
        );
        let attrs = meta.attributes.unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].trait_type, "Serial");
        assert_eq!(attrs[0].value, serde_json::json!(1));
    }
}

#[cfg(test)]
mod get_uri_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    const HASHMASKS: &str = "0xC2C747e0F7004f9e8817Db2cA4997657a7746928";

    async fn processor(server: &MockServer) -> EvmChainProcessor {
        EvmChainProcessor::new(
            &server.uri(),
            StorageConfig {
                output_path: None,
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            0,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn resolves_hashmasks_without_rpc_and_rejects_invalid_token_ids() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let processor = processor(&server).await;
        let mut token = ContractTokenId {
            address: HASHMASKS.into(),
            chain_name: "eip155:1".into(),
            token_id: "0".into(),
        };

        assert_eq!(
            processor.get_uri(&token).await.unwrap(),
            "https://hashmap.azurewebsites.net/getMask/0"
        );
        token.chain_name = "ethereum".into();
        token.token_id = "16383".into();
        assert_eq!(
            processor.get_uri(&token).await.unwrap(),
            "https://hashmap.azurewebsites.net/getMask/16383"
        );
        token.token_id = "16384".into();
        assert_eq!(
            processor.get_uri(&token).await.unwrap_err().to_string(),
            "Hashmasks token ID must be below 16384"
        );
    }

    #[tokio::test]
    async fn uses_token_uri_for_other_contracts_and_chains() {
        let server = MockServer::start().await;
        let uri = "https://example.com/metadata.json";
        let encoded = alloy_primitives::hex::encode_prefixed(
            INFT::tokenURICall::abi_encode_returns(&uri.to_string()),
        );
        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({"method": "eth_call"})))
            .respond_with(move |request: &Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": encoded
                }))
            })
            .expect(2)
            .mount(&server)
            .await;
        let processor = processor(&server).await;

        for (chain_name, address) in [
            ("eip155:137", HASHMASKS),
            ("eip155:1", "0x0000000000000000000000000000000000000001"),
        ] {
            let token = ContractTokenId {
                address: address.into(),
                chain_name: chain_name.into(),
                token_id: "0".into(),
            };
            assert_eq!(processor.get_uri(&token).await.unwrap(), uri);
        }
    }
}

#[cfg(test)]
mod fetch_extra_content_tests {
    use super::*;
    use tempfile::tempdir;
    use wiremock::MockServer;

    #[tokio::test]
    async fn reuses_croquet_files_for_ethereum_mainnet_only() {
        let server = MockServer::start().await;
        let output = tempdir().unwrap();
        let processor = EvmBackupProcessor::new(
            &server.uri(),
            StorageConfig {
                output_path: Some(output.path().into()),
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            0,
        )
        .await
        .unwrap();
        let metadata = serde_json::from_str("{}").unwrap();
        let mut token = ContractTokenId {
            chain_name: "ethereum".into(),
            address: "0x2a86c5466f088caebf94e071a77669bae371cd87".into(),
            token_id:
                "25811853076941608055270457512038717433705462539422789705262203111341130500763"
                    .into(),
        };
        let build = output
            .path()
            .join("eip155:1")
            .join(&token.address)
            .join(&token.token_id)
            .join("Build");
        tokio::fs::create_dir_all(&build).await.unwrap();
        let files = [
            "bb0101_uncompressed.data",
            "bb0101_uncompressed.framework.js",
            "bb0101_uncompressed.loader.js",
            "bb0101_uncompressed.wasm",
        ]
        .map(|name| build.join(name));
        for file in &files {
            tokio::fs::write(file, b"saved content").await.unwrap();
        }

        assert_eq!(
            processor
                .fetch_extra_content(&token, output.path(), &metadata)
                .await
                .unwrap(),
            files
        );
        token.chain_name = "polygon".into();
        assert!(
            processor
                .fetch_extra_content(&token, output.path(), &metadata)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[cfg(test)]
mod replace_id_pattern_tests {
    use super::*;

    #[tokio::test]
    async fn replaces_supported_patterns() {
        use alloy_primitives::U256;
        let ens_uri = "https://metadata.ens.domains/mainnet/0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401/0x{id}";
        let token_id = U256::from(123456u64);
        let expected_uri = "https://metadata.ens.domains/mainnet/0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401/0x1e240";
        assert_eq!(
            replace_id_pattern(ens_uri, &token_id).as_deref(),
            Some(expected_uri)
        );

        let not_at_end = "https://foo.com/0x{id}/extra";
        assert_eq!(replace_id_pattern(not_at_end, &token_id), None);

        let no_pattern = "https://foo.com/bar";
        assert_eq!(replace_id_pattern(no_pattern, &token_id), None);

        let dec_uri = "https://api.example.com/metadata/{id}";
        let expected_dec_uri = "https://api.example.com/metadata/123456";
        assert_eq!(
            replace_id_pattern(dec_uri, &token_id).as_deref(),
            Some(expected_dec_uri)
        );
    }
}

#[cfg(test)]
mod generate_beeple_uri_tests {
    use super::*;

    #[test]
    fn constructs_expected_urls() {
        use alloy_primitives::U256;
        let token_id = U256::from(100010189u64);
        assert_eq!(
            generate_beeple_uri(&token_id),
            "https://api.niftygateway.com/beeple/100010189/"
        );

        let token_id_2 = U256::from(12345u64);
        assert_eq!(
            generate_beeple_uri(&token_id_2),
            "https://api.niftygateway.com/beeple/12345/"
        );
    }
}

#[cfg(test)]
mod deserialize_primera_metadata_tests {
    use super::*;

    #[test]
    fn handles_value_only_attributes() {
        let json = r#"{
            "image": "https://earx.../primera-223.gif",
            "script_type": "p5js",
            "aspect_ratio": "1",
            "date": "2021/11/14",
            "animation_url": "https://.../XCgiWiWuIN9Hj5Lr_fcgdrWB...",
            "name": "Primera #223",
            "number": "223",
            "hash": "0xf146...",
            "external_url": "https://...",
            "description": "Primera is the genesis project...",
            "attributes": [ { "value": "Tan Background" }, { "value": "Black" }, { "value": "Blue" }, { "value": "Yellow" }, { "value": "Green" } ]
        }"#;
        let meta: NFTMetadata = serde_json::from_str(json).expect("Deserialization failed");
        assert_eq!(meta.name.as_deref(), Some("Primera #223"));
        let attrs = meta.attributes.unwrap();
        assert_eq!(attrs.len(), 5);
        assert_eq!(attrs[0].value, serde_json::json!("Tan Background"));
    }
}

#[cfg(test)]
mod deserialize_knownorigin_metadata_tests {
    use super::*;

    #[test]
    fn converts_map_attributes_to_vec() {
        let json = r#"{
            "name": "Test NFT",
            "description": "Test description",
            "image": "https://example.com/image.jpg",
            "attributes": {"Background": "Blue", "Eyes": "Green", "Mouth": "Smile"}
        }"#;
        let meta: NFTMetadata = serde_json::from_str(json).expect("Deserialization failed");
        assert_eq!(meta.name.as_deref(), Some("Test NFT"));
        let attrs = meta.attributes.unwrap();

        let mut found = std::collections::HashMap::new();
        for a in attrs {
            found.insert(a.trait_type, a.value);
        }
        assert_eq!(found.get("Background"), Some(&serde_json::json!("Blue")));
        assert_eq!(found.get("Eyes"), Some(&serde_json::json!("Green")));
        assert_eq!(found.get("Mouth"), Some(&serde_json::json!("Smile")));
    }
}

#[cfg(test)]
mod collect_urls_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    const NIFTY_VIDEO_CID: &str = "QmeLaEujDEo4bh7rKCaa5VFRXgNeyG6S7TBpiD7uaAbaEq";
    const NIFTY_VIDEO_URL: &str = "https://media.niftygateway.com/video/upload/v1675124223/publishers/niftygateway_curated/14389/22639/drone_on-off.mp4";
    const NIFTY_PREVIEW_URL: &str = "https://media.niftygateway.com/video/upload/v1675124223/publishers/niftygateway_curated/14389/22639/drone_on-off.png";

    #[test]
    fn collects_and_deduplicates_urls_and_sets_filenames() {
        let metadata = NFTMetadata {
            name: Some("MyNFT".to_string()),
            description: None,
            image: Some("ipfs://image-cid".to_string()),
            image_url: Some("ipfs://image-cid".to_string()), // duplicate
            animation_url: Some("https://example.com/anim.html".to_string()),
            animation_details: Some(AnimationDetails::Object {
                format: Some("html".to_string()),
            }),
            external_url: None,
            attributes: None,
            media: Some(Media::Uri {
                uri: "ipfs://media-cid".to_string(),
            }),
            content: Some(Media::String("ipfs://content-cid".to_string())),
            assets: Some(Assets {
                glb: Some("ipfs://model.glb".to_string()),
            }),
        };

        let list =
            <crate::chain::evm::EvmChainProcessor as crate::chain::NFTChainProcessor>::collect_urls(
                &metadata,
            );
        let mut map = std::collections::HashMap::new();
        for (u, opts) in list {
            map.insert(u, opts.overriden_filename);
        }

        assert!(map.contains_key("ipfs://image-cid"));
        assert!(map.contains_key("ipfs://media-cid"));
        assert!(map.contains_key("ipfs://content-cid"));
        assert!(map.contains_key("ipfs://model.glb"));
        assert_eq!(
            map.get("https://example.com/anim.html").unwrap().as_deref(),
            Some("index.html")
        );
    }

    fn asset_urls(metadata: &EvmBackupMetadata) -> Vec<(String, String)> {
        EvmBackupProcessor::collect_urls(metadata)
            .into_iter()
            .map(|(url, options)| (url, options.fallback_filename.unwrap()))
            .collect()
    }

    #[test]
    fn reads_metadata_saved_without_an_image_hash() {
        let original: NFTMetadata = serde_json::from_value(serde_json::json!({
            "image": NIFTY_PREVIEW_URL,
            "animation_url": NIFTY_VIDEO_URL,
            "attributes": [{"trait_type": "Serial", "value": 1}],
        }))
        .unwrap();
        let saved = serde_json::to_vec(&original).unwrap();
        let restored: EvmBackupMetadata = serde_json::from_slice(&saved).unwrap();

        assert_eq!(
            asset_urls(&restored),
            [
                (NIFTY_PREVIEW_URL.into(), "image".into()),
                (NIFTY_VIDEO_URL.into(), "animation".into()),
            ]
        );
        assert_eq!(serde_json::to_vec(&restored).unwrap(), saved);
    }

    #[test]
    fn uses_the_nifty_gateway_video_cid_and_keeps_the_preview() {
        for animation in [
            NIFTY_VIDEO_URL,
            "https://res.cloudinary.com/nifty-gateway/video/upload/v1603975875/Beeple/BIDEN_WIN_iwkosh.mp4",
        ] {
            let metadata: EvmBackupMetadata = serde_json::from_value(serde_json::json!({
                "image": NIFTY_PREVIEW_URL,
                "image_hash": NIFTY_VIDEO_CID,
                "animation_url": animation,
            }))
            .unwrap();

            assert_eq!(
                asset_urls(&metadata),
                [
                    (NIFTY_PREVIEW_URL.into(), "image".into()),
                    (format!("ipfs://{NIFTY_VIDEO_CID}"), "animation".into()),
                ]
            );
            let saved = serde_json::to_vec(&metadata).unwrap();
            let document: serde_json::Value = serde_json::from_slice(&saved).unwrap();
            assert_eq!(document["image_hash"], NIFTY_VIDEO_CID);
            assert_eq!(document["animation_url"], animation);
            let restored: EvmBackupMetadata = serde_json::from_slice(&saved).unwrap();
            assert_eq!(asset_urls(&restored), asset_urls(&metadata));
        }
    }

    #[test]
    fn uses_a_still_images_cid_with_or_without_a_nifty_gateway_url() {
        let cid = "bafkreicrxtc2cws6ci7bqgtygx4cvvro3szoq5sn27mhu4wdzjmwlmcesa";
        for image_url in [
            None,
            Some("https://media.niftygateway.com/image/upload/art.png"),
        ] {
            let metadata: EvmBackupMetadata = serde_json::from_value(serde_json::json!({
                "imageUrl": image_url,
                "image_hash": cid,
                "animation_url": "",
            }))
            .unwrap();

            assert_eq!(
                asset_urls(&metadata),
                [(format!("ipfs://{cid}"), "image".into())]
            );
        }
    }

    #[test]
    fn keeps_original_urls_when_the_hash_is_unusable() {
        const SENTINEL: &str = "sentinel-not-a-real-key";
        for hash in [
            serde_json::Value::Null,
            serde_json::json!("none"),
            serde_json::json!([NIFTY_VIDEO_CID]),
            serde_json::json!(format!("https://example.com/{SENTINEL}")),
        ] {
            let metadata: EvmBackupMetadata = serde_json::from_value(serde_json::json!({
                "image": NIFTY_PREVIEW_URL,
                "image_hash": hash,
                "animation_url": NIFTY_VIDEO_URL,
            }))
            .unwrap();

            assert_eq!(
                asset_urls(&metadata),
                [
                    (NIFTY_PREVIEW_URL.into(), "image".into()),
                    (NIFTY_VIDEO_URL.into(), "animation".into()),
                ]
            );
            assert!(
                serde_json::to_value(&metadata)
                    .unwrap()
                    .get("image_hash")
                    .is_none()
            );
            assert!(!format!("{metadata:?}").contains(SENTINEL));
        }
    }

    #[test]
    fn keeps_unrelated_image_and_animation_urls() {
        let image = "https://example.com/preview.png";
        let animation = "https://res.cloudinary.com/another-account/video/upload/animation.mp4";
        let metadata: EvmBackupMetadata = serde_json::from_value(serde_json::json!({
            "image": image,
            "image_hash": NIFTY_VIDEO_CID,
            "animation_url": animation,
        }))
        .unwrap();

        assert_eq!(
            asset_urls(&metadata),
            [
                (image.into(), "image".into()),
                (animation.into(), "animation".into()),
            ]
        );
    }
}

#[cfg(test)]
mod generate_cryptopunks_data_uri_tests {
    use super::*;

    struct MockPunks;

    #[async_trait::async_trait]
    impl CryptoPunksContract for MockPunks {
        async fn punk_image_svg(&self, _punk_id: u16) -> Result<String, anyhow::Error> {
            Ok("data:image/svg+xml;utf8,<svg></svg>".to_string())
        }
        async fn punk_attributes(&self, _punk_id: u16) -> Result<String, anyhow::Error> {
            Ok("Male, Earring, Mohawk".to_string())
        }
    }

    #[tokio::test]
    async fn generates_valid_data_uri_with_mocked_contract() {
        use alloy_primitives::U256;
        let token_id = U256::from(0u64);
        let data_uri = generate_cryptopunks_data_uri_from_contract(&MockPunks, &token_id)
            .await
            .expect("ok");
        assert!(data_uri.starts_with("data:application/json;utf8,"));
        let json = data_uri.trim_start_matches("data:application/json;utf8,");
        let parsed: NFTMetadata = serde_json::from_str(json).expect("valid json");
        assert_eq!(parsed.name.as_deref(), Some("CryptoPunk #0"));
        assert!(
            parsed
                .image_url
                .as_deref()
                .unwrap_or("")
                .starts_with("data:image/svg+xml")
        );
        let attrs = parsed.attributes.unwrap();
        assert_eq!(attrs.first().unwrap().trait_type, "Type");
        assert_eq!(attrs.first().unwrap().value, serde_json::json!("Male"));
    }
}

#[cfg(test)]
mod new_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[tokio::test]
    async fn constructs_with_valid_rpc_and_storage_config() {
        let storage = crate::StorageConfig {
            output_path: Some(std::path::PathBuf::from("/tmp")),
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        };
        let proc = EvmChainProcessor::new(
            "https://eth.llamarpc.com",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .await
        .expect("new ok");
        // basic sanity
        let _ = proc.http_client();
        let _ = proc.ipfs_pinning_providers();
        let out = proc.output_path();
        assert!(out.is_some());
    }
}

#[cfg(test)]
mod ipfs_pinning_providers_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[tokio::test]
    async fn returns_configured_providers() {
        let storage = crate::StorageConfig {
            output_path: None,
            prune_redundant: false,
            ipfs_pinning_configs: vec![crate::ipfs::IpfsPinningConfig::IpfsPinningService {
                base_url: "http://example.com".to_string(),
                bearer_token_env: None,
            }],
        };
        let proc = EvmChainProcessor::new(
            "https://eth.llamarpc.com",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .await
        .expect("new ok");
        assert_eq!(proc.ipfs_pinning_providers().len(), 1);
    }
}

#[cfg(test)]
mod http_client_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[tokio::test]
    async fn returns_http_client_reference() {
        let storage = crate::StorageConfig {
            output_path: None,
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        };
        let proc = EvmChainProcessor::new(
            "https://eth.llamarpc.com",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .await
        .expect("new ok");
        let _client_ref = proc.http_client();
    }
}

#[cfg(test)]
mod output_path_tests {
    use super::*;
    use crate::chain::NFTChainProcessor;

    #[tokio::test]
    async fn returns_configured_output_path() {
        let storage = crate::StorageConfig {
            output_path: Some(std::path::PathBuf::from("/tmp")),
            prune_redundant: false,
            ipfs_pinning_configs: vec![],
        };
        let proc = EvmChainProcessor::new(
            "https://eth.llamarpc.com",
            storage,
            crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        )
        .await
        .expect("new ok");
        assert_eq!(proc.output_path().unwrap().to_str().unwrap(), "/tmp");
    }
}
