//! Size UnixFS files and directories using only file lengths and raw metadata
//! blocks. A file's size is its exact logical length. A directory entry is
//! sized from its DAG-PB Link.Tsize, so a directory costs one request per
//! block of links instead of one per file. Tsize also counts block encoding
//! overhead: a few bytes per block.
//! <https://specs.ipfs.tech/unixfs/>
//! <https://specs.ipfs.tech/http-gateways/trustless-gateway/>

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use data_encoding::BASE32_NOPAD;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use sha2::{Digest, Sha256, Sha512};
use tokio::io::AsyncReadExt;
use url::Url;

use crate::envvar::ProcessEnv;
use crate::ipfs::url::{construct_gateway_url, decode_cidv0, read_uvarint, subdomain_label};

use super::HttpClient;
use super::fetch::bearer_token_for;
use super::limits::response_reader;

const DAG_PB: u64 = 0x70;
const RAW: u64 = 0x55;
const RAW_MEDIA_TYPE: &str = "application/vnd.ipld.raw";
const MAX_CID_BYTES: usize = 150;
const MAX_INLINE_BYTES: usize = 128;
const MAX_BLOCK_BYTES: u64 = 2 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REQUESTS: usize = 2048;
const MAX_DEPTH: usize = 64;
const ESTIMATE_TIMEOUT: Duration = Duration::from_secs(45);
// Leaves most of the estimate's budget for the next gateway when one hangs.
const BLOCK_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024;

/// Verified directory blocks kept across estimates. Tokens of a collection
/// usually resolve through one directory, whose block can be hundreds of
/// kilobytes. Bounded by the encoded size of the blocks it holds.
#[derive(Default)]
pub(super) struct DirectoryCache {
    nodes: HashMap<String, Arc<Node>>,
    bytes: u64,
}

impl DirectoryCache {
    fn insert(&mut self, cid: &str, node: &Arc<Node>, bytes: u64) {
        assert!(bytes <= MAX_BLOCK_BYTES);
        if self.nodes.contains_key(cid) {
            return;
        }
        // Blocks are immutable and cheap to refetch, so start over when full.
        if self.bytes + bytes > MAX_CACHE_BYTES {
            self.nodes.clear();
            self.bytes = 0;
        }
        self.nodes.insert(cid.to_owned(), Arc::clone(node));
        self.bytes += bytes;
    }
}

pub(super) async fn estimate(client: &HttpClient, source: &str, path: &str) -> Result<u64> {
    let mut segments = path.split('/').filter(|part| !part.is_empty());
    let mut cid = Cid::from_text(segments.next().context("Missing IPFS CID")?)?;
    let segments = segments
        .map(|part| {
            let name = urlencoding::decode(part).context("Invalid IPFS path encoding")?;
            ensure!(
                !name.contains(['/', '\0']) && name != "." && name != "..",
                "Invalid IPFS path segment"
            );
            Ok(name)
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(segments.len() <= MAX_DEPTH, "IPFS path exceeds depth limit");

    let origin = Url::parse(source)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| {
            let subdomain = url
                .host_str()
                .and_then(|host| host.split_once(".ipfs."))
                .is_some_and(|(label, _)| label.eq_ignore_ascii_case(&cid.text));
            (url, subdomain)
        });
    let mut estimator = Estimator {
        client,
        origin,
        sizes: HashMap::new(),
        failed: HashSet::new(),
        requests: 0,
        metadata_bytes: 0,
    };
    tokio::time::timeout(ESTIMATE_TIMEOUT, async {
        for name in segments {
            cid = estimator.find_child(cid, &name).await?;
        }
        estimator.size(cid, 0, false).await
    })
    .await
    .context("IPFS size estimation timed out")?
}

struct Estimator<'a> {
    client: &'a HttpClient,
    origin: Option<(Url, bool)>,
    sizes: HashMap<(String, bool), u64>,
    /// Gateways that failed a request, tried last from then on: `None` is the
    /// source URL's own gateway, `Some` indexes the configured ones.
    failed: HashSet<Option<usize>>,
    requests: usize,
    metadata_bytes: u64,
}

impl Estimator<'_> {
    fn size(
        &mut self,
        cid: Cid,
        depth: usize,
        shard: bool,
    ) -> futures::future::BoxFuture<'_, Result<u64>> {
        Box::pin(async move {
            ensure!(depth <= MAX_DEPTH, "IPFS directory exceeds depth limit");
            let key = (cid.text.clone(), shard);
            if let Some(size) = self.sizes.get(&key) {
                return Ok(*size);
            }

            let size = if cid.codec == RAW && !shard {
                self.raw_size(&cid).await?
            } else {
                let node = self.block(&cid).await?;
                match &*node {
                    Node::File(size) if !shard => *size,
                    Node::Symlink if !shard && depth != 0 => 0,
                    Node::Directory(links) if !shard => self.sum_links(links, depth).await?,
                    Node::Shard(links) => self.sum_links(links, depth).await?,
                    Node::Symlink if !shard => {
                        bail!("Cannot estimate the target of an IPFS symlink")
                    }
                    _ => bail!("Invalid UnixFS directory shard"),
                }
            };
            self.sizes.insert(key, size);
            Ok(size)
        })
    }

    async fn sum_links(&mut self, links: &[Link], depth: usize) -> Result<u64> {
        let mut total = 0u64;
        for link in links {
            let size = match link.tsize {
                // Only a raw leaf can truthfully declare zero bytes.
                Some(size) if size != 0 || link.cid.codec == RAW => size,
                _ => self.size(link.cid.clone(), depth + 1, link.shard).await?,
            };
            total = total
                .checked_add(size)
                .context("IPFS directory size overflow")?;
        }
        Ok(total)
    }

    async fn find_child(&mut self, cid: Cid, name: &str) -> Result<Cid> {
        // Traverse physical HAMT shards when looking up a logical entry. We
        // don't need to trust a gateway's index rewrite or HTML listing.
        let mut pending = vec![(cid, 0)];
        let mut seen = HashSet::new();
        while let Some((cid, depth)) = pending.pop() {
            ensure!(depth <= MAX_DEPTH, "IPFS directory exceeds depth limit");
            if !seen.insert(cid.text.clone()) {
                continue;
            }
            let node = self.block(&cid).await?;
            match &*node {
                Node::Directory(links) if depth == 0 => {
                    if let Some(link) = links.iter().find(|link| link.name == name) {
                        return Ok(link.cid.clone());
                    }
                }
                Node::Shard(links) => {
                    for link in links {
                        if link.shard {
                            pending.push((link.cid.clone(), depth + 1));
                        } else if link.name == name {
                            return Ok(link.cid.clone());
                        }
                    }
                }
                _ => bail!("IPFS path does not resolve through a directory"),
            }
        }
        bail!("IPFS path not found")
    }

    async fn block(&mut self, cid: &Cid) -> Result<Arc<Node>> {
        ensure!(cid.codec == DAG_PB, "Unsupported IPFS block codec");
        if cid.hash == 0 {
            return Ok(Arc::new(parse_node(&cid.digest)?));
        }
        let cached = self.directories().nodes.get(&cid.text).cloned();
        if let Some(node) = cached {
            return Ok(node);
        }
        ensure!(
            matches!((cid.hash, cid.digest.len()), (0x12, 32) | (0x13, 64)),
            "Unsupported IPFS metadata hash"
        );
        match self.request_block(Method::GET, cid).await? {
            BlockResponse::Metadata(node) => Ok(node),
            BlockResponse::Length(_) => bail!("Expected an IPFS metadata block"),
        }
    }

    fn directories(&self) -> std::sync::MutexGuard<'_, DirectoryCache> {
        // The cache holds no invariant a panicking holder could break.
        let cache = &self.client.clients.ipfs_directories;
        cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    async fn raw_size(&mut self, cid: &Cid) -> Result<u64> {
        if cid.hash == 0 {
            return Ok(cid.digest.len() as u64);
        }
        match self.request_block(Method::HEAD, cid).await? {
            BlockResponse::Length(size) => Ok(size),
            BlockResponse::Metadata(_) => bail!("Expected an IPFS block length"),
        }
    }

    async fn request_block(&mut self, method: Method, cid: &Cid) -> Result<BlockResponse> {
        let relative = format!("ipfs://{}?format=raw", cid.text);
        let gateways = &self.client.ipfs_gateways;
        let mut urls = Vec::new();
        if let Some(url) = self
            .origin
            .as_ref()
            .and_then(|(url, subdomain)| origin_block_url(url, *subdomain, &cid.text))
        {
            let token = bearer_token_for(&url, gateways, &ProcessEnv);
            urls.push((None, url, token));
        }
        for (index, gateway) in gateways.iter().enumerate() {
            let url = construct_gateway_url(&relative, &cid.text, gateway);
            if !urls.iter().any(|(_, existing, _)| *existing == url) {
                urls.push((Some(index), url, gateway.resolve_bearer_token(&ProcessEnv)));
            }
        }
        // A dead or rate-limited gateway must not cost a request per block.
        urls.sort_by_key(|(gateway, _, _)| self.failed.contains(gateway));
        let mut error = anyhow!("No IPFS raw-block gateway is configured");
        for (gateway, url, token) in urls {
            ensure!(
                self.requests < MAX_REQUESTS,
                "IPFS estimation exceeded request limit"
            );
            self.requests += 1;
            let result = async {
                let mut request = self
                    .client
                    .request(method.clone(), &url, true)
                    .await?
                    .timeout(BLOCK_TIMEOUT)
                    .header(ACCEPT, RAW_MEDIA_TYPE)
                    .header(ACCEPT_ENCODING, "identity");
                if let Some(token) = token {
                    request = request.bearer_auth(token);
                }
                let response = request.send().await.map_err(reqwest::Error::without_url)?;
                ensure!(
                    response.status() == StatusCode::OK,
                    "IPFS raw-block HTTP {}",
                    response.status()
                );
                let headers = response.headers();
                let content_type = headers
                    .get(CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.split(';').next().map(str::trim));
                ensure!(
                    content_type.is_some_and(|value| value.eq_ignore_ascii_case(RAW_MEDIA_TYPE)),
                    "IPFS gateway does not provide raw-block responses"
                );
                ensure!(
                    headers
                        .get(CONTENT_ENCODING)
                        .is_none_or(|value| value == "identity"),
                    "IPFS gateway returned an encoded raw block"
                );
                if method == Method::HEAD {
                    let length = headers
                        .get(CONTENT_LENGTH)
                        .and_then(|value| value.to_str().ok()?.parse().ok())
                        .context("Raw IPFS response missing Content-Length")?;
                    return Ok(BlockResponse::Length(length));
                }

                let limit = MAX_BLOCK_BYTES.min(MAX_METADATA_BYTES - self.metadata_bytes);
                let mut reader = response_reader(response, limit)?;
                let mut bytes = Vec::new();
                let result = reader.read_to_end(&mut bytes).await;
                self.metadata_bytes += bytes.len() as u64;
                result?;
                let matches = match cid.hash {
                    0x12 => Sha256::digest(&bytes)[..] == cid.digest,
                    _ => Sha512::digest(&bytes)[..] == cid.digest,
                };
                ensure!(matches, "IPFS metadata block does not match its CID");
                let node = Arc::new(parse_node(&bytes)?);
                if matches!(*node, Node::Directory(_) | Node::Shard(_)) {
                    self.directories()
                        .insert(&cid.text, &node, bytes.len() as u64);
                }
                Ok(BlockResponse::Metadata(node))
            }
            .await;
            match result {
                Ok(decoded) => return Ok(decoded),
                Err(err) => {
                    self.failed.insert(gateway);
                    error = err;
                }
            }
        }
        Err(error)
    }
}

fn origin_block_url(source: &Url, subdomain: bool, cid: &str) -> Option<String> {
    let mut url = source.clone();
    // Credentials stay with the host they were issued for.
    let mut same_host = true;
    if subdomain {
        let (_, suffix) = source.host_str()?.split_once(".ipfs.")?;
        let host = format!("{}.ipfs.{suffix}", subdomain_label(cid));
        if source.host_str() != Some(&host) {
            url.set_username("").ok()?;
            url.set_password(None).ok()?;
            same_host = false;
        }
        url.set_host(Some(&host)).ok()?;
        url.set_path("/");
    } else {
        let (prefix, _) = source.path().split_once("/ipfs/")?;
        url.set_path(&format!("{prefix}/ipfs/{cid}"));
    }
    let query: Vec<_> = source
        .query_pairs()
        .filter(|(key, _)| same_host && key != "format")
        .collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(query)
        .append_pair("format", "raw");
    url.set_fragment(None);
    Some(url.into())
}

enum BlockResponse {
    Length(u64),
    Metadata(Arc<Node>),
}

#[derive(Clone)]
struct Cid {
    text: String,
    codec: u64,
    hash: u64,
    digest: Vec<u8>,
}

impl Cid {
    fn from_text(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= 1 + (MAX_CID_BYTES * 8).div_ceil(5),
            "IPFS CID exceeds length limit"
        );
        let bytes = if let Some(bytes) = decode_cidv0(text) {
            bytes
        } else {
            let base32 = text
                .strip_prefix('b')
                .context("Unsupported IPFS CID encoding")?;
            BASE32_NOPAD
                .decode(base32.to_ascii_uppercase().as_bytes())
                .context("Invalid IPFS CID")?
        };
        Self::from_bytes(&bytes)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_CID_BYTES,
            "IPFS CID exceeds length limit"
        );
        let (text, codec, multihash) = if bytes.len() == 34 && bytes.starts_with(&[0x12, 32]) {
            (bs58::encode(bytes).into_string(), DAG_PB, bytes)
        } else {
            let (version, next) = varint(bytes)?;
            ensure!(version == 1, "Unsupported IPFS CID version");
            let (codec, multihash) = varint(next)?;
            (
                format!("b{}", BASE32_NOPAD.encode(bytes).to_ascii_lowercase()),
                codec,
                multihash,
            )
        };
        let (hash, next) = varint(multihash)?;
        let (len, digest) = varint(next)?;
        ensure!(len == digest.len() as u64, "Invalid IPFS CID hash length");
        ensure!(
            hash != 0 || digest.len() <= MAX_INLINE_BYTES,
            "IPFS inline block exceeds size limit"
        );
        Ok(Self {
            text,
            codec,
            hash,
            digest: digest.to_owned(),
        })
    }
}

enum Node {
    File(u64),
    Directory(Vec<Link>),
    Shard(Vec<Link>),
    Symlink,
}

struct Link {
    cid: Cid,
    name: String,
    tsize: Option<u64>,
    shard: bool,
}

fn parse_node(bytes: &[u8]) -> Result<Node> {
    let mut fields = Fields(bytes);
    let mut data = None;
    let mut links = Vec::new();
    while let Some((tag, value)) = fields.next()? {
        match (tag, value) {
            (1, Field::Bytes(bytes)) => data = Some(bytes),
            (2, Field::Bytes(bytes)) => links.push(bytes),
            _ => {}
        }
    }

    let mut unixfs = Fields(data.context("Missing UnixFS block data")?);
    let (mut kind, mut inline_size, mut file_size, mut fanout, mut hash_type) =
        (None, 0, 0, 0u64, 0);
    let (mut child_size, mut child_count) = (0u64, 0);
    while let Some((tag, value)) = unixfs.next()? {
        match (tag, value) {
            (1, Field::Integer(value)) => kind = Some(value),
            (2, Field::Bytes(value)) => inline_size = value.len() as u64,
            (3, Field::Integer(value)) => file_size = value,
            (4, Field::Integer(value)) => {
                child_count += 1;
                child_size = child_size
                    .checked_add(value)
                    .context("UnixFS file size overflow")?;
            }
            (4, Field::Bytes(mut packed)) => {
                while !packed.is_empty() {
                    let (value, next) = varint(packed)?;
                    packed = next;
                    child_count += 1;
                    child_size = child_size
                        .checked_add(value)
                        .context("UnixFS file size overflow")?;
                }
            }
            (5, Field::Integer(value)) => hash_type = value,
            (6, Field::Integer(value)) => fanout = value,
            _ => {}
        }
    }

    match kind {
        Some(0 | 2) => {
            ensure!(
                child_count == links.len(),
                "UnixFS file chunk count does not match"
            );
            ensure!(
                inline_size.checked_add(child_size) == Some(file_size),
                "UnixFS file size does not match"
            );
            Ok(Node::File(file_size))
        }
        Some(1) => Ok(Node::Directory(parse_links(links, 0)?)),
        Some(4) => Ok(Node::Symlink),
        Some(5) => {
            ensure!(hash_type == 0x22, "Unsupported UnixFS shard hash");
            ensure!(
                fanout.is_power_of_two() && (2..=1024).contains(&fanout),
                "Invalid UnixFS shard fanout"
            );
            let prefix_len = ((fanout - 1).ilog2() + 1).div_ceil(4) as usize;
            Ok(Node::Shard(parse_links(links, prefix_len)?))
        }
        _ => bail!("Unsupported UnixFS node type"),
    }
}

fn parse_links(links: Vec<&[u8]>, prefix_len: usize) -> Result<Vec<Link>> {
    let mut names = HashSet::new();
    links
        .into_iter()
        .map(|bytes| {
            let mut fields = Fields(bytes);
            let (mut cid, mut name, mut tsize) = (None, None, None);
            while let Some((tag, value)) = fields.next()? {
                match (tag, value) {
                    (1, Field::Bytes(value)) => cid = Some(Cid::from_bytes(value)?),
                    (2, Field::Bytes(value)) => name = Some(value),
                    (3, Field::Integer(value)) => tsize = Some(value),
                    _ => {}
                }
            }
            let name = name.context("Unnamed UnixFS directory link")?;
            ensure!(
                !name.is_empty() && names.insert(name),
                "Empty or duplicate UnixFS directory link"
            );
            let (prefix, name) = name
                .split_at_checked(prefix_len)
                .context("Invalid UnixFS shard link")?;
            ensure!(
                prefix.iter().all(u8::is_ascii_hexdigit),
                "Invalid UnixFS shard link prefix"
            );
            Ok(Link {
                cid: cid.context("Missing UnixFS directory link CID")?,
                name: std::str::from_utf8(name)
                    .context("Invalid UnixFS directory name")?
                    .to_owned(),
                tsize,
                shard: prefix_len != 0 && name.is_empty(),
            })
        })
        .collect()
}

fn varint(bytes: &[u8]) -> Result<(u64, &[u8])> {
    read_uvarint(bytes).context("Invalid IPFS varint")
}

// Only the wire types used in DAG-PB and UnixFS metadata are interpreted.
// Unknown fixed-width fields are safely skipped.
enum Field<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
    Other,
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next(&mut self) -> Result<Option<(u64, Field<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (tag_wire, next) = varint(self.0)?;
        let tag = tag_wire >> 3;
        ensure!(tag != 0, "Invalid UnixFS protobuf field");
        let (item, next) = match tag_wire & 7 {
            0 => {
                let (value, next) = varint(next)?;
                (Field::Integer(value), next)
            }
            2 => {
                let (length, next) = varint(next)?;
                let (value, next) = next
                    .split_at_checked(usize::try_from(length)?)
                    .context("Truncated UnixFS protobuf field")?;
                (Field::Bytes(value), next)
            }
            1 | 5 => {
                let length = if tag_wire & 7 == 1 { 8 } else { 4 };
                (
                    Field::Other,
                    next.get(length..)
                        .context("Truncated UnixFS protobuf field")?,
                )
            }
            _ => bail!("Invalid UnixFS protobuf wire type"),
        };
        self.0 = next;
        Ok(Some((tag, item)))
    }
}

#[cfg(test)]
mod origin_block_url_tests {
    use super::*;

    #[test]
    fn omits_source_credentials_when_switching_subdomains() {
        let root = "bafybeihchr7vmgjaasntayyatmp5sv6xza57iy2h4xj7g46bpjij6yhrmy";
        let leaf = "bafkreifkam6ns4aoolg3wedr4uzrs3kvq66p4pecirz6y2vlrngla62mxm";
        let origin = Url::parse(&format!(
            "https://user:password@{root}.ipfs.example.test/a/?token=x#b"
        ))
        .unwrap();
        let block = origin_block_url(&origin, true, leaf).unwrap();
        assert_eq!(
            block,
            format!("https://{leaf}.ipfs.example.test/?format=raw")
        );
    }

    #[test]
    fn keeps_source_query_credentials_on_the_same_host() {
        let root = "bafybeihchr7vmgjaasntayyatmp5sv6xza57iy2h4xj7g46bpjij6yhrmy";
        let leaf = "bafkreifkam6ns4aoolg3wedr4uzrs3kvq66p4pecirz6y2vlrngla62mxm";
        let origin = format!("https://example.test/ipfs/{root}/a.png?token=x&format=car#b");
        let block = origin_block_url(&Url::parse(&origin).unwrap(), false, leaf).unwrap();
        assert_eq!(
            block,
            format!("https://example.test/ipfs/{leaf}?token=x&format=raw")
        );
    }
}

#[cfg(test)]
mod estimate_tests {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::ipfs::config::IpfsGatewayType;

    const EMPTY_DIRECTORY: &[u8] = &[0x0a, 2, 0x08, 1];

    fn empty_directory_path() -> String {
        block_path(&cid(0x70, EMPTY_DIRECTORY))
    }

    fn cid(codec: u8, block: &[u8]) -> Vec<u8> {
        let mut cid = vec![1, codec, 0x12, 32];
        cid.extend(Sha256::digest(block));
        cid
    }

    fn block_path(cid: &[u8]) -> String {
        format!("/ipfs/b{}", BASE32_NOPAD.encode(cid).to_ascii_lowercase())
    }

    fn directory(links: &[(&[u8], &str, Option<u8>)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (cid, name, tsize) in links {
            let mut link = [&[0x0a, cid.len() as u8], *cid].concat();
            link.extend([&[0x12, name.len() as u8], name.as_bytes()].concat());
            if let Some(tsize) = tsize {
                link.extend([0x18, *tsize]);
            }
            block.extend([&[0x12, link.len() as u8], link.as_slice()].concat());
        }
        block.extend(EMPTY_DIRECTORY);
        block
    }

    async fn serve(server: &MockServer, block: &[u8], count: u64) -> Vec<u8> {
        let cid = cid(0x70, block);
        Mock::given(method("GET"))
            .and(path(block_path(&cid)))
            .and(query_param("format", "raw"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(block, RAW_MEDIA_TYPE))
            .expect(count)
            .mount(server)
            .await;
        cid
    }

    #[tokio::test]
    async fn sizes_directory_entries_from_link_tsize_without_requesting_them() {
        let server = MockServer::start().await;
        let file = cid(0x70, b"never requested");
        let leaf = cid(0x55, b"never requested");
        let root = directory(&[(&file, "a.json", Some(100)), (&leaf, "b.png", Some(27))]);
        let root = serve(&server, &root, 1).await;
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        let url = format!("{}{}", server.uri(), block_path(&root));
        assert_eq!(client.estimate_content_size(&url).await.unwrap(), 127);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    // The image directory of IKB Cachet de Garantie, whose 101 entries are
    // 15 MB PNGs: ipfs://QmXSSmNpkRLhWmDEQEZoLqyfg5zzvEriAvsbDyc6iLcgac
    #[tokio::test]
    async fn sizes_the_ikb_image_directory_from_its_block_alone() {
        let block = include_bytes!("../../tests/fixtures/ikb_image_directory.dagpb");
        let mut multihash = vec![0x12, 32];
        multihash.extend(Sha256::digest(block));
        let cid = bs58::encode(multihash).into_string();
        assert_eq!(cid, "QmXSSmNpkRLhWmDEQEZoLqyfg5zzvEriAvsbDyc6iLcgac");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/ipfs/{cid}")))
            .and(query_param("format", "raw"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(&block[..], RAW_MEDIA_TYPE))
            .expect(1)
            .mount(&server)
            .await;
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        // The token metadata links files through a gateway URL; the bare
        // directory is what the HTML index used to be measured for.
        for url in [
            format!("ipfs://{cid}"),
            format!("{}/ipfs/{cid}/", server.uri()),
        ] {
            let size = client.estimate_content_size(&url).await.unwrap();
            assert_eq!(size, 1_533_057_445);
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn fetches_a_directory_once_for_every_file_resolved_through_it() {
        let server = MockServer::start().await;
        let a = serve(&server, EMPTY_DIRECTORY, 1).await;
        let b = serve(&server, &directory(&[(&a, "nested", Some(9))]), 1).await;
        let root = directory(&[(&a, "a", Some(4)), (&b, "b", Some(60))]);
        let root = serve(&server, &root, 1).await;
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        let base = format!("{}{}", server.uri(), block_path(&root));
        for (name, size) in [("a", 0), ("b", 9), ("a", 0), ("b", 9)] {
            let url = format!("{base}/{name}");
            assert_eq!(client.estimate_content_size(&url).await.unwrap(), size);
        }
    }

    #[test]
    fn directory_cache_starts_over_at_its_byte_limit() {
        let node = Arc::new(Node::Directory(Vec::new()));
        let mut cache = DirectoryCache::default();
        let blocks = MAX_CACHE_BYTES / MAX_BLOCK_BYTES;
        for index in 0..blocks {
            cache.insert(&index.to_string(), &node, MAX_BLOCK_BYTES);
            cache.insert(&index.to_string(), &node, MAX_BLOCK_BYTES);
        }
        assert_eq!(
            (cache.nodes.len() as u64, cache.bytes),
            (blocks, MAX_CACHE_BYTES)
        );
        cache.insert("first rejected", &node, 1);
        assert_eq!((cache.nodes.len(), cache.bytes), (1, 1));
    }

    #[tokio::test]
    async fn bounds_path_and_directory_depth() {
        let server = MockServer::start().await;
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        // Entries without a declared size force a request per level.
        let mut cid = serve(&server, EMPTY_DIRECTORY, 1).await;
        let mut roots = Vec::new();
        for _ in 0..=MAX_DEPTH {
            cid = serve(&server, &directory(&[(&cid, "d", None)]), 1).await;
            roots.push(format!("{}{}", server.uri(), block_path(&cid)));
        }
        let [.., deepest_allowed, too_deep] = roots.as_slice() else {
            unreachable!()
        };
        assert_eq!(
            client.estimate_content_size(deepest_allowed).await.unwrap(),
            0
        );
        let error = client.estimate_content_size(too_deep).await.unwrap_err();
        assert_eq!(error.to_string(), "IPFS directory exceeds depth limit");

        let too_long = format!("{too_deep}{}", "/d".repeat(MAX_DEPTH + 1));
        let error = client.estimate_content_size(&too_long).await.unwrap_err();
        assert_eq!(error.to_string(), "IPFS path exceeds depth limit");
    }

    #[tokio::test]
    async fn traverses_directory_entries_that_declare_no_size() {
        let server = MockServer::start().await;
        // A dag-pb entry cannot be empty on the wire, so a zero is not a size.
        let nested = directory(&[(&cid(0x55, b"leaf"), "c", Some(7))]);
        let nested = serve(&server, &nested, 1).await;
        let leaf = cid(0x55, b"four");
        Mock::given(method("HEAD"))
            .and(path(block_path(&leaf)))
            .and(query_param("format", "raw"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", RAW_MEDIA_TYPE)
                    .insert_header("Content-Length", "4"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let root = directory(&[(&nested, "a", Some(0)), (&leaf, "b", None)]);
        let root = serve(&server, &root, 1).await;
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        let url = format!("{}{}", server.uri(), block_path(&root));
        assert_eq!(client.estimate_content_size(&url).await.unwrap(), 7 + 4);
    }

    #[tokio::test]
    async fn stops_asking_a_failed_gateway_first() {
        let origin = MockServer::start().await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(522))
            .expect(1)
            .mount(&origin)
            .await;
        let child = serve(&fallback, EMPTY_DIRECTORY, 1).await;
        let root = directory(&[(&child, "a", Some(4))]);
        let root = serve(&fallback, &root, 1).await;
        let client = HttpClient::new().with_gateways(vec![(fallback.uri(), IpfsGatewayType::Path)]);
        let url = format!("{}{}/a", origin.uri(), block_path(&root));
        assert_eq!(client.estimate_content_size(&url).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn gives_up_on_a_gateway_that_exceeds_the_block_timeout() {
        let hanging = MockServer::start().await;
        let fallback = MockServer::start().await;
        let block = ResponseTemplate::new(200).set_body_raw(EMPTY_DIRECTORY, RAW_MEDIA_TYPE);
        Mock::given(method("GET"))
            .respond_with(block.set_delay(BLOCK_TIMEOUT * 5))
            .expect(1)
            .mount(&hanging)
            .await;
        serve(&fallback, EMPTY_DIRECTORY, 1).await;
        let client = HttpClient::new().with_gateways(vec![
            (hanging.uri(), IpfsGatewayType::Path),
            (fallback.uri(), IpfsGatewayType::Path),
        ]);
        let start = std::time::Instant::now();
        let url = format!("ipfs:/{}", empty_directory_path());
        assert_eq!(client.estimate_content_size(&url).await.unwrap(), 0);
        assert!(start.elapsed() < BLOCK_TIMEOUT * 3);
    }

    #[tokio::test]
    async fn falls_back_when_the_gateway_sends_the_wrong_raw_block() {
        let origin = MockServer::start().await;
        let fallback = MockServer::start().await;
        let cid_path = empty_directory_path();
        Mock::given(method("GET"))
            .and(path(&cid_path))
            .and(query_param("format", "raw"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw([0x0a, 2, 0x08, 4], RAW_MEDIA_TYPE),
            )
            .expect(1)
            .mount(&origin)
            .await;
        Mock::given(method("GET"))
            .and(path(&cid_path))
            .and(query_param("format", "raw"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(EMPTY_DIRECTORY, RAW_MEDIA_TYPE))
            .expect(1)
            .mount(&fallback)
            .await;
        let client = HttpClient::new().with_gateways(vec![
            (origin.uri(), IpfsGatewayType::Path),
            (fallback.uri(), IpfsGatewayType::Path),
        ]);
        let url = format!("{}{cid_path}", origin.uri());
        assert_eq!(client.estimate_content_size(&url).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn rejects_unavailable_or_incorrect_metadata_instead_of_sizing_html() {
        let server = MockServer::start().await;
        let cid_path = empty_directory_path();
        let url = format!("{}{cid_path}", server.uri());
        let client = HttpClient::new().with_gateways(vec![(server.uri(), IpfsGatewayType::Path)]);
        Mock::given(method("HEAD"))
            .and(path(&cid_path))
            .respond_with(ResponseTemplate::new(200).insert_header("Content-Length", "9000"))
            .expect(0)
            .mount(&server)
            .await;
        for (response, expected) in [
            (
                ResponseTemplate::new(200).set_body_string("<html>directory</html>"),
                "IPFS gateway does not provide raw-block responses",
            ),
            (
                ResponseTemplate::new(200).set_body_raw([0x0a, 2, 0x08, 4], RAW_MEDIA_TYPE),
                "IPFS metadata block does not match its CID",
            ),
        ] {
            let _gateway = Mock::given(method("GET"))
                .and(path(&cid_path))
                .and(query_param("format", "raw"))
                .respond_with(response)
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            assert_eq!(
                client
                    .estimate_content_size(&url)
                    .await
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }
    }
}
