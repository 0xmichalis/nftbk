use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, RequestBuilder, Response, StatusCode, Url, redirect, retry};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use super::provider::{IpfsPinningProvider, PinRequest, PinResponse, PinResponseStatus};
use super::url::is_valid_cid;

use crate::USER_AGENT;
use crate::errors::endpoint_host;
use crate::httpclient::response_reader;

const FILES_PER_PAGE: usize = 2_000;
// Lighthouse returns up to 2,000 files per page. Bound the time and memory
// spent scanning large accounts, allowing 4 KiB of JSON per file on average.
const MAX_FILE_PAGES: usize = 100;
const MAX_PAGE_BYTES: u64 = 8 * 1024 * 1024;
const FILE_SCAN_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FilePage {
    file_list: Vec<FileRecord>,
    last_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileRecord {
    id: String,
    cid: String,
    file_name: Option<String>,
    file_size_in_bytes: Option<FileSize>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FileSize {
    Bytes(u64),
    Text(String),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PinCid<'a> {
    cid: &'a str,
    file_name: &'a str,
}

const NFTBK_PIN_ID: &str = "nftbk_pin_id";

#[derive(Clone)]
pub struct LighthouseClient {
    http: Client,
    base_url: String,
}

impl fmt::Debug for LighthouseClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LighthouseClient")
            .field("host", &endpoint_host(&self.base_url))
            .finish_non_exhaustive()
    }
}

impl LighthouseClient {
    pub fn new(base_url: &str, api_key: &str) -> Result<Self> {
        let url = Url::parse(base_url).context("Invalid Lighthouse API base URL")?;
        ensure!(
            matches!(url.scheme(), "https" | "http")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "Lighthouse API base URL must be an HTTP(S) origin"
        );

        let api_key = api_key.trim();
        ensure!(!api_key.is_empty(), "Lighthouse requires an API key");
        let mut token = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .context("Invalid Lighthouse API key")?;
        token.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, token);
        let http = Client::builder()
            .user_agent(USER_AGENT)
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(1)
            // The worker reconciles a submission whose response was interrupted.
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .build()
            .map_err(reqwest::Error::without_url)
            .context("Creating Lighthouse HTTP client")?;
        Ok(Self {
            http,
            base_url: url.as_str().trim_end_matches('/').into(),
        })
    }

    async fn send(request: RequestBuilder, operation: &str) -> Result<Response> {
        request
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("Lighthouse {operation} request failed"))
    }

    fn check_status(response: &Response, operation: &str) -> Result<()> {
        let status = response.status();
        ensure!(
            status.is_success(),
            "Lighthouse {operation} failed (HTTP {status})"
        );
        Ok(())
    }

    async fn file_page(&self, last_key: &str) -> Result<FilePage> {
        let request = self
            .http
            .get(format!("{}/api/user/files_uploaded", self.base_url))
            .query(&[("lastKey", last_key)]);
        let response = Self::send(request, "list files").await?;
        Self::check_status(&response, "list files")?;

        let mut body = Vec::new();
        response_reader(response, MAX_PAGE_BYTES)?
            .read_to_end(&mut body)
            .await
            .context("Reading Lighthouse file page")?;
        let page: FilePage = serde_json::from_slice(&body)
            .map_err(|_| anyhow::anyhow!("Invalid Lighthouse file page JSON"))?;
        ensure!(
            page.file_list.len() <= FILES_PER_PAGE,
            "Lighthouse file page exceeded the record limit"
        );
        Ok(page)
    }

    async fn scan_files<T>(
        &self,
        mut visit: impl FnMut(FileRecord) -> Result<Option<T>> + Send,
    ) -> Result<Option<T>> {
        tokio::time::timeout(FILE_SCAN_TIMEOUT, async {
            let mut cursor = "null".to_owned();
            let mut seen = HashSet::new();
            for _ in 0..MAX_FILE_PAGES {
                let page = self.file_page(&cursor).await?;
                let next = page.last_key.or_else(|| {
                    if page.file_list.len() == FILES_PER_PAGE {
                        page.file_list.last().map(|file| file.id.clone())
                    } else {
                        None
                    }
                });
                for file in page.file_list {
                    if let Some(result) = visit(file)? {
                        return Ok(Some(result));
                    }
                }

                let Some(next) = next else {
                    return Ok(None);
                };
                ensure!(
                    !next.is_empty() && next != "null" && seen.insert(next.clone()),
                    "Lighthouse file pagination did not advance"
                );
                cursor = next;
            }
            bail!("Lighthouse file scan exceeded {MAX_FILE_PAGES} pages");
        })
        .await
        .context("Lighthouse file scan timed out")?
    }

    async fn find_file(
        &self,
        matches: impl Fn(&FileRecord) -> bool + Send,
    ) -> Result<Option<PinResponse>> {
        self.scan_files(move |file| matches(&file).then(|| self.file_pin(file)).transpose())
            .await
    }

    fn file_pin(&self, file: FileRecord) -> Result<PinResponse> {
        let id = Uuid::parse_str(&file.id).context("Invalid Lighthouse file ID")?;
        let size = match file.file_size_in_bytes {
            Some(FileSize::Bytes(size)) => Some(size),
            Some(FileSize::Text(size)) => size.parse().ok(),
            None => None,
        };
        let metadata = file
            .file_name
            .as_deref()
            .and_then(|name| name.strip_prefix("nftbk-"))
            .and_then(|id| Uuid::parse_str(id).ok())
            .map(|id| Map::from_iter([(NFTBK_PIN_ID.into(), id.to_string().into())]));
        Ok(PinResponse {
            id: id.to_string(),
            cid: file.cid,
            status: PinResponseStatus::Pinned,
            provider_type: self.provider_type().into(),
            provider_url: self.provider_url().into(),
            metadata,
            size,
        })
    }
}

#[async_trait]
impl IpfsPinningProvider for LighthouseClient {
    fn provider_type(&self) -> &str {
        "lighthouse"
    }

    fn provider_url(&self) -> &str {
        &self.base_url
    }

    async fn create_pin(&self, request: &PinRequest) -> Result<PinResponse> {
        ensure!(is_valid_cid(&request.cid), "Invalid CID for Lighthouse pin");
        let pin_id = request
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get(NFTBK_PIN_ID))
            .and_then(Value::as_str);
        let file_name = match pin_id {
            Some(id) => format!("nftbk-{id}"),
            None => request
                .name
                .clone()
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| format!("nftbk-{}", Uuid::new_v4())),
        };
        let response = Self::send(
            self.http
                .post(format!("{}/api/lighthouse/pin", self.base_url))
                .json(&PinCid {
                    cid: &request.cid,
                    file_name: &file_name,
                }),
            "pin CID",
        )
        .await?;
        Self::check_status(&response, "pin CID")?;
        drop(response);

        // Lighthouse identifies pins by the UUID in the account's file list.
        self.find_file(|file| {
            file.cid == request.cid && file.file_name.as_deref() == Some(file_name.as_str())
        })
        .await?
        .context("Lighthouse accepted the pin, but its file record is not visible")
    }

    async fn get_pin(&self, request_id: &str) -> Result<PinResponse> {
        let id = Uuid::parse_str(request_id).context("Invalid Lighthouse file ID")?;
        let id = id.to_string();
        self.find_file(|file| file.id == id && is_valid_cid(&file.cid))
            .await?
            .context("Lighthouse pin was not found in the account file list")
    }

    async fn list_pins(&self) -> Result<Vec<PinResponse>> {
        let mut pins = Vec::new();
        self.scan_files::<()>(|file| {
            if is_valid_cid(&file.cid) {
                pins.push(self.file_pin(file)?);
            }
            Ok(None)
        })
        .await?;
        Ok(pins)
    }

    async fn find_pin(&self, cid: &str, pin_id: &str) -> Result<Option<PinResponse>> {
        ensure!(is_valid_cid(cid), "Invalid CID for Lighthouse pin lookup");
        let name = format!("nftbk-{pin_id}");
        self.find_file(|file| file.cid == cid && file.file_name.as_deref() == Some(name.as_str()))
            .await
    }

    async fn delete_pin(&self, request_id: &str) -> Result<()> {
        let id = Uuid::parse_str(request_id).context("Invalid Lighthouse file ID")?;
        let request = self
            .http
            .delete(format!("{}/api/user/delete_file", self.base_url))
            .query(&[("id", id.to_string())]);
        let response = Self::send(request, "delete file").await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Self::check_status(&response, "delete file")
    }
}

#[cfg(test)]
mod test_support {
    use serde_json::{Value, json};
    pub(super) use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param},
    };

    use super::LighthouseClient;

    pub(super) const API_KEY: &str = "lighthouse-sentinel-secret";
    pub(super) const CID: &str = "QmeMsykMDyD76zpAbinCy1cjb1KL6CVNBfB44am15U1XHh";
    pub(super) const OTHER_CID: &str =
        "bafkreidivzimqfqtoqxkrpge6bjyhlvxqs3rhe73owtmdulaxr5do5in7u";
    pub(super) const LOCAL_ID: &str = "2db13f76-c09c-4012-aa1c-98f9f05558f0";
    pub(super) const FILE_ID: &str = "b5f60ba0-b708-41a3-b0f2-5c808ce63b48";
    pub(super) const LIST_PATH: &str = "/api/user/files_uploaded";
    pub(super) const PIN_PATH: &str = "/api/lighthouse/pin";
    pub(super) const DELETE_PATH: &str = "/api/user/delete_file";

    pub(super) fn client(server: &MockServer) -> LighthouseClient {
        LighthouseClient::new(&server.uri(), API_KEY).unwrap()
    }

    pub(super) fn file(id: &str, cid: &str, name: &str, size: Value) -> Value {
        json!({ "id": id, "cid": cid, "fileName": name, "fileSizeInBytes": size })
    }
}

#[cfg(test)]
mod new_tests {
    use super::{test_support::*, *};

    #[test]
    fn keeps_credentials_out_of_debug_and_validation_errors() {
        let client = LighthouseClient::new("https://example.invalid/", API_KEY).unwrap();
        assert_eq!(client.provider_url(), "https://example.invalid");
        let debug = format!("{client:?}");
        assert!(debug.contains("example.invalid"));
        assert!(!debug.contains(API_KEY));

        let bad_url = format!("https://example.invalid/?key={API_KEY}");
        let bad_key = format!("{API_KEY}\nnext-line");
        for (url, key) in [
            (bad_url.as_str(), API_KEY),
            ("https://example.invalid", bad_key.as_str()),
            ("https://example.invalid", "  "),
        ] {
            let error = LighthouseClient::new(url, key).unwrap_err();
            assert!(!format!("{error:?}").contains(API_KEY));
        }
    }
}

#[cfg(test)]
mod create_pin_tests {
    use serde_json::json;

    use super::{test_support::*, *};

    #[tokio::test]
    async fn submits_cid_and_recovers_the_account_file_id_by_correlation_name() {
        let server = MockServer::start().await;
        let name = format!("nftbk-{LOCAL_ID}");
        let auth = format!("Bearer {API_KEY}");
        Mock::given(method("POST"))
            .and(path(PIN_PATH))
            .and(header("authorization", auth.as_str()))
            .and(header("user-agent", USER_AGENT))
            .and(body_json(json!({ "cid": CID, "fileName": name })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(query_param("lastKey", "null"))
            .and(header("authorization", auth.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [
                    file("3bcc8405-df83-4afe-8119-f020233eefa5", CID, "existing", json!(100)),
                    file(FILE_ID, CID, &name, json!("123")),
                ],
                "totalFiles": 2,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pin = client(&server)
            .create_pin(&PinRequest {
                cid: CID.into(),
                name: Some("metadata.json".into()),
                metadata: Some(Map::from_iter([(NFTBK_PIN_ID.into(), LOCAL_ID.into())])),
            })
            .await
            .unwrap();

        assert_eq!(pin.id, FILE_ID);
        assert_eq!(pin.cid, CID);
        assert_eq!(pin.status, PinResponseStatus::Pinned);
        assert_eq!(pin.provider_type, "lighthouse");
        assert_eq!(pin.provider_url, server.uri());
        assert_eq!(pin.size, Some(123));
        assert_eq!(pin.metadata.unwrap()[NFTBK_PIN_ID], LOCAL_ID);
    }

    #[tokio::test]
    async fn reports_http_failure_without_echoing_the_response_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(PIN_PATH))
            .and(body_json(
                json!({ "cid": CID, "fileName": "metadata.json" }),
            ))
            .respond_with(ResponseTemplate::new(429).set_body_string(API_KEY))
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server)
            .create_pin(&PinRequest {
                cid: CID.into(),
                name: Some("metadata.json".into()),
                metadata: None,
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("429"));
        assert!(!format!("{error:?}").contains(API_KEY));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn does_not_claim_success_without_the_matching_account_record() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(PIN_PATH))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [file(FILE_ID, CID, "an-older-pin", json!(123))],
                "totalFiles": 1,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server)
            .create_pin(&PinRequest {
                cid: CID.into(),
                name: Some(format!("nftbk-{LOCAL_ID}")),
                metadata: None,
            })
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Lighthouse accepted the pin, but its file record is not visible"
        );
    }
}

#[cfg(test)]
mod get_pin_tests {
    use serde_json::json;

    use super::{test_support::*, *};

    #[tokio::test]
    async fn observes_pin_by_file_id_and_reports_missing_records() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [file(FILE_ID, CID, "metadata.json", json!(42))],
                "totalFiles": 1,
            })))
            .expect(2)
            .mount(&server)
            .await;

        let client = client(&server);
        let pin = client.get_pin(FILE_ID).await.unwrap();
        assert_eq!((pin.cid.as_str(), pin.size), (CID, Some(42)));
        assert!(client.get_pin(LOCAL_ID).await.is_err());
    }
}

#[cfg(test)]
mod list_pins_tests {
    use serde_json::json;

    use super::{test_support::*, *};

    #[tokio::test]
    async fn follows_a_full_page_using_its_last_file_id() {
        let server = MockServer::start().await;
        let first_page: Vec<_> = (1..=FILES_PER_PAGE)
            .map(|index| {
                file(
                    &Uuid::from_u128(index as u128).to_string(),
                    CID,
                    "file",
                    json!(1),
                )
            })
            .collect();
        let cursor = first_page.last().unwrap()["id"].as_str().unwrap();
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(query_param("lastKey", "null"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": first_page,
                "totalFiles": FILES_PER_PAGE,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(query_param("lastKey", cursor))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [file(FILE_ID, CID, "file", json!(0))],
                "totalFiles": 1,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pins = client(&server).list_pins().await.unwrap();
        assert_eq!(pins.len(), FILES_PER_PAGE + 1);
        assert_eq!(pins.last().unwrap().id, FILE_ID);
        assert_eq!(pins.last().unwrap().size, Some(0));
    }

    #[tokio::test]
    async fn rejects_the_first_oversized_page() {
        let server = MockServer::start().await;
        let files = vec![file(FILE_ID, CID, "file", json!(0)); FILES_PER_PAGE + 1];
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "fileList": files })))
            .expect(1)
            .mount(&server)
            .await;

        let error = client(&server).list_pins().await.unwrap_err();
        assert!(error.to_string().contains("record limit"));
    }
}

#[cfg(test)]
mod find_pin_tests {
    use serde_json::json;

    use super::{test_support::*, *};

    #[tokio::test]
    async fn recovers_only_the_matching_cid_and_name_on_later_pages() {
        let server = MockServer::start().await;
        let name = format!("nftbk-{LOCAL_ID}");
        let cursor = "3bcc8405-df83-4afe-8119-f020233eefa5";
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(query_param("lastKey", "null"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [
                    file("62b4b39a-d074-4542-9b71-6019f8304fb0", OTHER_CID, &name, json!(5)),
                    file(cursor, CID, "existing", json!(5)),
                ],
                "lastKey": cursor,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(query_param("lastKey", cursor))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [file(FILE_ID, CID, &name, Value::Null)],
                "lastKey": FILE_ID,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pin = client(&server)
            .find_pin(CID, LOCAL_ID)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((pin.id.as_str(), pin.size), (FILE_ID, None));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn errors_when_the_cursor_repeats() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "fileList": [],
                "lastKey": FILE_ID,
            })))
            .expect(2)
            .mount(&server)
            .await;

        let error = client(&server).find_pin(CID, LOCAL_ID).await.unwrap_err();
        assert!(error.to_string().contains("did not advance"));
    }
}

#[cfg(test)]
mod delete_pin_tests {
    use super::{test_support::*, *};

    #[tokio::test]
    async fn removes_by_file_id_and_treats_a_missing_file_as_deleted() {
        let server = MockServer::start().await;
        let auth = format!("Bearer {API_KEY}");
        Mock::given(method("DELETE"))
            .and(path(DELETE_PATH))
            .and(query_param("id", FILE_ID))
            .and(header("authorization", auth.as_str()))
            .respond_with(ResponseTemplate::new(200))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(DELETE_PATH))
            .and(query_param("id", FILE_ID))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let client = client(&server);
        client.delete_pin(FILE_ID).await.unwrap();
        client.delete_pin(FILE_ID).await.unwrap();
        assert!(client.delete_pin(CID).await.is_err());
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}
