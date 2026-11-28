use std::borrow::Cow;
use std::path::Path;

use anyhow::Result;
use url::Url;

use super::{INFINITE_CONTENTMENT_BANKS, capture_files};

const CONTRACT: &str = "0x000000dab303a194b3f55d4702b24740ad5a2f00";
const BUNDLE_CID: &str = "bafybeihv5cipdqqnmycxiymylrhr344lvf3c6ljfpexh732zh4msmnr2ku";
const HOSTED_BUNDLE: &str = r#"const HOSTING_URL = "https://overture-artblocks-mfc.web.app";"#;
const LOCAL_BUNDLE: &str = r#"const HOSTING_URL = ".";"#;
const BUILD_FILES: &[&str] = &[
    "Build/OvertureProductionWebGLArtBlocks.data",
    "Build/OvertureProductionWebGLArtBlocks.framework.js",
    "Build/OvertureProductionWebGLArtBlocks.loader.js",
    "Build/OvertureProductionWebGLArtBlocks.wasm",
];

pub(crate) fn is_generator_url(url: &str) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    if url.scheme() != "https" || url.host_str() != Some("generator.artblocks.io") {
        return false;
    }
    let path = url.path().trim_start_matches('/');
    let path = path.strip_prefix("1/").unwrap_or(path);
    path.split_once('/').is_some_and(|(contract, token_id)| {
        contract.eq_ignore_ascii_case(CONTRACT) && token_id.parse::<u64>().is_ok()
    })
}

pub(crate) async fn localize<'a>(html: &'a str, dir: &Path) -> Result<Option<Cow<'a, str>>> {
    let base = format!("https://mfc.mypinata.cloud/ipfs/{BUNDLE_CID}");
    localize_with_base(html, dir, &base).await
}

async fn localize_with_base<'a>(
    html: &'a str,
    dir: &Path,
    base: &str,
) -> Result<Option<Cow<'a, str>>> {
    // The generator advertises this immutable bundle in the edition's tokenData.
    if !html.contains(&format!(r#""cid":"{BUNDLE_CID}""#)) {
        return Ok(None);
    }
    let hosted = html.contains(HOSTED_BUNDLE);
    if !hosted && !html.contains(LOCAL_BUNDLE) {
        return Ok(None);
    }

    capture_files(base, dir, BUILD_FILES).await?;
    capture_files(base, dir, INFINITE_CONTENTMENT_BANKS).await?;

    // Leave the token ID and hash in the generator output as served.
    let html = if hosted {
        Cow::Owned(html.replacen(HOSTED_BUNDLE, LOCAL_BUNDLE, 1))
    } else {
        Cow::Borrowed(html)
    };
    Ok(Some(html))
}

#[cfg(test)]
mod is_generator_url_tests {
    use super::*;

    #[test]
    fn recognizes_only_overture_on_ethereum() {
        let generator = "https://generator.artblocks.io";
        assert!(is_generator_url(&format!("{generator}/1/{CONTRACT}/46")));
        assert!(is_generator_url(&format!("{generator}/{CONTRACT}/46")));
        assert!(!is_generator_url(&format!(
            "{generator}/8453/{CONTRACT}/46"
        )));
        assert!(!is_generator_url(&format!(
            "{generator}/1/{CONTRACT}/46/other"
        )));
        assert!(!is_generator_url(&format!(
            "https://other.example/1/{CONTRACT}/46"
        )));
    }
}

#[cfg(test)]
mod localize_with_base_tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::fs;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn generator_html() -> String {
        format!(
            r#"<script>let tokenData = {{"tokenId":"46","hash":"0x123","externalAssetDependencies":[{{"cid":"{BUNDLE_CID}"}}]}};</script><script>{HOSTED_BUNDLE}</script>"#
        )
    }

    #[tokio::test]
    async fn retries_missing_files_and_preserves_edition_data() {
        let server = MockServer::start().await;
        let dir = TempDir::new().unwrap();
        let html = generator_html();
        let (last, banks) = INFINITE_CONTENTMENT_BANKS.split_last().unwrap();
        for file in BUILD_FILES.iter().chain(banks) {
            Mock::given(method("GET"))
                .and(path(format!("/{file}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(file.as_bytes()))
                .expect(1)
                .mount(&server)
                .await;
        }
        assert!(
            localize_with_base(&html, dir.path(), &server.uri())
                .await
                .is_err()
        );
        assert!(!dir.path().join(last).exists());

        Mock::given(method("GET"))
            .and(path(format!("/{last}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(last.as_bytes()))
            .expect(1)
            .mount(&server)
            .await;
        let localized = localize_with_base(&html, dir.path(), &server.uri())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(localized, html.replace(HOSTED_BUNDLE, LOCAL_BUNDLE));
        assert_eq!(
            fs::read(dir.path().join(last)).await.unwrap(),
            last.as_bytes()
        );
        assert_eq!(
            localize_with_base(&localized, dir.path(), &server.uri())
                .await
                .unwrap(),
            Some(Cow::Borrowed(localized.as_ref()))
        );
    }

    #[tokio::test]
    async fn leaves_an_unrecognized_bundle_untouched() {
        let server = MockServer::start().await;
        let dir = TempDir::new().unwrap();
        let html = generator_html().replace(BUNDLE_CID, "new-release");
        assert!(
            localize_with_base(&html, dir.path(), &server.uri())
                .await
                .unwrap()
                .is_none()
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
