use std::path::Path;

use anyhow::Result;
use url::Url;

use super::{INFINITE_CONTENTMENT_BANKS, capture_files};

const ZANTAR_BANKS: &[&str] = &[
    "StreamingAssets/Highlights.bank",
    "StreamingAssets/Master.bank",
    "StreamingAssets/Master.strings.bank",
    "StreamingAssets/Zantar.bank",
    "StreamingAssets/ZantarSFX.bank",
];

// Unity resolves these files at runtime, so the paths do not appear in the page.
fn streaming_assets(source: &Url, html: &str) -> &'static [&'static str] {
    if source.scheme() != "https"
        || source.port().is_some()
        || source.path() != "/"
        || !html.contains(r#"streamingAssetsUrl: "StreamingAssets""#)
    {
        return &[];
    }
    match source.host_str() {
        Some("boysofsummer.chan.gallery") if html.contains("latest_build.loader.js") => {
            &["StreamingAssets/bosFinal.csv"]
        }
        Some("ladyboss.chan.gallery") if html.contains("LadybossWebGLNoCache.loader.js") => {
            INFINITE_CONTENTMENT_BANKS
        }
        Some("moonboi.chan.gallery") if html.contains("MoonboiWebGL.loader.js") => {
            INFINITE_CONTENTMENT_BANKS
        }
        Some("zantar.chan.gallery") if html.contains("ZantarProductionBuildWebGL.loader.js") => {
            ZANTAR_BANKS
        }
        _ => &[],
    }
}

pub(crate) async fn capture_streaming_assets(source: &str, html: &str, dir: &Path) -> Result<()> {
    let Ok(source) = Url::parse(source) else {
        return Ok(());
    };
    let files = streaming_assets(&source, html);
    if files.is_empty() {
        return Ok(());
    }
    capture_files(&source.origin().ascii_serialization(), dir, files).await
}

#[cfg(test)]
mod streaming_assets_tests {
    use super::*;

    #[test]
    fn selects_assets_for_the_recognized_build_on_each_publisher_host() {
        for (host, build, files) in [
            (
                "boysofsummer",
                "latest_build",
                &["StreamingAssets/bosFinal.csv"][..],
            ),
            (
                "ladyboss",
                "LadybossWebGLNoCache",
                INFINITE_CONTENTMENT_BANKS,
            ),
            ("moonboi", "MoonboiWebGL", INFINITE_CONTENTMENT_BANKS),
            ("zantar", "ZantarProductionBuildWebGL", ZANTAR_BANKS),
        ] {
            let source = Url::parse(&format!("https://{host}.chan.gallery")).unwrap();
            let html = format!(r#"streamingAssetsUrl: "StreamingAssets", "{build}.loader.js""#);
            assert_eq!(streaming_assets(&source, &html), files);
            assert!(streaming_assets(&source, "").is_empty());
            assert!(streaming_assets(&source.join("something-else").unwrap(), &html).is_empty());
            let other = Url::parse("https://example.org").unwrap();
            assert!(streaming_assets(&other, &html).is_empty());
        }
    }
}
