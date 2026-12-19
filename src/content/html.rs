use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use scraper::{Html, Selector};
use tokio::fs;
use tokio::io::AsyncReadExt;
use tracing::{debug, info, warn};
use url::Url;

use crate::envvar::ProcessEnv;
use crate::errors::endpoint_host;
use crate::httpclient::HttpClient;
use crate::httpclient::fetch::try_fetch_response;
use crate::httpclient::stream::stream_http_to_file;
use crate::ipfs::config::IPFS_GATEWAYS;
use crate::url::resolve_url;

fn add_resource(
    resources: &mut Vec<(String, String, std::path::PathBuf)>,
    resource_url: &str,
    base_url: &str,
    dir_path: &Path,
) {
    if resource_url.contains("..") || resource_url.starts_with('/') {
        warn!("Skipping unsafe or absolute path: {}", resource_url);
        return;
    }
    if resource_url.starts_with("data:")
        || resource_url.starts_with("javascript:")
        || resource_url.starts_with("#")
    {
        return;
    }
    let mut absolute_url = if resource_url.starts_with("//") {
        format!("https:{resource_url}")
    } else {
        let base = Url::parse(base_url).ok();
        match base.and_then(|b| b.join(resource_url).ok()) {
            Some(url) => url.to_string(),
            None => resolve_url(resource_url),
        }
    };
    if absolute_url.starts_with("ipfs://") {
        absolute_url = resolve_url(&absolute_url);
    }
    let clean_resource_url = resource_url.split('?').next().unwrap_or(resource_url);
    let resource_path = dir_path.join(clean_resource_url);
    resources.push((absolute_url, resource_url.to_string(), resource_path));
}

fn is_locale_file(path: &Path) -> bool {
    // e.g., locale/en.txt
    if let Some(parent) = path.parent()
        && parent.file_name().is_some_and(|n| n == "locale")
        && let Some(ext) = path.extension().and_then(|e| e.to_str())
    {
        return ext == "txt";
    }
    false
}

fn is_script_js_file(path: &Path) -> bool {
    // e.g., script*.js
    if let Some(fname) = path.file_name().and_then(|f| f.to_str()) {
        fname.starts_with("script") && fname.ends_with(".js")
    } else {
        false
    }
}

/// Unity WebGL templates assemble asset paths in inline JavaScript:
///
/// ```text
/// var buildUrl = "Build";
/// var loaderUrl = buildUrl + "/x.loader.js";
/// var config = { dataUrl: buildUrl + "/x.data", codeUrl: buildUrl + "/x.wasm", ... };
/// ```
///
/// The generic literal scan only sees `"/x.loader.js"` and rejects it as an
/// absolute path, so join each `buildUrl + "..."` literal with the build dir.
fn extract_unity_build_files(script_text: &str) -> Vec<String> {
    if !script_text.contains("createUnityInstance") {
        return Vec::new();
    }
    let build_url_regex = Regex::new(r#"(?:var|let|const)\s+buildUrl\s*=\s*["']([^"']+)["']"#)
        .expect("Static regex pattern should always be valid");
    let Some(build_dir) = build_url_regex
        .captures(script_text)
        .map(|c| c[1].trim_end_matches('/').to_string())
    else {
        return Vec::new();
    };

    let file_regex = Regex::new(r#"buildUrl\s*\+\s*["']/?([^"']+)["']"#)
        .expect("Static regex pattern should always be valid");
    file_regex
        .captures_iter(script_text)
        .map(|c| format!("{build_dir}/{}", &c[1]))
        .collect()
}

/// Remove markup that a gateway injected into the page. Cloudflare-fronted
/// gateways such as ipfs.io add a hidden bot-trap anchor to `<body>`, which is
/// not part of the artwork and makes the saved file differ from the original.
pub(crate) fn strip_gateway_injected_markup(html: &str) -> String {
    let honeypot_regex = Regex::new(r#"<a href="[^"]*/cdn-cgi/content\?[^"]*"[^>]*></a>"#)
        .expect("Static regex pattern should always be valid");
    honeypot_regex.replace_all(html, "").into_owned()
}

/// Fetch `absolute_url` (with IPFS or Arweave gateway fallback) and stream it to
/// `resource_path`.
pub(crate) async fn download_resource(
    client: &HttpClient,
    absolute_url: &str,
    resource_path: &Path,
) -> Result<PathBuf> {
    debug!(
        "Downloading HTML resource from {}",
        endpoint_host(absolute_url)
    );
    let (response, _status) =
        try_fetch_response(client, absolute_url, IPFS_GATEWAYS, &ProcessEnv).await;
    let response = response?;
    info!("Saving HTML resource at {}", resource_path.display());
    let saved = stream_http_to_file(response, resource_path).await?;
    info!("Saved HTML resource at {}", resource_path.display());
    Ok(saved)
}

const MAX_STYLESHEET_BYTES: u64 = 1024 * 1024;
const MAX_STYLESHEETS: usize = 32;
const MAX_STYLESHEET_DEPENDENCIES: usize = 128;

// Match simple relative paths in url(), skipping comments and standalone strings.
static STYLESHEET_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)/\*.*?\*/|\burl\(\s*(?:"([\w./-]+)"|'([\w./-]+)'|([\w./-]+))\s*\)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#,
    )
    .expect("Static stylesheet URL pattern should always be valid")
});

async fn download_stylesheet_resources(
    client: &HttpClient,
    stylesheet_url: &str,
    stylesheet_path: &Path,
    seen: &mut HashSet<std::path::PathBuf>,
) -> Result<()> {
    let Some(dir) = stylesheet_path.parent() else {
        return Ok(());
    };
    let mut bytes = Vec::new();
    fs::File::open(stylesheet_path)
        .await?
        .take(MAX_STYLESHEET_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_STYLESHEET_BYTES {
        return Ok(());
    }
    let Ok(css) = std::str::from_utf8(&bytes) else {
        return Ok(());
    };
    let source = Url::parse(stylesheet_url)?;
    for captures in STYLESHEET_URL.captures_iter(css) {
        if seen.len() >= MAX_STYLESHEET_DEPENDENCIES {
            break;
        }
        let Some(reference) = captures.iter().skip(1).flatten().next() else {
            continue;
        };
        let reference = reference.as_str();
        if !is_safe_resource_path(reference) || Path::new(reference).extension().is_none() {
            continue;
        }
        let path = dir.join(reference);
        if !seen.insert(path.clone()) || fs::try_exists(&path).await? {
            continue;
        }
        let url = source.join(reference)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }
        if download_resource(client, url.as_str(), &path)
            .await
            .is_err()
        {
            warn!(
                "Failed to download stylesheet resource at {}",
                path.display()
            );
        }
    }
    Ok(())
}

fn is_safe_resource_path(resource_url: &str) -> bool {
    if resource_url.contains("..") || resource_url.starts_with('/') {
        warn!("Skipping unsafe or absolute path: {}", resource_url);
        return false;
    }
    !(resource_url.starts_with("data:")
        || resource_url.starts_with("javascript:")
        || resource_url.starts_with("#"))
}

async fn extract_resource_paths_from_file(path: &Path) -> Result<Vec<String>> {
    let content = fs::read_to_string(path).await?;
    let mut found_urls = Vec::new();

    // Regex for any filename with a known extension
    // This pattern is static and should never fail to compile
    let known_ext_regex = Regex::new(
        r#"([\w./-]+\.(?:jpg|jpeg|png|gif|mp4|webm|mp3|ogg|svg|webp|ico|json|xml|txt|pdf|wasm|data))"#,
    )
    .expect("Static regex pattern should always be valid");

    // For locale files: extract value part if it looks like a known file
    if is_locale_file(path) {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((_k, v)) = line.split_once('=') {
                let v = v.trim();
                if known_ext_regex.is_match(v) {
                    found_urls.push(v.to_string());
                }
            }
        }
    }

    // For script JS files: extract all string literals that look like known files
    if is_script_js_file(path) {
        for cap in known_ext_regex.captures_iter(&content) {
            found_urls.push(cap[1].to_string());
        }
    }
    Ok(found_urls)
}

pub async fn download_html_resources(
    html_content: &str,
    base_url: &str,
    dir_path: &Path,
) -> Result<()> {
    let resources = {
        let document = Html::parse_document(html_content);
        // These are static CSS selectors that should never fail to parse
        let selectors = [
            (
                Selector::parse("[src]").expect("Static CSS selector should always be valid"),
                "src",
            ),
            (
                Selector::parse("link[href]").expect("Static CSS selector should always be valid"),
                "href",
            ),
            (
                Selector::parse("script[src]").expect("Static CSS selector should always be valid"),
                "src",
            ),
        ];
        let mut resources = Vec::new();

        // Parse HTML attributes for static resources
        for (selector, attr) in selectors.iter() {
            for element in document.select(selector) {
                if let Some(resource_url) = element.value().attr(attr) {
                    add_resource(&mut resources, resource_url, base_url, dir_path);
                }
            }
        }

        // Parse inline <script> tags for dynamic resources
        let js_regex = Regex::new(r#"([\w./-]+\.js)(\?[^"']*)?"#).unwrap();
        let xml_json_regex = Regex::new(r#"([\w./-]+\.(xml|json))(\?[^"']*)?"#).unwrap();
        let script_selector = Selector::parse("script").unwrap();
        for element in document.select(&script_selector) {
            if element.value().attr("src").is_none() {
                let script_text = element.text().collect::<String>();
                let unity_files = extract_unity_build_files(&script_text);
                for resource_url in &unity_files {
                    add_resource(&mut resources, resource_url, base_url, dir_path);
                }
                for cap in js_regex.captures_iter(&script_text) {
                    let resource_url = &cap[1];
                    // Already added with its build dir; the bare literal would only warn.
                    if unity_files.iter().any(|f| f.ends_with(resource_url)) {
                        continue;
                    }
                    add_resource(&mut resources, resource_url, base_url, dir_path);
                }
                for cap in xml_json_regex.captures_iter(&script_text) {
                    let resource_url = &cap[1];
                    add_resource(&mut resources, resource_url, base_url, dir_path);
                }
            }
        }

        resources
    };

    let client = HttpClient::new();
    let mut downloaded_files = Vec::new();
    let mut stylesheets = HashSet::new();
    let mut stylesheet_dependencies = HashSet::new();
    for (absolute_url, resource_url, resource_path) in &resources {
        if !is_safe_resource_path(resource_url) {
            continue;
        }
        if let Some(parent) = Path::new(resource_url).parent() {
            fs::create_dir_all(dir_path.join(parent)).await?;
        }
        if fs::try_exists(resource_path).await? {
            debug!("Resource already exists at {}", resource_path.display());
        } else if let Err(e) = download_resource(&client, absolute_url, resource_path).await {
            warn!(
                "Failed to download HTML resource from {}: {}",
                endpoint_host(absolute_url),
                e
            );
            continue;
        }
        downloaded_files.push(resource_path.clone());
        if stylesheets.len() < MAX_STYLESHEETS
            && stylesheet_dependencies.len() < MAX_STYLESHEET_DEPENDENCIES
            && Url::parse(resource_url).is_err()
            && resource_path.extension().is_some_and(|ext| ext == "css")
            && stylesheets.insert(resource_path)
            && let Err(error) = download_stylesheet_resources(
                &client,
                absolute_url,
                resource_path,
                &mut stylesheet_dependencies,
            )
            .await
        {
            warn!(
                "Failed to read archived stylesheet {}: {error}",
                resource_path.display()
            );
        }
    }

    // 2. Additive: Recursive post-processing for additional resources
    let mut processed = HashSet::new();
    let mut to_process = downloaded_files;
    while let Some(resource_path) = to_process.pop() {
        if processed.contains(&resource_path) {
            continue;
        }
        processed.insert(resource_path.clone());
        // Only process locale files and script*.js files
        if !(is_locale_file(&resource_path) || is_script_js_file(&resource_path)) {
            continue;
        }
        let found = extract_resource_paths_from_file(&resource_path).await?;
        for found_url in found {
            if !is_safe_resource_path(&found_url) {
                continue;
            }
            if found_url.starts_with("http") || found_url.starts_with("data:") {
                continue;
            }
            let abs_url = if found_url.starts_with("/") {
                format!("{}{}", base_url.trim_end_matches('/'), found_url)
            } else {
                let base = Url::parse(base_url).ok();
                match base.and_then(|b| b.join(&found_url).ok()) {
                    Some(url) => url.to_string(),
                    None => resolve_url(&found_url),
                }
            };
            let clean_resource_url = found_url.split('?').next().unwrap_or(&found_url);
            if !is_safe_resource_path(clean_resource_url) {
                continue;
            }
            let found_path = dir_path.join(clean_resource_url);
            if !processed.contains(&found_path) {
                // Download the new resource
                if let Some(parent) = found_path.parent() {
                    fs::create_dir_all(parent).await?;
                }
                if fs::try_exists(&found_path).await? {
                    debug!("Resource already exists at {}", found_path.display());
                } else if let Err(e) = download_resource(&client, &abs_url, &found_path).await {
                    warn!(
                        "Failed to download HTML resource from {}: {}",
                        endpoint_host(&abs_url),
                        e
                    );
                    continue;
                }
                to_process.push(found_path);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod add_resource_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn adds_relative_resource() {
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "style.css",
            "https://example.com/",
            dir_path,
        );

        assert_eq!(resources.len(), 1);
        let (absolute_url, resource_url, resource_path) = &resources[0];
        assert_eq!(absolute_url, "https://example.com/style.css");
        assert_eq!(resource_url, "style.css");
        assert_eq!(resource_path, &dir_path.join("style.css"));
    }

    #[test]
    fn rejects_protocol_relative_urls() {
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "//cdn.example.com/script.js",
            "https://example.com/",
            dir_path,
        );

        // Protocol-relative URLs should be rejected as unsafe (they start with '/')
        assert_eq!(resources.len(), 0);
    }

    #[test]
    fn skips_unsafe_paths() {
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "../style.css",
            "https://example.com/",
            dir_path,
        );
        add_resource(
            &mut resources,
            "/absolute/path.css",
            "https://example.com/",
            dir_path,
        );

        assert_eq!(resources.len(), 0);
    }

    #[test]
    fn skips_data_urls() {
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "data:image/png;base64,iVBORw0KGgo=",
            "https://example.com/",
            dir_path,
        );
        add_resource(
            &mut resources,
            "javascript:alert('x')",
            "https://example.com/",
            dir_path,
        );
        add_resource(&mut resources, "#anchor", "https://example.com/", dir_path);

        assert_eq!(resources.len(), 0);
    }

    #[test]
    fn handles_ipfs_urls() {
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "ipfs://QmHash",
            "https://example.com/",
            dir_path,
        );

        assert_eq!(resources.len(), 1);
        let (absolute_url, _, _) = &resources[0];
        // The resolve_url function should convert ipfs:// to a proper URL
        assert!(absolute_url.starts_with("http"));
    }

    #[test]
    fn strips_query_parameters() {
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "style.css?v=1.0",
            "https://example.com/",
            dir_path,
        );

        assert_eq!(resources.len(), 1);
        let (_, _, resource_path) = &resources[0];
        assert_eq!(resource_path, &dir_path.join("style.css"));
    }
}

#[cfg(test)]
mod is_locale_file_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn identifies_locale_txt_file() {
        let path = PathBuf::from("locale/en.txt");
        assert!(is_locale_file(&path));
    }

    #[test]
    fn identifies_locale_file_with_subdir() {
        let path = PathBuf::from("some/path/locale/fr.txt");
        assert!(is_locale_file(&path));
    }

    #[test]
    fn rejects_non_txt_extension() {
        let path = PathBuf::from("locale/en.json");
        assert!(!is_locale_file(&path));
    }

    #[test]
    fn rejects_non_locale_parent() {
        let path = PathBuf::from("other/en.txt");
        assert!(!is_locale_file(&path));
    }

    #[test]
    fn rejects_file_without_extension() {
        let path = PathBuf::from("locale/en");
        assert!(!is_locale_file(&path));
    }

    #[test]
    fn rejects_root_file() {
        let path = PathBuf::from("locale.txt");
        assert!(!is_locale_file(&path));
    }
}

#[cfg(test)]
mod is_script_js_file_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn identifies_script_js_file() {
        let path = PathBuf::from("script.js");
        assert!(is_script_js_file(&path));
    }

    #[test]
    fn identifies_script_with_numbers() {
        let path = PathBuf::from("script123.js");
        assert!(is_script_js_file(&path));
    }

    #[test]
    fn identifies_script_with_dashes() {
        let path = PathBuf::from("script-main.js");
        assert!(is_script_js_file(&path));
    }

    #[test]
    fn identifies_script_with_path() {
        let path = PathBuf::from("path/to/script.js");
        assert!(is_script_js_file(&path));
    }

    #[test]
    fn rejects_non_script_file() {
        let path = PathBuf::from("other.js");
        assert!(!is_script_js_file(&path));
    }

    #[test]
    fn rejects_script_without_js_extension() {
        let path = PathBuf::from("script.txt");
        assert!(!is_script_js_file(&path));
    }

    #[test]
    fn rejects_script_that_doesnt_start_with_script() {
        let path = PathBuf::from("myscript.js");
        assert!(!is_script_js_file(&path));
    }
}

#[cfg(test)]
mod is_safe_resource_path_tests {
    use super::*;

    #[test]
    fn accepts_safe_relative_paths() {
        assert!(is_safe_resource_path("style.css"));
        assert!(is_safe_resource_path("images/logo.png"));
        assert!(is_safe_resource_path("js/app.js"));
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(!is_safe_resource_path("../style.css"));
        assert!(!is_safe_resource_path("../../etc/passwd"));
        assert!(!is_safe_resource_path("folder/../style.css"));
    }

    #[test]
    fn rejects_absolute_paths() {
        assert!(!is_safe_resource_path("/style.css"));
        assert!(!is_safe_resource_path("/etc/passwd"));
    }

    #[test]
    fn rejects_data_urls() {
        assert!(!is_safe_resource_path("data:image/png;base64,iVBORw0KGgo="));
    }

    #[test]
    fn rejects_javascript_urls() {
        assert!(!is_safe_resource_path("javascript:alert('x')"));
    }

    #[test]
    fn rejects_anchors() {
        assert!(!is_safe_resource_path("#section"));
    }
}

#[cfg(test)]
mod extract_resource_paths_from_file_tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::fs;

    #[tokio::test]
    async fn extracts_from_locale_file() {
        let temp_dir = TempDir::new().unwrap();
        let locale_dir = temp_dir.path().join("locale");
        fs::create_dir_all(&locale_dir).await.unwrap();

        let locale_file = locale_dir.join("en.txt");
        let content = r#"
# This is a comment
key1=image.png
key2=video.mp4
key3=not-a-file
key4=document.pdf
"#;
        fs::write(&locale_file, content).await.unwrap();

        let found_urls = extract_resource_paths_from_file(&locale_file)
            .await
            .unwrap();
        assert_eq!(found_urls.len(), 3);
        assert!(found_urls.contains(&"image.png".to_string()));
        assert!(found_urls.contains(&"video.mp4".to_string()));
        assert!(found_urls.contains(&"document.pdf".to_string()));
    }

    #[tokio::test]
    async fn extracts_from_script_js_file() {
        let temp_dir = TempDir::new().unwrap();
        let script_file = temp_dir.path().join("script.js");
        let content = r#"
var config = {
    image: "logo.png",
    video: "intro.mp4",
    audio: "sound.mp3"
};
loadResource("data.json");
fetch("api.xml");
"#;
        fs::write(&script_file, content).await.unwrap();

        let found_urls = extract_resource_paths_from_file(&script_file)
            .await
            .unwrap();
        assert_eq!(found_urls.len(), 5);
        assert!(found_urls.contains(&"logo.png".to_string()));
        assert!(found_urls.contains(&"intro.mp4".to_string()));
        assert!(found_urls.contains(&"sound.mp3".to_string()));
        assert!(found_urls.contains(&"data.json".to_string()));
        assert!(found_urls.contains(&"api.xml".to_string()));
    }

    #[tokio::test]
    async fn handles_empty_locale_file() {
        let temp_dir = TempDir::new().unwrap();
        let locale_dir = temp_dir.path().join("locale");
        fs::create_dir_all(&locale_dir).await.unwrap();

        let locale_file = locale_dir.join("en.txt");
        fs::write(&locale_file, "").await.unwrap();

        let found_urls = extract_resource_paths_from_file(&locale_file)
            .await
            .unwrap();
        assert_eq!(found_urls.len(), 0);
    }

    #[tokio::test]
    async fn handles_empty_script_file() {
        let temp_dir = TempDir::new().unwrap();
        let script_file = temp_dir.path().join("script.js");
        fs::write(&script_file, "").await.unwrap();

        let found_urls = extract_resource_paths_from_file(&script_file)
            .await
            .unwrap();
        assert_eq!(found_urls.len(), 0);
    }

    #[tokio::test]
    async fn ignores_non_locale_non_script_files() {
        let temp_dir = TempDir::new().unwrap();
        let other_file = temp_dir.path().join("other.txt");
        let content = "image.png video.mp4";
        fs::write(&other_file, content).await.unwrap();

        let found_urls = extract_resource_paths_from_file(&other_file).await.unwrap();
        assert_eq!(found_urls.len(), 0);
    }

    #[tokio::test]
    async fn handles_locale_file_with_comments_and_empty_lines() {
        let temp_dir = TempDir::new().unwrap();
        let locale_dir = temp_dir.path().join("locale");
        fs::create_dir_all(&locale_dir).await.unwrap();

        let locale_file = locale_dir.join("en.txt");
        let content = r#"
# Comment line
key1=image.png

# Another comment
key2=video.mp4

key3=not-a-file
"#;
        fs::write(&locale_file, content).await.unwrap();

        let found_urls = extract_resource_paths_from_file(&locale_file)
            .await
            .unwrap();
        assert_eq!(found_urls.len(), 2);
        assert!(found_urls.contains(&"image.png".to_string()));
        assert!(found_urls.contains(&"video.mp4".to_string()));
    }
}

#[cfg(test)]
mod extract_unity_build_files_tests {
    use super::*;

    const UNITY_LOADER_SCRIPT: &str = r#"
        var buildUrl = "Build";
        var loaderUrl = buildUrl + "/bb0101_uncompressed.loader.js";
        var config = {
          dataUrl: buildUrl + "/bb0101_uncompressed.data",
          frameworkUrl: buildUrl + "/bb0101_uncompressed.framework.js",
          codeUrl: buildUrl + "/bb0101_uncompressed.wasm",
          streamingAssetsUrl: "StreamingAssets",
        };
        script.src = loaderUrl;
        script.onload = () => { createUnityInstance(canvas, config); };
    "#;

    #[test]
    fn joins_build_dir_with_each_referenced_file() {
        let files = extract_unity_build_files(UNITY_LOADER_SCRIPT);
        assert_eq!(
            files,
            vec![
                "Build/bb0101_uncompressed.loader.js",
                "Build/bb0101_uncompressed.data",
                "Build/bb0101_uncompressed.framework.js",
                "Build/bb0101_uncompressed.wasm",
            ]
        );
    }

    #[test]
    fn handles_trailing_slash_and_single_quotes() {
        let script = "var buildUrl = 'Build/'; createUnityInstance(); x = buildUrl + 'a.wasm';";
        assert_eq!(extract_unity_build_files(script), vec!["Build/a.wasm"]);
    }

    #[test]
    fn accepts_let_and_const_declarations() {
        for keyword in ["let", "const"] {
            let script = format!(
                r#"{keyword} buildUrl = "Build"; createUnityInstance(); x = buildUrl + "/a.wasm";"#
            );
            assert_eq!(extract_unity_build_files(&script), vec!["Build/a.wasm"]);
        }
    }

    #[test]
    fn ignores_scripts_that_are_not_unity_loaders() {
        let script = r#"var buildUrl = "Build"; var x = buildUrl + "/thing.js";"#;
        assert!(extract_unity_build_files(script).is_empty());
        assert!(extract_unity_build_files("createUnityInstance(canvas, config)").is_empty());
    }
}

#[cfg(test)]
mod strip_gateway_injected_markup_tests {
    use super::*;

    #[test]
    fn removes_cloudflare_honeypot_anchor() {
        let html = r#"<body><a href="https://ipfs.io/cdn-cgi/content?id=dNnYXr-1.2.1.1-d2wU_8h1" aria-hidden="true" rel="nofollow noopener" style="display: none !important; visibility: hidden !important"></a>
    <div id="unity-container"></div></body>"#;
        assert_eq!(
            strip_gateway_injected_markup(html),
            "<body>\n    <div id=\"unity-container\"></div></body>"
        );
    }

    #[test]
    fn leaves_ordinary_html_untouched() {
        let html = r#"<body><a href="https://example.com/cdn-cgi/other">x</a><a href="a.html"></a></body>"#;
        assert_eq!(strip_gateway_injected_markup(html), html);
    }
}

#[cfg(test)]
mod download_html_resources_tests {
    use super::*;
    use tempfile::TempDir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn downloads_relative_assets_from_archived_stylesheets() {
        let server = MockServer::start().await;
        let dir = TempDir::new().unwrap();
        let css_dir = dir.path().join("TemplateData");
        fs::create_dir(&css_dir).await.unwrap();
        fs::write(
            css_dir.join("style.css"),
            r#"
            /* url(not-a-resource.png) */
            .empty { background: url('progress-bar-empty-light.png') }
            .full { background: url(images/mfc-progress-bar-full-light.png) }
            .unsafe { background: url(../outside.png) }
            .missing { background: url("missing.png") }
            .label { content: "url(not-a-resource.png)" }
            "#,
        )
        .await
        .unwrap();
        let paths = [
            "progress-bar-empty-light.png",
            "images/mfc-progress-bar-full-light.png",
        ];
        for file in paths {
            Mock::given(method("GET"))
                .and(path(format!("/edition/TemplateData/{file}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"image"))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/edition/TemplateData/missing.png"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let html = r#"<link rel="stylesheet" href="TemplateData/style.css">"#;
        download_html_resources(
            html,
            &format!("{}/edition/index.html", server.uri()),
            dir.path(),
        )
        .await
        .unwrap();

        for file in paths {
            assert_eq!(fs::read(css_dir.join(file)).await.unwrap(), b"image");
        }
        assert!(!css_dir.join("missing.png").exists());
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn ignores_stylesheets_above_the_scan_limit() {
        let server = MockServer::start().await;
        let dir = TempDir::new().unwrap();
        let css = dir.path().join("oversized.css");
        let mut content = ".empty { background: url(image.png) }".to_string();
        content.push_str(&" ".repeat(MAX_STYLESHEET_BYTES as usize));
        fs::write(&css, content).await.unwrap();

        download_html_resources(
            r#"<link rel="stylesheet" href="oversized.css">"#,
            &server.uri(),
            dir.path(),
        )
        .await
        .unwrap();

        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn downloads_unity_build_files_referenced_via_build_url() {
        let mock_server = MockServer::start().await;
        let temp_dir = TempDir::new().unwrap();
        for file in ["bb.loader.js", "bb.data", "bb.framework.js", "bb.wasm"] {
            Mock::given(method("GET"))
                .and(path(format!("/Build/{file}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"bytes"))
                .mount(&mock_server)
                .await;
        }
        let html_content = r#"<html><body><script>
            var buildUrl = "Build";
            var loaderUrl = buildUrl + "/bb.loader.js";
            var config = {
              dataUrl: buildUrl + "/bb.data",
              frameworkUrl: buildUrl + "/bb.framework.js",
              codeUrl: buildUrl + "/bb.wasm",
            };
            createUnityInstance(canvas, config);
        </script></body></html>"#;

        download_html_resources(html_content, &mock_server.uri(), temp_dir.path())
            .await
            .unwrap();

        for file in ["bb.loader.js", "bb.data", "bb.framework.js", "bb.wasm"] {
            assert!(
                temp_dir.path().join("Build").join(file).exists(),
                "missing Build/{file}"
            );
        }
    }

    #[tokio::test]
    async fn does_not_save_error_responses_as_resources() {
        let mock_server = MockServer::start().await;
        let temp_dir = TempDir::new().unwrap();
        Mock::given(method("GET"))
            .and(path("/missing.css"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&mock_server)
            .await;
        let html_content = r#"<html><head><link href="missing.css"></head></html>"#;

        download_html_resources(html_content, &mock_server.uri(), temp_dir.path())
            .await
            .unwrap();

        assert!(!temp_dir.path().join("missing.css").exists());
    }

    #[tokio::test]
    async fn downloads_html_resources() {
        let mock_server = MockServer::start().await;
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        // Mock the main HTML page
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"
                <html>
                    <head>
                        <link rel="stylesheet" href="style.css">
                        <script src="script.js"></script>
                    </head>
                    <body>
                        <img src="image.png" alt="test">
                    </body>
                </html>
            "#,
            ))
            .mount(&mock_server)
            .await;

        // Mock the resources
        Mock::given(method("GET"))
            .and(path("/style.css"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body { color: red; }"))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/script.js"))
            .respond_with(ResponseTemplate::new(200).set_body_string("console.log('hello');"))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/image.png"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fake-png-data"))
            .mount(&mock_server)
            .await;

        let html_content = r#"
            <html>
                <head>
                    <link rel="stylesheet" href="style.css">
                    <script src="script.js"></script>
                </head>
                <body>
                    <img src="image.png" alt="test">
                </body>
            </html>
        "#;

        let result = download_html_resources(html_content, &mock_server.uri(), dir_path).await;
        assert!(result.is_ok());

        // Check that files were downloaded
        assert!(dir_path.join("style.css").exists());
        assert!(dir_path.join("script.js").exists());
        assert!(dir_path.join("image.png").exists());
    }

    #[tokio::test]
    async fn skips_unsafe_resources() {
        let mock_server = MockServer::start().await;
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        // Mock the safe resource
        Mock::given(method("GET"))
            .and(path("/safe-image.png"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fake-png-data"))
            .mount(&mock_server)
            .await;

        let html_content = "
            <html>
                <head>
                    <link rel=\"stylesheet\" href=\"../style.css\">
                    <script src=\"/absolute/script.js\"></script>
                    <img src=\"data:image/png;base64,iVBORw0KGgo=\" alt=\"data\">
                    <img src=\"javascript:alert('x')\" alt=\"js\">
                    <img src=\"#anchor\" alt=\"anchor\">
                </head>
                <body>
                    <img src=\"safe-image.png\" alt=\"safe\">
                </body>
            </html>
        ";

        let result = download_html_resources(html_content, &mock_server.uri(), dir_path).await;
        assert!(result.is_ok());

        // Only the safe image should be downloaded
        assert!(dir_path.join("safe-image.png").exists());
    }

    #[tokio::test]
    async fn handles_inline_script_resources() {
        let mock_server = MockServer::start().await;
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        // Mock the resources that would be extracted from inline script
        Mock::given(method("GET"))
            .and(path("/dynamic.js"))
            .respond_with(ResponseTemplate::new(200).set_body_string("console.log('dynamic');"))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"data": "test"}"#))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/config.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<config>test</config>"))
            .mount(&mock_server)
            .await;

        let html_content = r#"
            <html>
                <head>
                    <script>
                        loadScript("dynamic.js");
                        fetchData("api.json");
                        loadConfig("config.xml");
                    </script>
                </head>
                <body></body>
            </html>
        "#;

        let result = download_html_resources(html_content, &mock_server.uri(), dir_path).await;
        assert!(result.is_ok());

        // Check that files were downloaded
        assert!(dir_path.join("dynamic.js").exists());
        assert!(dir_path.join("api.json").exists());
        assert!(dir_path.join("config.xml").exists());
    }

    #[tokio::test]
    async fn handles_protocol_relative_urls() {
        // Test that protocol-relative URLs are correctly rejected as unsafe
        let mut resources = Vec::new();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        add_resource(
            &mut resources,
            "//cdn.example.com/style.css",
            "https://example.com/",
            dir_path,
        );

        // Protocol-relative URLs should be rejected as unsafe (they start with '/')
        assert_eq!(resources.len(), 0);
    }

    #[tokio::test]
    async fn handles_malformed_html() {
        let mock_server = MockServer::start().await;
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path();

        // Mock the resources that might be extracted from malformed HTML
        Mock::given(method("GET"))
            .and(path("/style.css"))
            .respond_with(ResponseTemplate::new(200).set_body_string("body { color: red; }"))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/script.js"))
            .respond_with(ResponseTemplate::new(200).set_body_string("console.log('hello');"))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/image.png"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fake-png-data"))
            .mount(&mock_server)
            .await;

        let html_content = r#"
            <html>
                <head>
                    <link rel="stylesheet" href="style.css"
                    <script src="script.js"
                </head>
                <body>
                    <img src="image.png"
                </body>
            </html>
        "#;

        let result = download_html_resources(html_content, &mock_server.uri(), dir_path).await;
        assert!(result.is_ok());

        // Should handle malformed HTML gracefully and still download resources
        assert!(dir_path.join("style.css").exists());
        assert!(dir_path.join("script.js").exists());
        assert!(dir_path.join("image.png").exists());
    }
}
