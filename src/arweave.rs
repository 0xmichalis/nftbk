use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use url::{Position, Url};

/// Public Arweave gateways, each on separate infrastructure. `ar://` URLs
/// resolve to the first; the others serve the same transaction when it fails.
/// Any AR.IO gateway lists the rest of the network at `/ar-io/peers`.
pub const ARWEAVE_GATEWAYS: &[&str] = &[
    "https://arweave.net",
    "https://turbo-gateway.com",
    "https://ar-io.dev",
    "https://frostor.xyz",
];

const _: () = assert!(!ARWEAVE_GATEWAYS.is_empty());

/// Transaction and data item ids are 32 bytes in unpadded base64url.
const ID_CHARS: usize = 43;
const ID_BYTES: usize = 32;

fn decode_id(id: &str) -> Option<Vec<u8>> {
    if id.len() != ID_CHARS {
        return None;
    }
    let bytes = BASE64URL_NOPAD.decode(id.as_bytes()).ok()?;
    (bytes.len() == ID_BYTES).then_some(bytes)
}

/// Path of `url` on an Arweave gateway, starting with the transaction id and
/// keeping any query and fragment. Recognizes `ar://` URLs and HTTP(S) URLs
/// on one of `gateways`, including the per-transaction subdomain that a
/// gateway redirects to.
fn extract_arweave_path(url: &str, gateways: &[&str]) -> Option<String> {
    if let Some(path) = url.strip_prefix("ar://") {
        let id = path.split(['/', '?', '#']).next()?;
        return decode_id(id).map(|_| path.to_owned());
    }
    let parsed = Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let path = parsed[Position::BeforePath..].strip_prefix('/')?;
    let id = path.split(['/', '?', '#']).next()?;
    let sandbox = BASE32_NOPAD.encode(&decode_id(id)?).to_ascii_lowercase();
    let host = parsed.host_str()?;
    let on_gateway = gateways
        .iter()
        .filter_map(|gateway| Url::parse(gateway).ok())
        .filter_map(|gateway| gateway.host_str().map(str::to_owned))
        .any(|gateway_host| {
            host == gateway_host
                || host
                    .strip_suffix(gateway_host.as_str())
                    .and_then(|label| label.strip_suffix('.'))
                    == Some(sandbox.as_str())
        });
    on_gateway.then(|| path.to_owned())
}

/// `url` on each of `gateways`, in order, or `None` when it is not an Arweave
/// URL.
pub(crate) fn arweave_gateway_urls(url: &str, gateways: &[&str]) -> Option<Vec<String>> {
    let path = extract_arweave_path(url, gateways)?;
    Some(
        gateways
            .iter()
            .map(|gateway| format!("{}/{path}", gateway.trim_end_matches('/')))
            .collect(),
    )
}

#[cfg(test)]
const TEST_ID: &str = "9tG1rdh1YimAhGbDPmhdHzURq6JreREhuV4coM3nJMU";
#[cfg(test)]
const TEST_SANDBOX: &str = "63i3lloyovrctaeem3bt42c5d42rdk5cnn4rcinzlyokbtphetcq";

#[cfg(test)]
mod extract_arweave_path_tests {
    use super::*;

    #[test]
    fn keeps_path_query_and_fragment_of_ar_urls() {
        assert_eq!(
            extract_arweave_path(&format!("ar://{TEST_ID}/a/b.png?x=1#f"), &[]),
            Some(format!("{TEST_ID}/a/b.png?x=1#f"))
        );
    }

    #[test]
    fn recognizes_urls_on_a_listed_gateway() {
        for url in [
            format!("https://arweave.net/{TEST_ID}"),
            format!("http://ar-io.dev/{TEST_ID}/index.html?v=2#top"),
        ] {
            let expected = url
                .split_once(TEST_ID)
                .map(|(_, rest)| format!("{TEST_ID}{rest}"));
            assert_eq!(extract_arweave_path(&url, ARWEAVE_GATEWAYS), expected);
        }
    }

    #[test]
    fn recognizes_the_transaction_sandbox_subdomain() {
        let url = format!("https://{TEST_SANDBOX}.arweave.net/{TEST_ID}");
        assert_eq!(
            extract_arweave_path(&url, ARWEAVE_GATEWAYS),
            Some(TEST_ID.to_owned())
        );
    }

    #[test]
    fn rejects_other_subdomains_of_a_gateway() {
        let other_id = "zXX4PCmJoOgFmLsObREHHwNBqnNCwoVNXylCbStZmno";
        for url in [
            format!("https://{TEST_SANDBOX}.arweave.net/{other_id}"),
            format!("https://name.arweave.net/{TEST_ID}"),
            format!("https://{TEST_SANDBOX}arweave.net/{TEST_ID}"),
        ] {
            assert_eq!(extract_arweave_path(&url, ARWEAVE_GATEWAYS), None, "{url}");
        }
    }

    #[test]
    fn rejects_hosts_that_are_not_listed_gateways() {
        let url = format!("https://example.com/{TEST_ID}");
        assert_eq!(extract_arweave_path(&url, ARWEAVE_GATEWAYS), None);
    }

    #[test]
    fn rejects_paths_without_a_transaction_id() {
        for url in [
            "https://arweave.net/".to_owned(),
            "https://arweave.net/graphql".to_owned(),
            format!("https://arweave.net/{}", &TEST_ID[1..]),
            format!("https://arweave.net/{TEST_ID}A"),
            format!("https://arweave.net/{}+", &TEST_ID[1..]),
            format!("ftp://arweave.net/{TEST_ID}"),
            "ar://name".to_owned(),
        ] {
            assert_eq!(extract_arweave_path(&url, ARWEAVE_GATEWAYS), None, "{url}");
        }
    }
}

#[cfg(test)]
mod arweave_gateway_urls_tests {
    use super::*;

    #[test]
    fn lists_the_url_on_every_gateway_in_order() {
        let gateways = ["https://a.example", "https://b.example/"];
        let url = format!("https://b.example/{TEST_ID}/x?y=1#z");
        assert_eq!(
            arweave_gateway_urls(&url, &gateways),
            Some(vec![
                format!("https://a.example/{TEST_ID}/x?y=1#z"),
                format!("https://b.example/{TEST_ID}/x?y=1#z"),
            ])
        );
    }

    #[test]
    fn returns_none_for_other_urls() {
        for url in [
            format!("https://example.com/{TEST_ID}"),
            "ipfs://QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco".to_owned(),
        ] {
            assert_eq!(arweave_gateway_urls(&url, ARWEAVE_GATEWAYS), None, "{url}");
        }
    }
}
