use std::time::{Duration, Instant};

use nftbk::httpclient::HttpClient;

// IKB Cachet de Garantie (Ethereum 0x80f1ed6a1ac694317dc5719db099a440627d1ea7)
// keeps its images in one IPFS directory of 101 PNGs and links each from the
// token metadata as https://ipfs.io/ipfs/<directory>/<edition>.png.
const IMAGE_DIRECTORY: &str = "QmXSSmNpkRLhWmDEQEZoLqyfg5zzvEriAvsbDyc6iLcgac";

#[tokio::test]
#[ignore = "Requires public IPFS gateways; run with --ignored"]
async fn sizes_the_ikb_image_directory_and_a_file_inside_it() {
    let client = HttpClient::new();
    let start = Instant::now();
    let directory = client
        .estimate_content_size(&format!("ipfs://{IMAGE_DIRECTORY}"))
        .await
        .unwrap();
    let directory_time = start.elapsed();
    println!("directory: {directory} bytes in {directory_time:?}");
    assert_eq!(directory, 1_533_057_445);
    // One block request. The bound leaves room for a slow gateway but not for
    // a request per entry.
    assert!(directory_time < Duration::from_secs(10));

    let file = client
        .estimate_content_size(&format!("ipfs://{IMAGE_DIRECTORY}/0.png"))
        .await
        .unwrap();
    assert_eq!(file, 15_179_310);
}
