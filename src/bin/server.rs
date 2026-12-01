use std::env;

use clap::Parser;
use dotenvy::dotenv;
use tracing::{error, info};

use nftbk::envvar::{ProcessEnv, is_defined, should_enable_color};
use nftbk::logging;
use nftbk::logging::LogLevel;
use nftbk::server::config::{Config, load_and_validate_config};
use nftbk::server::{ServerConfig, run_server};
use nftbk::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// The address to listen on
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen_address: String,

    /// The path to the configuration file
    #[arg(short = 'c', long, default_value = "config.toml")]
    config: String,

    /// The base directory to save the backup to
    #[arg(long, default_value = "/tmp")]
    base_dir: String,

    /// Set the log level
    #[arg(short, long, value_enum, default_value = "info")]
    log_level: LogLevel,

    /// Skip checksum verification
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    unsafe_skip_checksum_check: bool,

    /// Pruner retention period in days
    #[arg(long, default_value_t = 3)]
    pruner_retention_days: u64,

    /// Pin monitor interval in seconds
    #[arg(long, default_value_t = 120)]
    pin_monitor_interval_seconds: u64,

    /// Number of backup worker threads to run in parallel
    #[arg(long, default_value_t = 4)]
    backup_parallelism: usize,

    /// Maximum number of queued operations to admit
    #[arg(long, default_value_t = 10000)]
    backup_queue_size: usize,

    /// Exact HTTP(S) origins allowed to subscribe to backup WebSockets
    #[arg(long, env = "NFTBK_WEBSOCKET_ORIGINS", value_delimiter = ',')]
    websocket_origin: Vec<String>,

    /// Disable colored log output. NO_COLOR and FORCE_COLOR environment variables take precedence.
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    no_color: bool,

    /// Maximum number of retries for HTTP content requests (GET/HEAD) before failing the task.
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
        value_parser = clap::value_parser!(u32)
    )]
    max_content_request_retries: u32,
}

fn main() {
    // We are consuming config both from the environment and from the command line.
    // dotenvy writes .env into the process environment. That is only sound while no
    // other thread can read the environment, so it runs before the Tokio runtime starts.
    dotenv().ok();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed building the Runtime")
        .block_on(run());
}

async fn run() {
    let args = Args::parse();
    let enable_color = should_enable_color(args.no_color, &ProcessEnv);
    logging::init(args.log_level, enable_color);
    info!(
        "Version: {} {} (commit {})",
        env!("CARGO_BIN_NAME"),
        env!("CARGO_PKG_VERSION"),
        env!("GIT_COMMIT")
    );
    info!("Initializing server with options: {:?}", args);

    // Load configuration
    let auth_token = env::var("NFTBK_AUTH_TOKEN").ok();
    info!(
        "Symmetric authentication enabled: {}",
        is_defined(&auth_token)
    );

    let Config {
        chain_config,
        jwt_credentials,
        x402_config,
        ipfs_pinning_configs,
    } = match load_and_validate_config(&args.config, &ProcessEnv) {
        Ok(config) => config,
        Err(e) => {
            error!("Failed to load and validate config: {}", e);
            std::process::exit(1);
        }
    };

    // Start the server
    let config = ServerConfig {
        listen_address: args.listen_address,
        base_dir: args.base_dir,
        unsafe_skip_checksum_check: args.unsafe_skip_checksum_check,
        auth_token,
        pruner_retention_days: args.pruner_retention_days,
        pin_monitor_interval_seconds: args.pin_monitor_interval_seconds,
        backup_parallelism: args.backup_parallelism,
        backup_queue_size: args.backup_queue_size,
        chain_config,
        jwt_credentials,
        x402_config,
        ipfs_pinning_configs,
        websocket_origins: args.websocket_origin,
        max_content_request_retries: args.max_content_request_retries,
    };

    if let Err(e) = run_server(config).await {
        error!("Server failed: {}", e);
        std::process::exit(1);
    }
}
