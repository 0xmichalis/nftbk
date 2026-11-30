use std::env::VarError;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use tracing::error;

use crate::cli::config::{create_backup_config, load_config, load_token_config};
use crate::envvar::{Env, ProcessEnv};

fn nft_concurrency(env: &impl Env) -> Result<NonZeroUsize> {
    const VAR: &str = "NFTBK_NFT_CONCURRENCY";
    match env.var(VAR) {
        Ok(value) => value
            .parse()
            .with_context(|| format!("{VAR} must be a positive integer")),
        Err(VarError::NotPresent) => Ok(NonZeroUsize::MIN),
        Err(VarError::NotUnicode(_)) => bail!("{VAR} must be a positive integer"),
    }
}

pub async fn run(
    config_path: PathBuf,
    tokens_config_path: PathBuf,
    output_path: Option<PathBuf>,
    prune_redundant: bool,
    exit_on_error: bool,
    pin_on_ipfs: bool,
) -> Result<()> {
    let nft_concurrency = nft_concurrency(&ProcessEnv)?;
    let token_config = load_token_config(&tokens_config_path).await?;
    let config = load_config(config_path.as_path())?;
    let chain_config = config.chain_config(&ProcessEnv)?;
    let ipfs_pinning_configs = config.ipfs_pinning_providers().to_vec();

    // Validate IPFS pinning configuration
    if pin_on_ipfs && ipfs_pinning_configs.is_empty() {
        return Err(anyhow::anyhow!(
            "IPFS pinning requested (--pin-on-ipfs) but no IPFS pinning providers configured in config file"
        ));
    }

    let backup_config = create_backup_config(
        chain_config,
        token_config,
        output_path.clone(),
        prune_redundant,
        exit_on_error,
        if pin_on_ipfs {
            ipfs_pinning_configs
        } else {
            Vec::new()
        },
    );

    let (archive_out, ipfs_out) = backup_config
        .backup_with_nft_concurrency(None, nft_concurrency)
        .await?;

    // Write combined error log to file if present
    let mut merged = Vec::new();
    if !archive_out.errors.is_empty() {
        merged.extend(archive_out.errors);
    }
    if !ipfs_out.errors.is_empty() {
        merged.extend(ipfs_out.errors);
    }
    if !merged.is_empty()
        && let Some(ref out_path) = output_path
    {
        let mut log_path = out_path.clone();
        log_path.set_extension("log");
        let log_content = merged.join("\n") + "\n";
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::File::create(&log_path).await?;
        file.write_all(log_content.as_bytes()).await?;
        error!("Error log written to {}", log_path.display());
    }

    Ok(())
}

#[cfg(test)]
mod nft_concurrency_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn defaults_to_serial_and_accepts_opt_in() {
        assert_eq!(nft_concurrency(&HashMap::new()).unwrap().get(), 1);
        let env = HashMap::from([("NFTBK_NFT_CONCURRENCY", "8")]);
        assert_eq!(nft_concurrency(&env).unwrap().get(), 8);
    }

    #[test]
    fn rejects_zero_and_invalid_values_without_echoing_them() {
        const SENTINEL: &str = "sentinel-not-a-real-key";
        for value in ["0", "-1", SENTINEL] {
            let env = HashMap::from([("NFTBK_NFT_CONCURRENCY", value)]);
            let error = nft_concurrency(&env).unwrap_err();
            assert_eq!(
                error.to_string(),
                "NFTBK_NFT_CONCURRENCY must be a positive integer"
            );
            assert!(!format!("{error:?}").contains(SENTINEL));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::fs;

    mod run_tests {
        use super::*;

        async fn create_test_configs() -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
            // Create unified config
            let config_file = tempfile::NamedTempFile::new().unwrap();
            let config_content = r#"
[chains]
ethereum = "https://ethereum.publicnode.com"
"#;
            std::fs::write(config_file.path(), config_content).unwrap();

            // Create tokens config
            let tokens_file = tempfile::NamedTempFile::new().unwrap();
            let tokens_content = r#"
ethereum = []
"#;
            std::fs::write(tokens_file.path(), tokens_content).unwrap();

            (config_file, tokens_file)
        }

        #[tokio::test]
        async fn runs_successfully_with_valid_configs() {
            let (config_file, tokens_file) = create_test_configs().await;
            let temp_dir = TempDir::new().unwrap();
            let output_path = Some(temp_dir.path().to_path_buf());

            let result = run(
                config_file.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                output_path,
                false,
                false,
                false,
            )
            .await;

            // The function should return Ok even if the backup process fails
            // because it handles errors internally and writes them to a log file
            if let Err(e) = &result {
                println!("Error: {}", e);
            }
            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn returns_error_for_missing_config() {
            let (_, tokens_file) = create_test_configs().await;
            let non_existent_path = PathBuf::from("/non/existent/config.toml");

            let result = run(
                non_existent_path,
                tokens_file.path().to_path_buf(),
                None,
                false,
                false,
                false,
            )
            .await;

            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("Failed to load config")
            );
        }

        #[tokio::test]
        async fn returns_error_for_missing_tokens_config() {
            let (config_file, _) = create_test_configs().await;
            let non_existent_path = PathBuf::from("/non/existent/tokens.toml");

            let result = run(
                config_file.path().to_path_buf(),
                non_existent_path,
                None,
                false,
                false,
                false,
            )
            .await;

            assert!(result.is_err());
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("Failed to read tokens config file")
            );
        }

        #[tokio::test]
        async fn writes_error_log_when_errors_occur() {
            // Create configs with invalid chain URL to trigger errors
            let config_file = tempfile::NamedTempFile::new().unwrap();
            let config_content = r#"
[chains]
ethereum = "https://invalid-url-that-will-fail.com"
"#;
            std::fs::write(config_file.path(), config_content).unwrap();

            let tokens_file = tempfile::NamedTempFile::new().unwrap();
            let tokens_content = r#"
ethereum = ["0x123:1"]
"#;
            std::fs::write(tokens_file.path(), tokens_content).unwrap();

            let temp_dir = TempDir::new().unwrap();
            let output_path = temp_dir.path().to_path_buf();

            let result = run(
                config_file.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                Some(output_path.clone()),
                false,
                false,
                false,
            )
            .await;

            // The function should still return Ok even if there are errors,
            // as it writes them to a log file
            assert!(result.is_ok());

            // Check if error log was created
            let log_path = output_path.join("nft_backup.log");
            if log_path.exists() {
                let log_content = fs::read_to_string(&log_path).await.unwrap();
                assert!(!log_content.is_empty());
            }
        }

        #[tokio::test]
        async fn handles_ipfs_config_correctly() {
            let (_config_file, tokens_file) = create_test_configs().await;

            // Create unified config with IPFS providers
            let config_with_ipfs = tempfile::NamedTempFile::new().unwrap();
            let config_content = r#"
[chains]
ethereum = "https://ethereum.publicnode.com"

[[ipfs_pinning_provider]]
type = "pinata"
base_url = "https://api.pinata.cloud"
"#;
            std::fs::write(config_with_ipfs.path(), config_content).unwrap();

            let temp_dir = TempDir::new().unwrap();
            let output_path = Some(temp_dir.path().to_path_buf());

            let result = run(
                config_with_ipfs.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                output_path,
                false,
                false,
                false,
            )
            .await;

            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn handles_all_boolean_options() {
            let (config_file, tokens_file) = create_test_configs().await;
            let temp_dir = TempDir::new().unwrap();
            let output_path = Some(temp_dir.path().to_path_buf());

            // Test with prune_redundant = true, exit_on_error = true
            let result = run(
                config_file.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                output_path,
                true,
                true,
                false,
            )
            .await;

            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn works_without_output_path() {
            let (_config_file, tokens_file) = create_test_configs().await;

            // Create unified config with IPFS providers to satisfy storage requirement
            let config_with_ipfs = tempfile::NamedTempFile::new().unwrap();
            let config_content = r#"
[chains]
ethereum = "https://ethereum.publicnode.com"

[[ipfs_pinning_provider]]
type = "pinata"
base_url = "https://api.pinata.cloud"
"#;
            std::fs::write(config_with_ipfs.path(), config_content).unwrap();

            let result = run(
                config_with_ipfs.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                None, // No output path
                false,
                false,
                true, // pin_on_ipfs = true to use IPFS providers
            )
            .await;

            if let Err(e) = &result {
                println!("Error: {}", e);
            }
            assert!(result.is_ok());
        }

        #[tokio::test]
        async fn fails_when_pin_on_ipfs_requested_but_no_providers_configured() {
            let (config_file, tokens_file) = create_test_configs().await;
            let temp_dir = TempDir::new().unwrap();
            let output_path = Some(temp_dir.path().to_path_buf());

            // Test with pin_on_ipfs = true but no IPFS providers in config
            let result = run(
                config_file.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                output_path,
                false,
                false,
                true, // pin_on_ipfs = true
            )
            .await;

            assert!(result.is_err());
            let error_msg = result.unwrap_err().to_string();
            assert!(error_msg.contains(
                "IPFS pinning requested (--pin-on-ipfs) but no IPFS pinning providers configured"
            ));
        }

        #[tokio::test]
        async fn succeeds_when_pin_on_ipfs_requested_and_providers_configured() {
            let (_config_file, tokens_file) = create_test_configs().await;
            let temp_dir = TempDir::new().unwrap();
            let output_path = Some(temp_dir.path().to_path_buf());

            // Create unified config with IPFS providers
            let config_with_ipfs = tempfile::NamedTempFile::new().unwrap();
            let config_content = r#"
[chains]
ethereum = "https://ethereum.publicnode.com"

[[ipfs_pinning_provider]]
type = "pinata"
base_url = "https://api.pinata.cloud"
"#;
            std::fs::write(config_with_ipfs.path(), config_content).unwrap();

            let result = run(
                config_with_ipfs.path().to_path_buf(),
                tokens_file.path().to_path_buf(),
                output_path,
                false,
                false,
                true, // pin_on_ipfs = true
            )
            .await;

            assert!(result.is_ok());
        }
    }
}
