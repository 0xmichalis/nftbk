use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use tokio::fs;
use tracing::{Instrument, info, warn};

use crate::chain::common::ContractTokenId;
use crate::chain::evm::EvmBackupProcessor;
use crate::chain::tezos::TezosSnapshot;
use crate::chain::{process_nfts_with_concurrency, size_nfts};
use crate::size::format_size;
use crate::types::{ArchiveOutcome, BackupConfig, IpfsOutcome, TokenPinMapping};

const MAX_NFT_CONCURRENCY: usize = 8;

impl BackupConfig {
    /// Validates that the backup configuration has at least one storage option enabled
    pub fn validate(&self) -> Result<()> {
        if self.storage_config.output_path.is_none()
            && self.storage_config.ipfs_pinning_configs.is_empty()
        {
            return Err(anyhow::anyhow!(
                "At least one storage option must be enabled: either output_path or ipfs_pinning_configs"
            ));
        }
        Ok(())
    }

    /// Backup tokens from config
    /// Returns grouped results for archives and IPFS
    pub async fn backup(
        self,
        span: Option<tracing::Span>,
    ) -> Result<(ArchiveOutcome, IpfsOutcome)> {
        self.backup_with_nft_concurrency(span, NonZeroUsize::MIN)
            .await
    }

    /// Back up tokens with up to `nft_concurrency` NFT reads in flight per chain.
    /// Supports limits from 1 through 8. File writes and pin requests follow
    /// token input order. Limits above 1 apply a 30-second token URI timeout.
    pub async fn backup_with_nft_concurrency(
        self,
        span: Option<tracing::Span>,
        nft_concurrency: NonZeroUsize,
    ) -> Result<(ArchiveOutcome, IpfsOutcome)> {
        anyhow::ensure!(
            nft_concurrency.get() <= MAX_NFT_CONCURRENCY,
            "NFT concurrency must be between 1 and {MAX_NFT_CONCURRENCY}"
        );

        // Validate backup configuration
        self.validate()?;

        async fn backup_inner(
            cfg: BackupConfig,
            nft_concurrency: NonZeroUsize,
        ) -> Result<(ArchiveOutcome, IpfsOutcome)> {
            info!(
                "Protection requested: download to disk={}, pin to IPFS={}",
                cfg.storage_config.output_path.is_some(),
                !cfg.storage_config.ipfs_pinning_configs.is_empty(),
            );

            if let Some(ref out) = cfg.storage_config.output_path {
                fs::create_dir_all(out).await?;
            }

            let chain_config = &cfg.chain_config.0;
            let token_config = &cfg.token_config;

            let start = Instant::now();
            let mut all_files = Vec::new();
            let mut all_token_pin_mappings: Vec<TokenPinMapping> = Vec::new();
            let mut all_archive_errors = Vec::new();
            let mut all_ipfs_errors = Vec::new();
            let mut nft_count = 0;

            for (chain_name, tokens) in &token_config.chains {
                if tokens.is_empty() {
                    warn!("No tokens configured for chain {}", chain_name);
                    continue;
                }
                info!("Processing {} tokens on {} ...", tokens.len(), chain_name);
                let rpc_url = chain_config
                    .get(chain_name)
                    .context(format!("No RPC URL configured for chain {chain_name}"))?;
                let tokens = ContractTokenId::parse_tokens(tokens, chain_name);
                nft_count += tokens.len();

                let (archive_out, ipfs_out) =
                    if crate::chain::id::canonical_chain_id(chain_name).starts_with("tezos:") {
                        let processor = Arc::new(TezosSnapshot::new(
                            rpc_url,
                            cfg.storage_config.clone(),
                            cfg.process_config.max_content_request_retries,
                            tokens.len(),
                        )?);
                        let process_config = cfg.process_config.clone();
                        process_nfts_with_concurrency(
                            processor,
                            tokens,
                            process_config,
                            |metadata| metadata.artifact_uri.as_deref(),
                            cfg.task_id.clone(),
                            nft_concurrency,
                        )
                        .await?
                    } else {
                        let processor = Arc::new(
                            EvmBackupProcessor::new(
                                rpc_url,
                                cfg.storage_config.clone(),
                                cfg.process_config.max_content_request_retries,
                            )
                            .await?,
                        );
                        let process_config = cfg.process_config.clone();
                        process_nfts_with_concurrency(
                            processor,
                            tokens,
                            process_config,
                            |_metadata| None,
                            cfg.task_id.clone(),
                            nft_concurrency,
                        )
                        .await?
                    };
                all_files.extend(archive_out.files);
                all_archive_errors.extend(archive_out.errors);
                all_ipfs_errors.extend(ipfs_out.errors);
                all_token_pin_mappings.extend(ipfs_out.pin_requests);
            }

            if cfg.storage_config.prune_redundant
                && let Some(ref out) = cfg.storage_config.output_path
            {
                info!("Pruning redundant files...");
                crate::prune::prune_redundant_files(out, token_config, &all_files).await?;
            }

            info!(
                "Protection request complete in {:?}s. {} NFTs are protected.",
                start.elapsed().as_secs(),
                nft_count,
            );
            if let Some(ref out) = cfg.storage_config.output_path {
                info!("{} files saved in {}.", all_files.len(), out.display(),);
            }
            if !cfg.storage_config.ipfs_pinning_configs.is_empty() {
                let total_pins: usize = all_token_pin_mappings
                    .iter()
                    .map(|mapping| mapping.pin_responses.len())
                    .sum();
                info!(
                    "{} CID pins were requested across {} provider(s) for {} tokens.",
                    total_pins,
                    cfg.storage_config.ipfs_pinning_configs.len(),
                    all_token_pin_mappings.len()
                );
            }

            Ok((
                ArchiveOutcome {
                    files: all_files,
                    errors: all_archive_errors,
                },
                IpfsOutcome {
                    pin_requests: all_token_pin_mappings,
                    errors: all_ipfs_errors,
                },
            ))
        }

        match span {
            Some(span) => backup_inner(self, nft_concurrency).instrument(span).await,
            None => backup_inner(self, nft_concurrency).await,
        }
    }

    /// Estimate total NFT size (in bytes) via metadata serialization and HTTP
    /// HEAD requests so content is never fully downloaded. Useful for pricing
    /// and capacity planning calculations.
    ///
    /// TODO: Size estimations for IPFS CIDs that are directories are going to
    /// be inaccurate, see https://discuss.ipfs.tech/t/calculate-total-size-when-cid-is-a-directory/19832
    pub async fn size(self, span: Option<tracing::Span>) -> Result<u64> {
        async fn size_inner(cfg: BackupConfig) -> Result<u64> {
            let chain_config = &cfg.chain_config.0;
            let token_config = &cfg.token_config;

            let mut total_size = 0u64;
            let mut nft_count = 0usize;

            for (chain_name, tokens) in &token_config.chains {
                if tokens.is_empty() {
                    warn!("No tokens configured for chain {}", chain_name);
                    continue;
                }
                info!(
                    "Calculating size for {} tokens on {} ...",
                    tokens.len(),
                    chain_name
                );
                let rpc_url = chain_config
                    .get(chain_name)
                    .context(format!("No RPC URL configured for chain {chain_name}"))?;
                let tokens = ContractTokenId::parse_tokens(tokens, chain_name);
                nft_count += tokens.len();

                let chain_total =
                    if crate::chain::id::canonical_chain_id(chain_name).starts_with("tezos:") {
                        let processor = Arc::new(TezosSnapshot::new(
                            rpc_url,
                            cfg.storage_config.clone(),
                            cfg.process_config.max_content_request_retries,
                            tokens.len(),
                        )?);
                        size_nfts(processor, tokens, cfg.process_config.clone(), |metadata| {
                            metadata.artifact_uri.as_deref()
                        })
                        .await?
                    } else {
                        let processor = Arc::new(
                            EvmBackupProcessor::new(
                                rpc_url,
                                cfg.storage_config.clone(),
                                cfg.process_config.max_content_request_retries,
                            )
                            .await?,
                        );
                        size_nfts(processor, tokens, cfg.process_config.clone(), |_metadata| {
                            None
                        })
                        .await?
                    };

                total_size = total_size
                    .checked_add(chain_total)
                    .context("Total size overflow while aggregating chain size")?;
            }

            let (readable_value, readable_unit) = format_size(total_size);
            info!(
                "Size calculation complete. {} NFTs total estimated size: {} bytes ({:.2} {}).",
                nft_count, total_size, readable_value, readable_unit
            );

            Ok(total_size)
        }

        let derived_span = span.unwrap_or_else(|| {
            tracing::info_span!(
                "backup_size",
                task_id = %self.task_id.as_deref().unwrap_or("unknown")
            )
        });
        size_inner(self).instrument(derived_span).await
    }
}

#[cfg(test)]
mod backup_with_nft_concurrency_tests {
    use super::*;
    use crate::cli::config::create_backup_config;
    use crate::{ChainConfig, TokenConfig};

    #[tokio::test]
    async fn validates_the_upper_limit_before_creating_output() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("backup");
        let config = || {
            create_backup_config(
                ChainConfig(Default::default()),
                TokenConfig {
                    chains: Default::default(),
                },
                Some(output.clone()),
                false,
                false,
                Vec::new(),
            )
        };

        let error = config()
            .backup_with_nft_concurrency(None, NonZeroUsize::new(9).unwrap())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "NFT concurrency must be between 1 and 8");
        assert!(!output.exists());

        for limit in 1..=8 {
            config()
                .backup_with_nft_concurrency(None, NonZeroUsize::new(limit).unwrap())
                .await
                .unwrap();
        }
        assert!(output.is_dir());
    }
}

#[cfg(test)]
mod size_tests {
    use serde_json::json;
    use wiremock::MockServer;

    use super::*;
    use crate::chain::tezos::NFTMetadata;
    use crate::chain::tezos::rpc_fixture::*;
    use crate::types::{ChainConfig, ProcessManagementConfig, StorageConfig, TokenConfig};

    #[tokio::test]
    async fn tezos_concurrent_backup_and_sizing_each_resolve_a_fresh_head() {
        const CHAIN: &str = "tezos:NetXdQprcVkpaWU";
        let server = MockServer::start().await;
        let directory = tempfile::tempdir().unwrap();
        let config = || BackupConfig {
            chain_config: ChainConfig([(CHAIN.into(), server.uri())].into()),
            token_config: TokenConfig {
                chains: [(
                    CHAIN.into(),
                    vec![format!("{CONTRACT}:0"), format!("{CONTRACT}:1")],
                )]
                .into(),
            },
            storage_config: StorageConfig {
                output_path: Some(directory.path().to_owned()),
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            process_config: ProcessManagementConfig {
                exit_on_error: true,
                shutdown_flag: None,
                max_content_request_retries: 0,
            },
            task_id: None,
        };
        {
            let _head = head(BLOCK).mount_as_scoped(&server).await;
            script(BLOCK, CONTRACT, 42).mount(&server).await;
            key(BLOCK, 42, 0, &metadata_uri("before 0"))
                .mount(&server)
                .await;
            key(BLOCK, 42, 1, &metadata_uri("before 1"))
                .mount(&server)
                .await;

            let (archive, ipfs) = config()
                .backup_with_nft_concurrency(None, NonZeroUsize::new(2).unwrap())
                .await
                .unwrap();
            assert!(archive.errors.is_empty());
            assert!(ipfs.errors.is_empty());
            assert_eq!(archive.files.len(), 2);
        }

        head(NEXT_BLOCK).mount(&server).await;
        script(NEXT_BLOCK, CONTRACT, 43).mount(&server).await;
        key(NEXT_BLOCK, 43, 0, &metadata_uri("current metadata 0"))
            .mount(&server)
            .await;
        key(NEXT_BLOCK, 43, 1, &metadata_uri("current metadata 1"))
            .mount(&server)
            .await;

        let metadata: NFTMetadata =
            serde_json::from_value(json!({"name": "current metadata 0"})).unwrap();
        let expected_size = 2 * serde_json::to_vec(&metadata).unwrap().len() as u64;
        assert_eq!(config().size(None).await.unwrap(), expected_size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChainConfig, ProcessManagementConfig, StorageConfig, TokenConfig};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::time::timeout;

    #[test]
    fn test_validate_backup_config() {
        // Test with both storage options enabled
        let config = BackupConfig {
            chain_config: ChainConfig(HashMap::new()),
            token_config: TokenConfig {
                chains: HashMap::new(),
            },
            storage_config: StorageConfig {
                output_path: Some(std::path::PathBuf::from("/tmp")),
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            process_config: ProcessManagementConfig {
                exit_on_error: false,
                shutdown_flag: None,
                max_content_request_retries: crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
            },
            task_id: None,
        };
        assert!(config.validate().is_ok());

        // Test with only output_path enabled
        let config = BackupConfig {
            chain_config: ChainConfig(HashMap::new()),
            token_config: TokenConfig {
                chains: HashMap::new(),
            },
            storage_config: StorageConfig {
                output_path: Some(std::path::PathBuf::from("/tmp")),
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            process_config: ProcessManagementConfig {
                exit_on_error: false,
                shutdown_flag: None,
                max_content_request_retries: crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
            },
            task_id: None,
        };
        assert!(config.validate().is_ok());

        // Test with only IPFS pinning enabled
        let config = BackupConfig {
            chain_config: ChainConfig(HashMap::new()),
            token_config: TokenConfig {
                chains: HashMap::new(),
            },
            storage_config: StorageConfig {
                output_path: None,
                prune_redundant: false,
                ipfs_pinning_configs: vec![crate::ipfs::IpfsPinningConfig::Pinata {
                    base_url: "https://api.pinata.cloud".to_string(),
                    bearer_token_env: Some("PINATA_JWT".to_string()),
                }],
            },
            process_config: ProcessManagementConfig {
                exit_on_error: false,
                shutdown_flag: None,
                max_content_request_retries: crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
            },
            task_id: None,
        };
        assert!(config.validate().is_ok());

        // Test with no storage options enabled
        let config = BackupConfig {
            chain_config: ChainConfig(HashMap::new()),
            token_config: TokenConfig {
                chains: HashMap::new(),
            },
            storage_config: StorageConfig {
                output_path: None,
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            process_config: ProcessManagementConfig {
                exit_on_error: false,
                shutdown_flag: None,
                max_content_request_retries: crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
            },
            task_id: None,
        };
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn test_graceful_shutdown_library() {
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let config = BackupConfig {
            chain_config: ChainConfig(HashMap::new()),
            token_config: TokenConfig {
                chains: HashMap::new(),
            },
            storage_config: StorageConfig {
                output_path: Some(std::path::PathBuf::from("/tmp")),
                prune_redundant: false,
                ipfs_pinning_configs: vec![],
            },
            process_config: ProcessManagementConfig {
                exit_on_error: false,
                shutdown_flag: Some(shutdown_flag.clone()),
                max_content_request_retries: crate::types::DEFAULT_MAX_CONTENT_REQUEST_RETRIES,
            },
            task_id: None,
        };

        // Start the backup in a separate task
        let backup_handle = tokio::spawn(async move { config.backup(None).await });

        // Give it a moment to start
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Signal shutdown
        shutdown_flag.store(true, Ordering::Relaxed);

        // Wait for the backup to complete (should be quick since no tokens to process)
        let result = timeout(Duration::from_secs(5), backup_handle).await;
        assert!(result.is_ok(), "Backup should complete within timeout");
    }
}
