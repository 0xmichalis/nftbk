use std::fmt;

use anyhow::{Context, Result};
use serde::Deserialize;

use super::provider::IpfsPinningProvider;
use super::{IpfsPinningClient, LighthouseClient, PinataClient};
use crate::envvar::{Env, ProcessEnv};
use crate::errors::endpoint_host;

#[derive(Debug, Clone, PartialEq)]
pub enum IpfsGatewayType {
    Path,
    Subdomain,
}

#[derive(Debug, Clone)]
pub struct IpfsGatewayConfig {
    pub url: &'static str,
    pub gateway_type: IpfsGatewayType,
    /// Name of environment variable containing the bearer token
    pub bearer_token_env: Option<&'static str>,
}

impl IpfsGatewayConfig {
    pub fn resolve_bearer_token(&self, env: &dyn Env) -> Option<String> {
        let env_name = self.bearer_token_env?;
        env.var(env_name)
            .ok()
            .filter(|token| !token.trim().is_empty())
    }
}

// A list of public IPFS gateways can be found here:
// https://ipfs.github.io/public-gateway-checker/
pub const IPFS_GATEWAYS: &[IpfsGatewayConfig] = &[
    IpfsGatewayConfig {
        url: "https://ipfs.filebase.io",
        gateway_type: IpfsGatewayType::Path,
        bearer_token_env: None,
    },
    IpfsGatewayConfig {
        url: "https://gateway.pinata.cloud",
        gateway_type: IpfsGatewayType::Path,
        bearer_token_env: Some("PINATA_GATEWAY_TOKEN"),
    },
];

/// Order gateways so that those with a resolvable bearer token are tried first.
/// Authenticated gateways are far less likely to rate-limit or block requests
/// than public ones, so they make the best primary choice.
pub fn prioritize_authenticated(
    gateways: &[IpfsGatewayConfig],
    env: &dyn Env,
) -> Vec<IpfsGatewayConfig> {
    let (authenticated, public): (Vec<_>, Vec<_>) = gateways
        .iter()
        .cloned()
        .partition(|gw| gw.resolve_bearer_token(env).is_some());
    authenticated.into_iter().chain(public).collect()
}

/// Configuration for a single IPFS pinning provider
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum IpfsPinningConfig {
    #[serde(rename = "pinning-service")]
    IpfsPinningService {
        base_url: String,
        /// Name of environment variable containing the bearer token
        #[serde(default)]
        bearer_token_env: Option<String>,
    },
    Pinata {
        base_url: String,
        /// Name of environment variable containing the bearer token
        #[serde(default)]
        bearer_token_env: Option<String>,
    },
    Lighthouse {
        base_url: String,
        /// Name of environment variable containing the API key
        bearer_token_env: String,
    },
}

impl fmt::Debug for IpfsPinningConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpfsPinningConfig")
            .field("provider_type", &self.provider_type())
            .field("host", &endpoint_host(self.base_url()))
            .finish_non_exhaustive()
    }
}

impl IpfsPinningConfig {
    /// Get the provider type as a string
    pub fn provider_type(&self) -> &'static str {
        match self {
            IpfsPinningConfig::IpfsPinningService { .. } => "pinning-service",
            IpfsPinningConfig::Pinata { .. } => "pinata",
            IpfsPinningConfig::Lighthouse { .. } => "lighthouse",
        }
    }

    /// Get the base URL for this provider
    pub fn base_url(&self) -> &str {
        match self {
            IpfsPinningConfig::IpfsPinningService { base_url, .. }
            | IpfsPinningConfig::Pinata { base_url, .. }
            | IpfsPinningConfig::Lighthouse { base_url, .. } => base_url,
        }
    }

    pub(crate) fn bearer_token_env(&self) -> Option<&str> {
        match self {
            IpfsPinningConfig::IpfsPinningService {
                bearer_token_env, ..
            }
            | IpfsPinningConfig::Pinata {
                bearer_token_env, ..
            } => bearer_token_env.as_deref(),
            IpfsPinningConfig::Lighthouse {
                bearer_token_env, ..
            } => Some(bearer_token_env),
        }
    }

    /// Create a provider instance from this configuration
    /// Returns an error if a referenced environment variable is not set
    pub fn create_provider(&self) -> Result<Box<dyn IpfsPinningProvider>> {
        self.create_provider_with_env(&ProcessEnv)
    }

    fn create_provider_with_env(&self, env: &dyn Env) -> Result<Box<dyn IpfsPinningProvider>> {
        let token = self
            .bearer_token_env()
            .map(|name| {
                env.var(name).map_err(|error| {
                    let problem = match error {
                        std::env::VarError::NotPresent => "is not set",
                        std::env::VarError::NotUnicode(_) => "is not valid UTF-8",
                    };
                    anyhow::anyhow!(
                        "Environment variable '{name}' {problem} for IPFS provider token"
                    )
                })
            })
            .transpose()?;

        match self {
            IpfsPinningConfig::IpfsPinningService { base_url, .. } => {
                Ok(Box::new(IpfsPinningClient::new(base_url.clone(), token)))
            }
            IpfsPinningConfig::Pinata { base_url, .. } => {
                let token = token.context("Pinata requires a bearer token")?;
                Ok(Box::new(PinataClient::new(base_url.clone(), token)))
            }
            IpfsPinningConfig::Lighthouse { base_url, .. } => {
                let token = token.context("Lighthouse requires an API key")?;
                Ok(Box::new(LighthouseClient::new(base_url, &token)?))
            }
        }
    }
}

#[cfg(test)]
mod create_provider_tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn builds_lighthouse_from_toml_and_the_referenced_environment_variable() {
        let config: IpfsPinningConfig = toml::from_str(
            r#"
type = "lighthouse"
base_url = "https://api.lighthouse.storage"
bearer_token_env = "LIGHTHOUSE_API_KEY"
"#,
        )
        .unwrap();
        assert_eq!(config.provider_type(), "lighthouse");
        assert_eq!(config.bearer_token_env(), Some("LIGHTHOUSE_API_KEY"));
        let vars = HashMap::from([("LIGHTHOUSE_API_KEY", "lighthouse-sentinel-secret")]);
        let provider = config.create_provider_with_env(&vars).unwrap();
        assert_eq!(provider.provider_type(), config.provider_type());
        assert_eq!(provider.provider_url(), config.base_url());

        let error = match config.create_provider_with_env(&HashMap::new()) {
            Ok(_) => panic!("Lighthouse provider requires a key"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("LIGHTHOUSE_API_KEY"));
    }

    #[test]
    fn debug_output_excludes_credentials_embedded_in_the_provider_url() {
        let config = IpfsPinningConfig::Lighthouse {
            base_url: "https://api.lighthouse.storage/lighthouse-sentinel-secret".into(),
            bearer_token_env: "LIGHTHOUSE_API_KEY".into(),
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("api.lighthouse.storage"));
        assert!(!debug.contains("lighthouse-sentinel-secret"));
    }

    #[test]
    fn omits_invalid_environment_values_from_error_sources() {
        struct InvalidKey;

        impl Env for InvalidKey {
            fn var(&self, _: &str) -> Result<String, std::env::VarError> {
                Err(std::env::VarError::NotUnicode(
                    "lighthouse-sentinel-secret".into(),
                ))
            }
        }

        let config = IpfsPinningConfig::Lighthouse {
            base_url: "https://api.lighthouse.storage".into(),
            bearer_token_env: "LIGHTHOUSE_API_KEY".into(),
        };
        let error = match config.create_provider_with_env(&InvalidKey) {
            Ok(_) => panic!("Lighthouse API key must be UTF-8"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "Environment variable 'LIGHTHOUSE_API_KEY' is not valid UTF-8 for IPFS provider token"
        );
        assert!(!format!("{error:?}").contains("lighthouse-sentinel-secret"));
    }
}

#[cfg(test)]
mod prioritize_authenticated_tests {
    use std::collections::HashMap;

    use super::*;

    const PATH: IpfsGatewayType = IpfsGatewayType::Path;

    fn gw(url: &'static str, bearer_token_env: Option<&'static str>) -> IpfsGatewayConfig {
        IpfsGatewayConfig {
            url,
            gateway_type: PATH,
            bearer_token_env,
        }
    }

    #[test]
    fn authenticated_gateways_come_first_preserving_relative_order() {
        let env = HashMap::from([("NFTBK_TEST_GW_TOKEN_A", "tok")]);
        let gateways = [
            gw("https://a", None),
            gw("https://b", Some("NFTBK_TEST_GW_TOKEN_A")),
            gw("https://c", None),
        ];
        let ordered: Vec<&str> = prioritize_authenticated(&gateways, &env)
            .iter()
            .map(|g| g.url)
            .collect();
        assert_eq!(ordered, vec!["https://b", "https://a", "https://c"]);
    }

    #[test]
    fn blank_token_is_treated_as_absent() {
        let env = HashMap::from([("NFTBK_TEST_GW_TOKEN_BLANK", "  ")]);
        let gateway = gw("https://a", Some("NFTBK_TEST_GW_TOKEN_BLANK"));
        assert_eq!(gateway.resolve_bearer_token(&env), None);
    }

    #[test]
    fn unresolvable_token_env_does_not_promote_gateway() {
        let gateways = [
            gw("https://a", None),
            gw("https://b", Some("NFTBK_TEST_GW_TOKEN_UNSET")),
        ];
        let ordered: Vec<&str> = prioritize_authenticated(&gateways, &HashMap::new())
            .iter()
            .map(|g| g.url)
            .collect();
        assert_eq!(ordered, vec!["https://a", "https://b"]);
    }
}
