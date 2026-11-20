use std::path::PathBuf;

use clap_serde_derive::ClapSerde;

#[cfg(not(feature = "watchtower"))]
const DEFAULT_ENABLED_MODULES: &str = "cch,channel,graph,payment,info,invoice,lsp,peer";
#[cfg(feature = "watchtower")]
const DEFAULT_ENABLED_MODULES: &str = "cch,channel,graph,payment,info,invoice,lsp,peer,watchtower";

#[derive(ClapSerde, Debug, Clone)]
pub struct RpcConfig {
    // Don't use default_value here. Otherwise the default value will override config from file
    /// listening port for rpc service
    #[arg(name = "RPC_LISTENING_ADDR", long = "rpc-listening-addr", env)]
    pub listening_addr: Option<String>,

    /// Dedicated WebSocket RPC address. Omission disables general subscriptions.
    /// The original listener retains its existing WebSocket support for CCH.
    #[default(None)]
    #[arg(name = "RPC_WS_LISTENING_ADDR", long = "rpc-ws-listening-addr", env)]
    pub ws_listening_addr: Option<String>,

    #[default(None)]
    #[arg(name = "RPC_BISCUIT_PUBLIC_KEY", long = "rpc-biscuit-public-key", env)]
    pub biscuit_public_key: Option<String>,

    /// File containing the Biscuit private key used to issue hosted tenant tokens.
    /// Required when the LSP service is enabled; rejected when LSP is not running.
    #[default(None)]
    #[arg(
        name = "RPC_BISCUIT_PRIVATE_KEY_PATH",
        long = "rpc-biscuit-private-key-path",
        env
    )]
    pub biscuit_private_key_path: Option<PathBuf>,

    #[default(DEFAULT_ENABLED_MODULES.split(',').map(ToString::to_string).collect())]
    #[arg(name = "RPC_ENABLED_MODULES", long = "rpc-enabled-modules", env, value_parser, num_args = 0.., value_delimiter = ',')]
    pub enabled_modules: Vec<String>,

    /// Enable CORS (Cross-Origin Resource Sharing) for HTTP RPC
    #[default(false)]
    #[arg(name = "RPC_CORS_ENABLED", long = "rpc-cors-enabled", env)]
    pub cors_enabled: bool,

    /// Allowed origins for CORS. If empty when CORS is enabled, allows all origins (*)
    #[default(Vec::new())]
    #[arg(name = "RPC_CORS_ALLOWED_ORIGINS", long = "rpc-cors-allowed-origins", env, value_parser, num_args = 0.., value_delimiter = ',')]
    pub cors_allowed_origins: Vec<String>,

    /// Requests the server answers at once; jsonrpsee turns more away with 429 "Too many
    /// connections". Its default, 100, is reached by a hosted LSP with about a hundred awake
    /// tenants while its actors are busy.
    #[default(None)]
    #[arg(name = "RPC_MAX_CONNECTIONS", long = "rpc-max-connections", env)]
    pub max_connections: Option<usize>,

    /// How long one Biscuit authorization may run, in milliseconds (10 unless set). It is wall
    /// time: on a small machine under load a valid token can take longer and be refused.
    #[default(None)]
    #[arg(
        name = "RPC_BISCUIT_AUTH_MAX_TIME_MS",
        long = "rpc-biscuit-auth-max-time-ms",
        env
    )]
    pub biscuit_auth_max_time_ms: Option<usize>,
}

impl RpcConfig {
    pub fn is_module_enabled(&self, module: &str) -> bool {
        self.enabled_modules.iter().any(|m| m == module)
    }
}
