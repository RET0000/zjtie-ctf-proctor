use crate::core::{normalize_server_url, normalize_ws_url};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;
use url::Url;

const DEFAULT_CONFIG_JSON: &str = include_str!("../config.default.json");

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RawConfig {
    #[serde(rename = "serverUrl")]
    server_url: Option<String>,
    #[serde(rename = "websocketUrl")]
    websocket_url: Option<String>,
    #[serde(rename = "enrollmentToken")]
    enrollment_token: Option<String>,
    #[serde(rename = "expectedServerSha256")]
    expected_server_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DeploymentConfig {
    pub server_url: String,
    pub websocket_url: String,
    pub enrollment_token: String,
    pub expected_server_sha256: String,
    pub source: String,
    #[allow(dead_code)]
    pub external_config_path: PathBuf,
}

fn parse_cli_overrides(args: &[String]) -> RawConfig {
    let mut out = RawConfig::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--server" && i + 1 < args.len() {
            out.server_url = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--server=") {
            out.server_url = Some(val.to_string());
            i += 1;
        } else if arg == "--ws" && i + 1 < args.len() {
            out.websocket_url = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--ws=") {
            out.websocket_url = Some(val.to_string());
            i += 1;
        } else if arg == "--token" && i + 1 < args.len() {
            out.enrollment_token = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--token=") {
            out.enrollment_token = Some(val.to_string());
            i += 1;
        } else if arg == "--server-sha256" && i + 1 < args.len() {
            out.expected_server_sha256 = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--server-sha256=") {
            out.expected_server_sha256 = Some(val.to_string());
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

pub fn get_external_config_path() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("config.json");
        }
    }
    PathBuf::from("config.json")
}

pub fn derive_ws_url(server_url: &str) -> Result<String, String> {
    let u = Url::parse(server_url).map_err(|_| "服务器地址无效".to_string())?;
    let ws_proto = if u.scheme() == "https" { "wss" } else { "ws" };
    let host = u.host_str().ok_or_else(|| "服务器主机名无效".to_string())?;
    let ws_port = u.port().map(|p| p.saturating_add(1)).unwrap_or(8788);
    Ok(format!("{ws_proto}://{host}:{ws_port}"))
}

pub fn load_deployment_config() -> DeploymentConfig {
    let mut server_url = "http://10.20.73.109:8787".to_string();
    let mut websocket_url = "ws://10.20.73.109:8788".to_string();
    let mut enrollment_token = String::new();
    let mut expected_server_sha256 = String::new();
    let mut source = "default".to_string();

    if let Ok(parsed) = serde_json::from_str::<RawConfig>(DEFAULT_CONFIG_JSON) {
        if let Some(v) = parsed.server_url {
            server_url = v;
        }
        if let Some(v) = parsed.websocket_url {
            websocket_url = v;
        }
        if let Some(v) = parsed.enrollment_token {
            enrollment_token = v;
        }
        if let Some(v) = parsed.expected_server_sha256 {
            expected_server_sha256 = v;
        }
    }

    let external_config_path = get_external_config_path();
    if external_config_path.exists() {
        if let Ok(content) = fs::read_to_string(&external_config_path) {
            if let Ok(parsed) = serde_json::from_str::<RawConfig>(&content) {
                if let Some(v) = parsed.server_url {
                    server_url = v;
                    source = external_config_path.display().to_string();
                }
                if let Some(v) = parsed.websocket_url {
                    websocket_url = v;
                }
                if let Some(v) = parsed.enrollment_token {
                    enrollment_token = v;
                }
                if let Some(v) = parsed.expected_server_sha256 {
                    expected_server_sha256 = v;
                }
            }
        }
    }

    if let Ok(v) = env::var("EXAM_SERVER_URL") {
        if !v.trim().is_empty() {
            server_url = v;
            source = "env".to_string();
        }
    }
    if let Ok(v) = env::var("EXAM_WS_URL") {
        if !v.trim().is_empty() {
            websocket_url = v;
        }
    }
    if let Ok(v) = env::var("EXAM_ENROLLMENT_TOKEN") {
        enrollment_token = v;
    }
    if let Ok(v) = env::var("EXAM_SERVER_SHA256") {
        expected_server_sha256 = v;
    }

    let args: Vec<String> = env::args().skip(1).collect();
    let cli = parse_cli_overrides(&args);
    if let Some(v) = cli.server_url {
        server_url = v;
        source = "cli".to_string();
    }
    if let Some(v) = cli.websocket_url {
        websocket_url = v;
    }
    if let Some(v) = cli.enrollment_token {
        enrollment_token = v;
    }
    if let Some(v) = cli.expected_server_sha256 {
        expected_server_sha256 = v;
    }

    let norm_server =
        normalize_server_url(&server_url).unwrap_or_else(|_| "http://10.20.73.109:8787".to_string());
    let norm_ws = normalize_ws_url(&websocket_url)
        .or_else(|_| derive_ws_url(&norm_server))
        .unwrap_or_else(|_| "ws://10.20.73.109:8788".to_string());

    DeploymentConfig {
        server_url: norm_server,
        websocket_url: norm_ws,
        enrollment_token: enrollment_token.chars().take(500).collect(),
        expected_server_sha256: expected_server_sha256.trim().to_ascii_lowercase(),
        source,
        external_config_path,
    }
}
