use crate::core::{normalize_server_url, normalize_ws_url};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::PathBuf;
use url::Url;

const DEFAULT_CONFIG_JSON: &str = include_str!("../config.default.json");
const FALLBACK_SERVER_URL: &str = "http://10.20.73.109:8787";
const FALLBACK_WS_URL: &str = "ws://10.20.73.109:8787/ws";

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
}

fn read_cli_flag_value(args: &[String], index: usize, flag: &str) -> Option<(String, usize)> {
    let current = &args[index];
    if current == flag && index + 1 < args.len() {
        return Some((args[index + 1].clone(), 2));
    }
    let prefix = format!("{flag}=");
    current
        .strip_prefix(&prefix)
        .map(|value| (value.to_string(), 1))
}

fn parse_cli_overrides(args: &[String]) -> RawConfig {
    let mut parsed_overrides = RawConfig::default();
    let mut arg_index = 0;
    while arg_index < args.len() {
        if let Some((value, step)) = read_cli_flag_value(args, arg_index, "--server") {
            parsed_overrides.server_url = Some(value);
            arg_index += step;
        } else if let Some((value, step)) = read_cli_flag_value(args, arg_index, "--ws") {
            parsed_overrides.websocket_url = Some(value);
            arg_index += step;
        } else if let Some((value, step)) = read_cli_flag_value(args, arg_index, "--token") {
            parsed_overrides.enrollment_token = Some(value);
            arg_index += step;
        } else if let Some((value, step)) = read_cli_flag_value(args, arg_index, "--server-sha256") {
            parsed_overrides.expected_server_sha256 = Some(value);
            arg_index += step;
        } else {
            arg_index += 1;
        }
    }
    parsed_overrides
}

pub fn get_external_config_path() -> PathBuf {
    if let Ok(exe_path) = env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            return exe_dir.join("config.json");
        }
    }
    PathBuf::from("config.json")
}

pub fn derive_ws_url(server_url: &str) -> Result<String, String> {
    let parsed_url = Url::parse(server_url).map_err(|_| "服务器地址无效".to_string())?;
    let ws_proto = if parsed_url.scheme() == "https" { "wss" } else { "ws" };
    let host = parsed_url
        .host_str()
        .ok_or_else(|| "服务器主机名无效".to_string())?;
    let base_path = parsed_url.path().trim_end_matches('/');
    let ws_path = if base_path.is_empty() {
        "/ws".to_string()
    } else {
        format!("{base_path}/ws")
    };
    match parsed_url.port() {
        Some(port) => Ok(format!("{ws_proto}://{host}:{port}{ws_path}")),
        None => Ok(format!("{ws_proto}://{host}{ws_path}")),
    }
}

fn apply_raw_config(target: &mut DeploymentConfig, raw: RawConfig, server_source: Option<String>) {
    let explicit_ws = raw.websocket_url.filter(|val| !val.trim().is_empty());
    if let Some(server_url) = raw.server_url.filter(|val| !val.trim().is_empty()) {
        target.server_url = server_url;
        if let Some(source) = server_source {
            target.source = source;
        }
        if explicit_ws.is_none() {
            target.websocket_url.clear();
        }
    }
    if let Some(websocket_url) = explicit_ws {
        target.websocket_url = websocket_url;
    }
    if let Some(enrollment_token) = raw.enrollment_token {
        target.enrollment_token = enrollment_token;
    }
    if let Some(expected_sha256) = raw.expected_server_sha256 {
        target.expected_server_sha256 = expected_sha256;
    }
}

fn apply_env_overrides(target: &mut DeploymentConfig) {
    let env_ws = env::var("EXAM_WS_URL").ok().filter(|val| !val.trim().is_empty());
    if let Ok(value) = env::var("EXAM_SERVER_URL")
        && !value.trim().is_empty()
    {
        target.server_url = value;
        target.source = "env".to_string();
        if env_ws.is_none() {
            target.websocket_url.clear();
        }
    }
    if let Some(value) = env_ws {
        target.websocket_url = value;
    }
    if let Ok(value) = env::var("EXAM_ENROLLMENT_TOKEN") {
        target.enrollment_token = value;
    }
    if let Ok(value) = env::var("EXAM_SERVER_SHA256") {
        target.expected_server_sha256 = value;
    }
}

fn apply_external_config_file(config: &mut DeploymentConfig) {
    let external_config_path = get_external_config_path();
    let Ok(content) = fs::read_to_string(&external_config_path) else {
        return;
    };
    if let Ok(external_raw) = serde_json::from_str::<RawConfig>(&content) {
        apply_raw_config(
            config,
            external_raw,
            Some(external_config_path.display().to_string()),
        );
    }
}

fn finalize_deployment_config(config: DeploymentConfig) -> DeploymentConfig {
    let normalized_server_url =
        normalize_server_url(&config.server_url).unwrap_or_else(|_| FALLBACK_SERVER_URL.to_string());
    let normalized_ws_url = if config.websocket_url.trim().is_empty() {
        derive_ws_url(&normalized_server_url).unwrap_or_else(|_| FALLBACK_WS_URL.to_string())
    } else {
        normalize_ws_url(&config.websocket_url)
            .or_else(|_| derive_ws_url(&normalized_server_url))
            .unwrap_or_else(|_| FALLBACK_WS_URL.to_string())
    };

    DeploymentConfig {
        server_url: normalized_server_url,
        websocket_url: normalized_ws_url,
        enrollment_token: config.enrollment_token.chars().take(500).collect(),
        expected_server_sha256: config.expected_server_sha256.trim().to_ascii_lowercase(),
        source: config.source,
    }
}

pub fn load_deployment_config() -> DeploymentConfig {
    let mut config = DeploymentConfig {
        server_url: FALLBACK_SERVER_URL.to_string(),
        websocket_url: String::new(),
        enrollment_token: String::new(),
        expected_server_sha256: String::new(),
        source: "default".to_string(),
    };

    if let Ok(default_raw) = serde_json::from_str::<RawConfig>(DEFAULT_CONFIG_JSON) {
        apply_raw_config(&mut config, default_raw, None);
    }
    apply_external_config_file(&mut config);
    apply_env_overrides(&mut config);

    let cli_args: Vec<String> = env::args().skip(1).collect();
    apply_raw_config(&mut config, parse_cli_overrides(&cli_args), Some("cli".to_string()));
    finalize_deployment_config(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_ws_url_uses_same_port_and_ws_path() {
        assert_eq!(
            derive_ws_url("http://10.20.73.109:8787").unwrap(),
            "ws://10.20.73.109:8787/ws"
        );
        assert_eq!(
            derive_ws_url("http://10.20.73.109").unwrap(),
            "ws://10.20.73.109/ws"
        );
        assert_eq!(
            derive_ws_url("https://exam.zjtie.edu.cn:8443").unwrap(),
            "wss://exam.zjtie.edu.cn:8443/ws"
        );
        assert_eq!(
            derive_ws_url("http://[::1]:8787").unwrap(),
            "ws://[::1]:8787/ws"
        );
    }

    #[test]
    fn server_override_without_ws_derives_same_port_ws() {
        let mut config = DeploymentConfig {
            server_url: FALLBACK_SERVER_URL.to_string(),
            websocket_url: "ws://10.20.73.109:8788".to_string(),
            enrollment_token: String::new(),
            expected_server_sha256: String::new(),
            source: "default".to_string(),
        };
        apply_raw_config(
            &mut config,
            RawConfig {
                server_url: Some("http://192.168.10.20:9000".to_string()),
                ..Default::default()
            },
            Some("cli".to_string()),
        );
        let finalized = finalize_deployment_config(config);
        assert_eq!(finalized.server_url, "http://192.168.10.20:9000");
        assert_eq!(finalized.websocket_url, "ws://192.168.10.20:9000/ws");
    }

    #[test]
    fn explicit_legacy_ws_port_is_preserved() {
        let mut config = DeploymentConfig {
            server_url: FALLBACK_SERVER_URL.to_string(),
            websocket_url: String::new(),
            enrollment_token: String::new(),
            expected_server_sha256: String::new(),
            source: "default".to_string(),
        };
        apply_raw_config(
            &mut config,
            RawConfig {
                server_url: Some("http://192.168.10.20:8787".to_string()),
                websocket_url: Some("ws://192.168.10.20:8788".to_string()),
                ..Default::default()
            },
            Some("cli".to_string()),
        );
        let finalized = finalize_deployment_config(config);
        assert_eq!(finalized.websocket_url, "ws://192.168.10.20:8788");
    }
}
