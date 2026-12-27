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
#[serde(rename_all = "camelCase")]
struct RawConfig {
    server_url: Option<String>,
    websocket_url: Option<String>,
    enrollment_token: Option<String>,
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

fn parse_cli_overrides(args: &[String]) -> RawConfig {
    let mut config = RawConfig::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (flag, value) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        let field = match flag {
            "--server" => &mut config.server_url,
            "--ws" => &mut config.websocket_url,
            "--token" => &mut config.enrollment_token,
            "--server-sha256" => &mut config.expected_server_sha256,
            _ => continue,
        };
        if let Some(value) = value.or_else(|| args.next().cloned()) {
            *field = Some(value);
        }
    }
    config
}

pub fn get_external_config_path() -> PathBuf {
    env::current_exe().ok().and_then(|path| path.parent().map(|dir| dir.join("config.json")))
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

pub fn derive_ws_url(server_url: &str) -> Result<String, String> {
    let parsed_url = Url::parse(server_url).map_err(|_| "服务器地址无效".to_string())?;
    let ws_proto = if parsed_url.scheme() == "https" { "wss" } else { "ws" };
    let host = parsed_url
        .host_str()
        .ok_or_else(|| "服务器主机名无效".to_string())?;
    let base_path = parsed_url.path().trim_end_matches('/');
    let ws_path = format!("{base_path}/ws");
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
    let raw = RawConfig {
        server_url: env::var("EXAM_SERVER_URL").ok(),
        websocket_url: env::var("EXAM_WS_URL").ok(),
        enrollment_token: env::var("EXAM_ENROLLMENT_TOKEN").ok(),
        expected_server_sha256: env::var("EXAM_SERVER_SHA256").ok(),
    };
    apply_raw_config(target, raw, Some("env".into()));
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
    let normalized_ws_url = normalize_ws_url(&config.websocket_url)
        .or_else(|_| derive_ws_url(&normalized_server_url))
        .unwrap_or_else(|_| FALLBACK_WS_URL.to_string());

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

    fn check_override(server: &str, explicit: Option<&str>, derived: &str, inline: bool) {
        let mut config = DeploymentConfig {
            server_url: FALLBACK_SERVER_URL.into(),
            websocket_url: "ws://stale:7000".into(),
            enrollment_token: String::new(),
            expected_server_sha256: String::new(),
            source: "default".into(),
        };
        let mut args = vec!["--ignored".into()];
        let mut push = |flag: &str, value: &str| {
            if inline {
                args.push(format!("{flag}={value}"));
            } else {
                args.extend([flag.to_owned(), value.to_owned()]);
            }
        };
        push("--server", server);
        if let Some(url) = explicit {
            push("--ws", url);
        }
        push("--token", "fixture=value");
        push("--server-sha256", " TEST ");
        let raw = parse_cli_overrides(&args);
        assert_eq!(serde_json::to_value(&raw).unwrap(), serde_json::json!({
            "serverUrl": server, "websocketUrl": explicit,
            "enrollmentToken": "fixture=value", "expectedServerSha256": " TEST ",
        }));
        apply_raw_config(&mut config, raw, Some("cli".into()));
        let result = finalize_deployment_config(config);
        assert_eq!(result.server_url, server.trim_end_matches('/'));
        assert_eq!(result.websocket_url, explicit.filter(|v| !v.is_empty()).unwrap_or(derived));
        assert_eq!(result.source, "cli");
        assert_eq!(result.enrollment_token, "fixture=value");
        assert_eq!(result.expected_server_sha256, "test");
    }

    #[test]
    fn same_port_or_explicit_ws_survives_all_override_forms() {
        for (http, ws) in [("http", "ws"), ("https", "wss")] {
            for host in ["10.20.73.109", "exam.example", "[::1]"] {
                for port in ["", ":8787", ":9000", ":65535"] {
                    for path in ["", "/proxy/exam"] {
                        let base = format!("{host}{port}{path}");
                        let server = format!("{http}://{base}///");
                        let derived = format!("{ws}://{base}/ws");
                        assert_eq!(derive_ws_url(&server).unwrap(), derived);
                        for explicit in [None, Some(""), Some("ws://192.168.10.20:8788")] {
                            check_override(&server, explicit, &derived, true);
                            check_override(&server, explicit, &derived, false);
                        }
                    }
                }
            }
        }
    }
}
