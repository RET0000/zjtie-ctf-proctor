use rand::Rng;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    Env,
    File,
    Generated,
}

#[derive(Debug, Clone, Default)]
pub struct ServerOverrides {
    pub data_dir: Option<PathBuf>,
    pub http_port: Option<u16>,
    pub ws_port: Option<u16>,
    pub host: Option<String>,
    pub public_host: Option<String>,
    pub admin_password: Option<String>,
    pub plugin_template_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub data_dir: PathBuf,
    pub screenshots_dir: PathBuf,
    pub policy_file: PathBuf,
    pub admin_file: PathBuf,
    pub db_file: PathBuf,
    pub http_port: u16,
    pub ws_port: u16,
    pub host: String,
    pub public_host: String,
    pub admin_password: String,
    pub password_source: PasswordSource,
    pub plugin_template_dir: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct AdminFileJson {
    password: String,
    #[serde(rename = "createdAt")]
    created_at: Option<i64>,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn generate_random_password(length: usize) -> String {
    let mut rng = rand::rng();
    (0..length)
        .map(|_| {
            let idx = rng.random_range(0..PASSWORD_ALPHABET.len());
            PASSWORD_ALPHABET[idx] as char
        })
        .collect()
}

fn parse_env_port(var: &str, fallback: u16) -> Result<u16, String> {
    match env::var(var) {
        Ok(val) if !val.trim().is_empty() => val
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("Invalid port value for {var}: {val}")),
        _ => Ok(fallback),
    }
}

fn resolve_default_plugin_template_dir() -> PathBuf {
    if let Ok(p) = env::var("PLUGIN_TEMPLATE_DIR") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidates = [
        cwd.join("plugin-template"),
        cwd.join("..").join("exam-server").join("plugin-template"),
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("exam-server")
            .join("plugin-template"),
    ];
    for c in &candidates {
        if c.exists() {
            return c.canonicalize().unwrap_or_else(|_| c.clone());
        }
    }
    candidates[0].clone()
}

pub fn load_config(overrides: ServerOverrides) -> Result<ServerConfig, String> {
    let data_dir = match overrides.data_dir {
        Some(p) => p,
        None => match env::var("DATA_DIR") {
            Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
            _ => env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("data"),
        },
    };
    let screenshots_dir = data_dir.join("screenshots");
    fs::create_dir_all(&screenshots_dir)
        .map_err(|e| format!("Failed to create data/screenshots dir: {e}"))?;

    let http_port = match overrides.http_port {
        Some(p) => p,
        None => parse_env_port("HTTP_PORT", 8787)?,
    };
    let ws_port = match overrides.ws_port {
        Some(p) => p,
        None => parse_env_port("WS_PORT", 8788)?,
    };
    let host = overrides
        .host
        .or_else(|| env::var("HOST").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "0.0.0.0".to_string());
    let public_host = overrides
        .public_host
        .or_else(|| env::var("PUBLIC_HOST").ok())
        .unwrap_or_default()
        .trim()
        .to_string();

    let admin_file = data_dir.join("admin.json");
    let mut admin_password = overrides
        .admin_password
        .or_else(|| env::var("ADMIN_PASSWORD").ok())
        .unwrap_or_default();
    let mut password_source = PasswordSource::Env;

    if admin_password.is_empty() && admin_file.exists() {
        if let Ok(content) = fs::read_to_string(&admin_file) {
            if let Ok(parsed) = serde_json::from_str::<AdminFileJson>(&content) {
                if !parsed.password.is_empty() {
                    admin_password = parsed.password;
                    password_source = PasswordSource::File;
                }
            }
        }
    }

    if admin_password.is_empty() {
        admin_password = generate_random_password(12);
        let obj = AdminFileJson {
            password: admin_password.clone(),
            created_at: Some(now_ms()),
        };
        let serialized = serde_json::to_string_pretty(&obj).map_err(|e| e.to_string())? + "\n";
        fs::write(&admin_file, serialized).map_err(|e| format!("Failed to write admin.json: {e}"))?;
        password_source = PasswordSource::Generated;
    }

    let plugin_template_dir = overrides
        .plugin_template_dir
        .unwrap_or_else(resolve_default_plugin_template_dir);

    Ok(ServerConfig {
        policy_file: data_dir.join("policy.json"),
        db_file: data_dir.join("proctor.db"),
        data_dir,
        screenshots_dir,
        admin_file,
        http_port,
        ws_port,
        host,
        public_host,
        admin_password,
        password_source,
        plugin_template_dir,
    })
}
