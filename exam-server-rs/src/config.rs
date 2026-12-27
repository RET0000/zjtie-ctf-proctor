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
            let char_index = rng.random_range(0..PASSWORD_ALPHABET.len());
            PASSWORD_ALPHABET[char_index] as char
        })
        .collect()
}

fn parse_env_port(env_var_name: &str, fallback_port: u16) -> Result<u16, String> {
    match env::var(env_var_name) {
        Ok(raw_port) if !raw_port.trim().is_empty() => raw_port
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("Invalid port value for {env_var_name}: {raw_port}")),
        _ => Ok(fallback_port),
    }
}

fn resolve_default_plugin_template_dir() -> PathBuf {
    if let Ok(env_path) = env::var("PLUGIN_TEMPLATE_DIR") {
        let trimmed_path = env_path.trim();
        if !trimmed_path.is_empty() {
            return PathBuf::from(trimmed_path);
        }
    }
    let current_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let candidate_dirs = [
        current_dir.join("plugin-template"),
        current_dir.join("..").join("exam-server").join("plugin-template"),
        env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| current_dir.clone())
            .join("plugin-template"),
    ];
    for candidate_dir in &candidate_dirs {
        if candidate_dir.exists() {
            return candidate_dir
                .canonicalize()
                .unwrap_or_else(|_| candidate_dir.clone());
        }
    }
    candidate_dirs[0].clone()
}

fn resolve_data_dir(override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }
    match env::var("DATA_DIR") {
        Ok(env_dir) if !env_dir.trim().is_empty() => PathBuf::from(env_dir),
        _ => env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("data"),
    }
}

fn read_password_from_file(admin_file: &Path) -> Option<String> {
    if !admin_file.exists() {
        return None;
    }
    let content = fs::read_to_string(admin_file).ok()?;
    let parsed = serde_json::from_str::<AdminFileJson>(&content).ok()?;
    if parsed.password.is_empty() {
        None
    } else {
        Some(parsed.password)
    }
}

fn resolve_admin_password(
    override_password: Option<String>,
    admin_file: &Path,
) -> Result<(String, PasswordSource), String> {
    let env_or_override = override_password
        .or_else(|| env::var("ADMIN_PASSWORD").ok())
        .unwrap_or_default();
    if !env_or_override.is_empty() {
        return Ok((env_or_override, PasswordSource::Env));
    }
    if let Some(file_password) = read_password_from_file(admin_file) {
        return Ok((file_password, PasswordSource::File));
    }
    let generated_password = generate_random_password(12);
    let admin_record = AdminFileJson {
        password: generated_password.clone(),
        created_at: Some(now_ms()),
    };
    let serialized =
        serde_json::to_string_pretty(&admin_record).map_err(|err| err.to_string())? + "\n";
    fs::write(admin_file, serialized).map_err(|err| format!("Failed to write admin.json: {err}"))?;
    Ok((generated_password, PasswordSource::Generated))
}

fn resolve_port(override_port: Option<u16>, env_var: &str, fallback: u16) -> Result<u16, String> {
    match override_port {
        Some(port) => Ok(port),
        None => parse_env_port(env_var, fallback),
    }
}

pub fn load_config(overrides: ServerOverrides) -> Result<ServerConfig, String> {
    let data_dir = resolve_data_dir(overrides.data_dir);
    let screenshots_dir = data_dir.join("screenshots");
    fs::create_dir_all(&screenshots_dir)
        .map_err(|err| format!("Failed to create data/screenshots dir: {err}"))?;

    let http_port = resolve_port(overrides.http_port, "HTTP_PORT", 8787)?;
    let ws_port = resolve_port(overrides.ws_port, "WS_PORT", 8788)?;
    let host = overrides
        .host
        .or_else(|| env::var("HOST").ok().filter(|val| !val.trim().is_empty()))
        .unwrap_or_else(|| "0.0.0.0".to_string());
    let public_host = overrides
        .public_host
        .or_else(|| env::var("PUBLIC_HOST").ok())
        .unwrap_or_default()
        .trim()
        .to_string();

    let admin_file = data_dir.join("admin.json");
    let (admin_password, password_source) =
        resolve_admin_password(overrides.admin_password, &admin_file)?;
    let plugin_template_dir = overrides
        .plugin_template_dir
        .unwrap_or_else(resolve_default_plugin_template_dir);

    Ok(ServerConfig {
        policy_file: data_dir.join("policy.json"),
        db_file: data_dir.join("proctor.db"),
        data_dir, screenshots_dir, admin_file, http_port, ws_port,
        host, public_host, admin_password, password_source, plugin_template_dir,
    })
}
