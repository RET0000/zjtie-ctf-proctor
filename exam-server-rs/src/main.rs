use exam_server_rs::config::{load_config, PasswordSource, ServerOverrides};
use exam_server_rs::integrity::compute_self_integrity;
use exam_server_rs::netaddr::{pick_public_host, PublicHost};
use exam_server_rs::plugin_builder::{build_plugin_files, plugin_zip_buffer, write_plugin_dir};
use exam_server_rs::policy::PolicyStore;
use exam_server_rs::{create_server, ServerHandle};
use std::env;
use std::fs;
use std::path::PathBuf;

fn parse_host_override(args: &[String]) -> Option<String> {
    let mut host_override = String::new();
    let mut arg_index = 0;
    while arg_index < args.len() {
        if args[arg_index] == "--host" && arg_index + 1 < args.len() {
            host_override = args[arg_index + 1].clone();
            arg_index += 2;
        } else if let Some(host_value) = args[arg_index].strip_prefix("--host=") {
            host_override = host_value.to_string();
            arg_index += 1;
        } else {
            arg_index += 1;
        }
    }
    if host_override.is_empty() {
        None
    } else {
        Some(host_override)
    }
}

fn sanitize_host_for_filename(address: &str) -> String {
    address
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn run_build_plugin(args: &[String]) -> Result<(), String> {
    let server_config = load_config(ServerOverrides {
        public_host: parse_host_override(args),
        ..Default::default()
    })?;
    let policy_store = PolicyStore::load_or_create(&server_config.policy_file)?;
    let enrollment_token = policy_store.get_all().enrollment_token;
    let public_host = pick_public_host(&server_config.public_host);

    let built_plugin = build_plugin_files(
        &server_config.plugin_template_dir,
        &public_host.address,
        server_config.http_port,
        server_config.ws_port,
        &enrollment_token,
    )?;

    let dist_dir = PathBuf::from("dist");
    let output_dir = dist_dir.join("plugin");
    write_plugin_dir(&built_plugin.files, &output_dir)?;

    let zip_bytes = plugin_zip_buffer(&built_plugin.files)?;
    let safe_host = sanitize_host_for_filename(&public_host.address);
    let zip_path = dist_dir.join(format!("浙江经济职业技术学院-{safe_host}.zip"));
    fs::write(&zip_path, zip_bytes).map_err(|err| format!("写入 zip 失败: {err}"))?;

    println!("========================================");
    println!("匹配插件已生成（Rust）：");
    println!("  HTTP 地址: {}", built_plugin.server_url);
    println!("  WS   地址: {}", built_plugin.websocket_url);
    println!("  解压目录 : {}", output_dir.display());
    println!("  压缩包   : {}", zip_path.display());
    println!("========================================");
    Ok(())
}

fn format_address_label(public_host: &PublicHost) -> String {
    let address = &public_host.address;
    let iface = public_host.iface.as_deref().unwrap_or("");
    match public_host.kind.as_str() {
        "override" => format!("访问地址（PUBLIC_HOST 指定）: {address}"),
        "ethernet" => format!("访问地址（网口 {iface}）: {address}"),
        "wlan" | "other" => format!("访问地址（未找到有线网口，使用 {iface}）: {address}"),
        _ => format!("访问地址（未找到可用网卡，使用本机回环）: {address}"),
    }
}

fn print_startup_banner(server_handle: &ServerHandle) {
    let address = &server_handle.public_host.address;
    let addr_label = format_address_label(&server_handle.public_host);
    println!("========================================");
    println!("浙江经济职业技术学院 · 经院杯 CTF 监考服务端已启动 (Rust v{})", server_handle.server_integrity.version);
    println!("{addr_label}");
    println!("HTTP 接口: http://{address}:{}", server_handle.http_port);
    println!("WS   信令: ws://{address}:{}/ws", server_handle.http_port);
    if server_handle.ws_port > 0 {
        println!(
            "WS 兼容口: ws://{address}:{}（兼容旧客户端，可设 WS_PORT=0 关闭）",
            server_handle.ws_port
        );
    }
    println!("管理后台 : http://{address}:{}/admin/", server_handle.http_port);
    println!("本机后台 : http://127.0.0.1:{}/admin/", server_handle.http_port);
    println!("服务端 SHA-256: {}", server_handle.server_integrity.sha256);
    println!("自动校验和: 已自动加载 {} 个 SHA256SUMS 客户端基准（未配置时将按平台自动学习基准并检测篡改）", server_handle.auto_loaded_checksums);
    println!(
        "插件 config.js 应配置: serverUrl:\"http://{address}:{}\", websocketUrl:\"ws://{address}:{}/ws\"",
        server_handle.http_port, server_handle.http_port
    );
    println!("提示: 可通过环境变量 PUBLIC_HOST=<IP> 覆盖默认访问地址");
    match server_handle.config.password_source {
        PasswordSource::Generated => {
            println!("首次生成管理密码: {}", server_handle.config.admin_password);
            println!("密码已保存至: {}", server_handle.config.admin_file.display());
        }
        PasswordSource::File => println!("管理密码已从文件加载: {}", server_handle.config.admin_file.display()),
        PasswordSource::Env => println!("管理密码已通过环境变量 ADMIN_PASSWORD 设置"),
    }
    println!("========================================");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--print-sha256" || arg == "--sha256") {
        let info = compute_self_integrity();
        println!("{}  {}", info.sha256, info.exe_name);
        return;
    }
    if args.iter().any(|arg| arg == "--build-plugin") {
        if let Err(err) = run_build_plugin(&args) {
            eprintln!("生成匹配插件失败: {err}");
            std::process::exit(1);
        }
        return;
    }

    let server_handle = match create_server(ServerOverrides::default()).await {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("服务启动失败: {err}");
            std::process::exit(1);
        }
    };
    print_startup_banner(&server_handle);

    let _ = tokio::signal::ctrl_c().await;
    println!("\n正在关闭监考服务端...");
    server_handle.close().await;
}
