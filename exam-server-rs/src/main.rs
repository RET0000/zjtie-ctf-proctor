use exam_server_rs::config::{load_config, PasswordSource, ServerOverrides};
use exam_server_rs::create_server;
use exam_server_rs::integrity::compute_self_integrity;
use exam_server_rs::netaddr::pick_public_host;
use exam_server_rs::plugin_builder::{build_plugin_files, plugin_zip_buffer, write_plugin_dir};
use exam_server_rs::policy::PolicyStore;
use std::env;
use std::fs;
use std::path::PathBuf;

fn run_build_plugin(args: &[String]) -> Result<(), String> {
    let mut host_override = String::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--host" && i + 1 < args.len() {
            host_override = args[i + 1].clone();
            i += 2;
        } else if let Some(val) = args[i].strip_prefix("--host=") {
            host_override = val.to_string();
            i += 1;
        } else {
            i += 1;
        }
    }

    let cfg = load_config(ServerOverrides {
        public_host: if host_override.is_empty() {
            None
        } else {
            Some(host_override)
        },
        ..Default::default()
    })?;
    let policy_store = PolicyStore::load_or_create(&cfg.policy_file)?;
    let enrollment_token = policy_store.get_all().enrollment_token;
    let pub_host = pick_public_host(&cfg.public_host);

    let built = build_plugin_files(
        &cfg.plugin_template_dir,
        &pub_host.address,
        cfg.http_port,
        cfg.ws_port,
        &enrollment_token,
    )?;

    let dist_dir = PathBuf::from("dist");
    let out_dir = dist_dir.join("plugin");
    write_plugin_dir(&built.files, &out_dir)?;

    let zip_bytes = plugin_zip_buffer(&built.files)?;
    let safe_host: String = pub_host
        .address
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let zip_path = dist_dir.join(format!("浙江经济职业技术学院-{safe_host}.zip"));
    fs::write(&zip_path, zip_bytes).map_err(|e| format!("写入 zip 失败: {e}"))?;

    println!("========================================");
    println!("匹配插件已生成（Rust）：");
    println!("  HTTP 地址: {}", built.server_url);
    println!("  WS   地址: {}", built.websocket_url);
    println!("  解压目录 : {}", out_dir.display());
    println!("  压缩包   : {}", zip_path.display());
    println!("========================================");
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--print-sha256" || a == "--sha256") {
        let info = compute_self_integrity();
        println!("{}  {}", info.sha256, info.exe_name);
        return;
    }
    if args.iter().any(|a| a == "--build-plugin") {
        if let Err(e) = run_build_plugin(&args) {
            eprintln!("生成匹配插件失败: {e}");
            std::process::exit(1);
        }
        return;
    }

    let srv = match create_server(ServerOverrides::default()).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("服务启动失败: {e}");
            std::process::exit(1);
        }
    };

    let address = &srv.public_host.address;
    let iface = srv.public_host.iface.as_deref().unwrap_or("");
    let addr_label = match srv.public_host.kind.as_str() {
        "override" => format!("访问地址（PUBLIC_HOST 指定）: {address}"),
        "ethernet" => format!("访问地址（网口 {iface}）: {address}"),
        "wlan" | "other" => format!("访问地址（未找到有线网口，使用 {iface}）: {address}"),
        _ => format!("访问地址（未找到可用网卡，使用本机回环）: {address}"),
    };

    println!("========================================");
    println!("浙江经济职业技术学院 · 经院杯 CTF 监考服务端已启动 (Rust v{})", srv.server_integrity.version);
    println!("{addr_label}");
    println!("HTTP 接口: http://{address}:{}", srv.http_port);
    println!("WS   信令: ws://{address}:{}", srv.ws_port);
    println!("管理后台 : http://{address}:{}/admin/", srv.http_port);
    println!("本机后台 : http://127.0.0.1:{}/admin/", srv.http_port);
    println!("服务端 SHA-256: {}", srv.server_integrity.sha256);
    println!(
        "自动校验和: 已自动加载 {} 个 SHA256SUMS 客户端基准（未配置时将按平台自动学习基准并检测篡改）",
        srv.auto_loaded_checksums
    );
    println!(
        "插件 config.js 应配置: serverUrl:\"http://{address}:{}\", websocketUrl:\"ws://{address}:{}\"",
        srv.http_port, srv.ws_port
    );
    println!("提示: 可通过环境变量 PUBLIC_HOST=<IP> 覆盖默认访问地址");
    match srv.config.password_source {
        PasswordSource::Generated => {
            println!("首次生成管理密码: {}", srv.config.admin_password);
            println!("密码已保存至: {}", srv.config.admin_file.display());
        }
        PasswordSource::File => {
            println!("管理密码已从文件加载: {}", srv.config.admin_file.display());
        }
        PasswordSource::Env => {
            println!("管理密码已通过环境变量 ADMIN_PASSWORD 设置");
        }
    }
    println!("========================================");

    let _ = tokio::signal::ctrl_c().await;
    println!("\n正在关闭监考服务端...");
    srv.close().await;
}
