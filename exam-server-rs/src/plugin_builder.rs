use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub struct BuiltPlugin {
    pub files: BTreeMap<String, Vec<u8>>,
    pub server_url: String,
    pub websocket_url: String,
}

fn collect_files(
    root: &Path,
    current: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let entries = fs::read_dir(current)
        .map_err(|err| format!("读取插件模板目录失败 ({}): {err}", current.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| err.to_string())?;
        let entry_path = entry.path();
        if entry_path.is_dir() {
            collect_files(root, &entry_path, files)?;
        } else if entry_path.is_file() {
            let relative_path = entry_path
                .strip_prefix(root)
                .map_err(|err| err.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&entry_path)
                .map_err(|err| format!("读取模板文件失败 ({}): {err}", entry_path.display()))?;
            files.insert(relative_path, bytes);
        }
    }
    Ok(())
}

fn format_plugin_endpoints(host: &str, http_port: u16, ws_port: u16) -> Result<(String, String), String> {
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return Err("服务端地址 host 不能为空".to_string());
    }
    let formatted_host = if trimmed_host.contains(':') && !trimmed_host.starts_with('[') {
        format!("[{trimmed_host}]")
    } else {
        trimmed_host.to_string()
    };
    let websocket_url = if ws_port > 0 {
        format!("ws://{formatted_host}:{ws_port}")
    } else {
        format!("ws://{formatted_host}:{http_port}/ws")
    };
    Ok((format!("http://{formatted_host}:{http_port}"), websocket_url))
}

fn patch_manifest_permissions(
    files: &mut BTreeMap<String, Vec<u8>>,
    server_url: &str,
) -> Result<(), String> {
    let Some(manifest_bytes) = files.get("manifest.json").cloned() else {
        return Err("插件模板缺少 manifest.json".to_string());
    };
    let manifest_raw = String::from_utf8(manifest_bytes)
        .map_err(|_| "manifest.json 不是有效的 UTF-8".to_string())?;
    let mut manifest: Value = serde_json::from_str(&manifest_raw)
        .map_err(|err| format!("manifest.json 解析失败: {err}"))?;
    if let Some(manifest_map) = manifest.as_object_mut() {
        manifest_map.insert(
            "host_permissions".to_string(),
            Value::Array(vec![Value::String(format!("{server_url}/*"))]),
        );
    }
    let manifest_out =
        serde_json::to_string_pretty(&manifest).map_err(|err| err.to_string())? + "\n";
    files.insert("manifest.json".to_string(), manifest_out.into_bytes());
    Ok(())
}

fn patch_plugin_scripts(files: &mut BTreeMap<String, Vec<u8>>) {
    if let Some(core_text) = files
        .get("src/shared/core.js")
        .and_then(|bytes| String::from_utf8(bytes.clone()).ok())
    {
        let patched_core = core_text.replace(
            r#"if("https:"===s.protocol||["localhost","[::1]"].includes(s.hostname))"#,
            r#"if(["https:","http:"].includes(s.protocol))"#,
        );
        files.insert("src/shared/core.js".to_string(), patched_core.into_bytes());
    }

    if let Some(content_text) = files
        .get("src/content/index.js")
        .and_then(|bytes| String::from_utf8(bytes.clone()).ok())
    {
        let old_return = r#"return{username:t?"":n?M(e):(e=O(L,e=>e.closest(U)?e.getAttribute("data-account-name")||e.textContent.replace(/\s+/g," "):"")).size?M(e):M(O(N,e=>e.getAttribute("title")?.trim()||[...e.parentElement?.childNodes||[]].filter(e=>e.nodeType===Node.TEXT_NODE).map(e=>e.textContent).join(" ").replace(/\s+/g," "))),signedOut:t}"#;
        let new_return = r#"let __u=t?"":n?M(e):(e=O(L,e=>e.closest(U)?e.getAttribute("data-account-name")||e.textContent.replace(/\s+/g," "):"")).size?M(e):M(O(N,e=>e.getAttribute("title")?.trim()||[...e.parentElement?.childNodes||[]].filter(e=>e.nodeType===Node.TEXT_NODE).map(e=>e.textContent).join(" ").replace(/\s+/g," ")));if(t)__gzUser="";else if(!__u&&__gzUser)__u=__gzUser;return{username:__u,signedOut:t}"#;
        let patched_content = content_text
            .replacen(
                "function H(){",
                r#"let __gzUser="",__gzAt=0,__gzBusy=!1;function H(){"#,
                1,
            )
            .replacen(old_return, new_return, 1)
            .replacen(
                "var{username:e,signedOut:t}=H();",
                r#"var{username:e,signedOut:t}=H();if(!t&&!e&&!__gzBusy&&3e3<Date.now()-__gzAt){__gzBusy=!0,__gzAt=Date.now();fetch("/api/account/profile",{credentials:"include"}).then(r=>r.ok?r.json():null).then(j=>{var u=z(j?.userName??j?.username??j?.name??"");u&&u!==__gzUser&&(__gzUser=u,I())}).catch(()=>{}).finally(()=>{__gzBusy=!1})}"#,
                1,
            );
        files.insert("src/content/index.js".to_string(), patched_content.into_bytes());
    }
}

pub fn build_plugin_files(
    template_dir: &Path,
    host: &str,
    http_port: u16,
    ws_port: u16,
    enrollment_token: &str,
) -> Result<BuiltPlugin, String> {
    if !template_dir.exists() {
        return Err(format!("插件模板目录不存在：{}", template_dir.display()));
    }
    let (server_url, websocket_url) = format_plugin_endpoints(host, http_port, ws_port)?;
    let mut files = BTreeMap::new();
    collect_files(template_dir, template_dir, &mut files)?;

    let config_content = format!(
        "var e=Object.freeze({{serverUrl:{},websocketUrl:{},enrollmentToken:{}}});export{{e as DEPLOYMENT}};\n",
        serde_json::to_string(&server_url).unwrap(),
        serde_json::to_string(&websocket_url).unwrap(),
        serde_json::to_string(enrollment_token).unwrap(),
    );
    files.insert("config.js".to_string(), config_content.into_bytes());
    patch_manifest_permissions(&mut files, &server_url)?;
    patch_plugin_scripts(&mut files);

    Ok(BuiltPlugin {
        files,
        server_url,
        websocket_url,
    })
}

pub fn write_plugin_dir(files: &BTreeMap<String, Vec<u8>>, out_dir: &Path) -> Result<(), String> {
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|err| format!("清理输出目录失败: {err}"))?;
    }
    for (relative_path, bytes) in files {
        let dest_path = out_dir.join(relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent_dir) = dest_path.parent() {
            fs::create_dir_all(parent_dir).map_err(|err| format!("创建目录失败: {err}"))?;
        }
        fs::write(&dest_path, bytes).map_err(|err| format!("写入文件失败: {err}"))?;
    }
    Ok(())
}

pub fn plugin_zip_buffer(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    let mut zip_cursor = Cursor::new(Vec::new());
    {
        let mut zip_writer = ZipWriter::new(&mut zip_cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (relative_path, bytes) in files {
            zip_writer
                .start_file(relative_path, options)
                .map_err(|err| format!("创建 zip 条目失败 ({relative_path}): {err}"))?;
            zip_writer
                .write_all(bytes)
                .map_err(|err| format!("写入 zip 内容失败 ({relative_path}): {err}"))?;
        }
        zip_writer
            .finish()
            .map_err(|err| format!("完成 zip 失败: {err}"))?;
    }
    Ok(zip_cursor.into_inner())
}
