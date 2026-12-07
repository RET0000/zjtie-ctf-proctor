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
        .map_err(|e| format!("读取插件模板目录失败 ({}): {e}", current.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let full = entry.path();
        if full.is_dir() {
            collect_files(root, &full, files)?;
        } else if full.is_file() {
            let rel = full
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&full)
                .map_err(|e| format!("读取模板文件失败 ({}): {e}", full.display()))?;
            files.insert(rel, bytes);
        }
    }
    Ok(())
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

    let raw_host = host.trim();
    if raw_host.is_empty() {
        return Err("服务端地址 host 不能为空".to_string());
    }
    let formatted_host = if raw_host.contains(':') && !raw_host.starts_with('[') {
        format!("[{raw_host}]")
    } else {
        raw_host.to_string()
    };

    let server_url = format!("http://{formatted_host}:{http_port}");
    let websocket_url = format!("ws://{formatted_host}:{ws_port}");

    let mut files = BTreeMap::new();
    collect_files(template_dir, template_dir, &mut files)?;

    if !files.contains_key("manifest.json") {
        return Err("插件模板缺少 manifest.json".to_string());
    }

    let config_content = format!(
        "var e=Object.freeze({{serverUrl:{},websocketUrl:{},enrollmentToken:{}}});export{{e as DEPLOYMENT}};\n",
        serde_json::to_string(&server_url).unwrap(),
        serde_json::to_string(&websocket_url).unwrap(),
        serde_json::to_string(enrollment_token).unwrap(),
    );
    files.insert("config.js".to_string(), config_content.into_bytes());

    let manifest_raw = String::from_utf8(files.get("manifest.json").unwrap().clone())
        .map_err(|_| "manifest.json 不是有效的 UTF-8".to_string())?;
    let mut manifest: Value =
        serde_json::from_str(&manifest_raw).map_err(|e| format!("manifest.json 解析失败: {e}"))?;
    if let Some(obj) = manifest.as_object_mut() {
        obj.insert(
            "host_permissions".to_string(),
            Value::Array(vec![Value::String(format!("{server_url}/*"))]),
        );
    }
    let manifest_out =
        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    files.insert("manifest.json".to_string(), manifest_out.into_bytes());

    if let Some(core_bytes) = files.get("src/shared/core.js").cloned() {
        if let Ok(core_text) = String::from_utf8(core_bytes) {
            let patched = core_text.replace(
                r#"if("https:"===s.protocol||["localhost","[::1]"].includes(s.hostname))"#,
                r#"if(["https:","http:"].includes(s.protocol))"#,
            );
            files.insert("src/shared/core.js".to_string(), patched.into_bytes());
        }
    }

    if let Some(content_bytes) = files.get("src/content/index.js").cloned() {
        if let Ok(content_text) = String::from_utf8(content_bytes) {
            let old_return = r#"return{username:t?"":n?M(e):(e=O(L,e=>e.closest(U)?e.getAttribute("data-account-name")||e.textContent.replace(/\s+/g," "):"")).size?M(e):M(O(N,e=>e.getAttribute("title")?.trim()||[...e.parentElement?.childNodes||[]].filter(e=>e.nodeType===Node.TEXT_NODE).map(e=>e.textContent).join(" ").replace(/\s+/g," "))),signedOut:t}"#;
            let new_return = r#"let __u=t?"":n?M(e):(e=O(L,e=>e.closest(U)?e.getAttribute("data-account-name")||e.textContent.replace(/\s+/g," "):"")).size?M(e):M(O(N,e=>e.getAttribute("title")?.trim()||[...e.parentElement?.childNodes||[]].filter(e=>e.nodeType===Node.TEXT_NODE).map(e=>e.textContent).join(" ").replace(/\s+/g," ")));if(t)__gzUser="";else if(!__u&&__gzUser)__u=__gzUser;return{username:__u,signedOut:t}"#;
            let patched = content_text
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
            files.insert("src/content/index.js".to_string(), patched.into_bytes());
        }
    }

    Ok(BuiltPlugin {
        files,
        server_url,
        websocket_url,
    })
}

pub fn write_plugin_dir(files: &BTreeMap<String, Vec<u8>>, out_dir: &Path) -> Result<(), String> {
    if out_dir.exists() {
        fs::remove_dir_all(out_dir).map_err(|e| format!("清理输出目录失败: {e}"))?;
    }
    for (rel, bytes) in files {
        let dest = out_dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        fs::write(&dest, bytes).map_err(|e| format!("写入文件失败: {e}"))?;
    }
    Ok(())
}

pub fn plugin_zip_buffer(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut buf);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (rel, bytes) in files {
            zip.start_file(rel, options)
                .map_err(|e| format!("创建 zip 条目失败 ({rel}): {e}"))?;
            zip.write_all(bytes)
                .map_err(|e| format!("写入 zip 内容失败 ({rel}): {e}"))?;
        }
        zip.finish().map_err(|e| format!("完成 zip 失败: {e}"))?;
    }
    Ok(buf.into_inner())
}
