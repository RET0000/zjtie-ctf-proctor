fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=assets/icon.ico");
        if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows" {
            let icon_path = std::path::Path::new("assets/icon.ico");
            if icon_path.exists() {
                let mut res = winresource::WindowsResource::new();
                res.set_icon(icon_path.to_str().unwrap());
                res.set("ProductName", "浙江经济职业技术学院-经院杯监考客户端");
                res.set("FileDescription", "浙江经济职业技术学院 · 经院杯实时监考客户端 (Rust)");
                res.set("CompanyName", "浙江经济职业技术学院");
                res.compile().expect("failed to compile Windows application resources");
            }
        }
    }
}
