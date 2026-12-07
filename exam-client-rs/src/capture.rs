use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{ImageBuffer, Rgb};
use serde::Serialize;
use std::io::Cursor;

const MAX_PIXELS: f64 = 2_073_600.0; // 1920 * 1080
const MAX_SCREENSHOT_BYTES: usize = 4 * 1024 * 1024;

pub struct CapturedScreen {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisplayRect {
    pub index: usize,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(rename = "isPrimary")]
    pub is_primary: bool,
    pub label: String,
}

#[cfg(windows)]
pub fn list_display_rects() -> Vec<DisplayRect> {
    use windows_sys::Win32::Foundation::{BOOL, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
    };

    unsafe extern "system" fn callback(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let list = unsafe { &mut *(data as *mut Vec<DisplayRect>) };
        let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
            let x = info.rcMonitor.left;
            let y = info.rcMonitor.top;
            let width = (info.rcMonitor.right - info.rcMonitor.left).max(0) as u32;
            let height = (info.rcMonitor.bottom - info.rcMonitor.top).max(0) as u32;
            let is_primary = (info.dwFlags & 1) != 0;
            if width > 0 && height > 0 {
                list.push(DisplayRect {
                    index: 0,
                    x,
                    y,
                    width,
                    height,
                    is_primary,
                    label: String::new(),
                });
            }
        }
        1
    }

    let mut list: Vec<DisplayRect> = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(callback),
            (&mut list as *mut Vec<DisplayRect>) as LPARAM,
        );
    }
    // Primary monitor first, then left-to-right
    list.sort_by(|a, b| b.is_primary.cmp(&a.is_primary).then(a.x.cmp(&b.x)));
    for (i, d) in list.iter_mut().enumerate() {
        d.index = i;
        d.label = format!(
            "屏幕 {}{} {}×{}",
            i + 1,
            if d.is_primary { " (主)" } else { "" },
            d.width,
            d.height
        );
    }
    list
}

#[cfg(target_os = "macos")]
pub fn list_display_rects() -> Vec<DisplayRect> {
    let mut list: Vec<DisplayRect> = Vec::new();
    if let Ok(out) = std::process::Command::new("system_profiler")
        .args(["SPDisplaysDataType", "-json"])
        .output()
    {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            if let Some(gpus) = val.get("SPDisplaysDataType").and_then(|v| v.as_array()) {
                for gpu in gpus {
                    if let Some(ndrv) = gpu.get("spdisplays_ndrvs").and_then(|v| v.as_array()) {
                        for disp in ndrv {
                            let res_str = disp
                                .get("_spdisplays_resolution")
                                .or_else(|| disp.get("spdisplays_resolution"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let (w, h) = parse_macos_resolution(res_str).unwrap_or((1920, 1080));
                            let is_primary = disp
                                .get("spdisplays_main")
                                .and_then(|v| v.as_str())
                                .map(|s| s == "spdisplays_yes")
                                .unwrap_or(list.is_empty());
                            list.push(DisplayRect {
                                index: 0,
                                x: 0,
                                y: 0,
                                width: w,
                                height: h,
                                is_primary,
                                label: String::new(),
                            });
                        }
                    }
                }
            }
        }
    }
    if list.is_empty() {
        list.push(DisplayRect {
            index: 0,
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            is_primary: true,
            label: "屏幕 1 (主)".to_string(),
        });
    } else {
        list.sort_by(|a, b| b.is_primary.cmp(&a.is_primary));
        for (i, d) in list.iter_mut().enumerate() {
            d.index = i;
            d.label = format!(
                "屏幕 {}{} {}×{}",
                i + 1,
                if d.is_primary { " (主)" } else { "" },
                d.width,
                d.height
            );
        }
    }
    list
}

#[cfg(target_os = "macos")]
fn parse_macos_resolution(s: &str) -> Option<(u32, u32)> {
    // Examples: "2560 x 1600 Retina", "1920 x 1080 @ 60.00Hz"
    let mut nums = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Ok(n) = cur.parse::<u32>() {
                nums.push(n);
            }
            cur.clear();
            if nums.len() >= 2 {
                break;
            }
        }
    }
    if !cur.is_empty() && nums.len() < 2 {
        if let Ok(n) = cur.parse::<u32>() {
            nums.push(n);
        }
    }
    if nums.len() >= 2 && nums[0] > 0 && nums[1] > 0 {
        Some((nums[0], nums[1]))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn list_display_rects() -> Vec<DisplayRect> {
    let mut list: Vec<DisplayRect> = Vec::new();
    if let Ok(out) = std::process::Command::new("xrandr")
        .arg("--query")
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if !line.contains(" connected") {
                continue;
            }
            let is_primary = line.contains(" primary ");
            for tok in line.split_whitespace() {
                if let Some((wh, xy)) = tok.split_once('+') {
                    if let (Some((w_s, h_s)), Some((x_s, y_s))) =
                        (wh.split_once('x'), xy.split_once('+'))
                    {
                        if let (Ok(w), Ok(h), Ok(x), Ok(y)) = (
                            w_s.parse::<u32>(),
                            h_s.parse::<u32>(),
                            x_s.parse::<i32>(),
                            y_s.parse::<i32>(),
                        ) {
                            if w > 0 && h > 0 {
                                list.push(DisplayRect {
                                    index: 0,
                                    x,
                                    y,
                                    width: w,
                                    height: h,
                                    is_primary,
                                    label: String::new(),
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if list.is_empty() {
        list.push(DisplayRect {
            index: 0,
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            is_primary: true,
            label: "屏幕 1 (主)".to_string(),
        });
    } else {
        list.sort_by(|a, b| b.is_primary.cmp(&a.is_primary).then(a.x.cmp(&b.x)));
        for (i, d) in list.iter_mut().enumerate() {
            d.index = i;
            d.label = format!(
                "屏幕 {}{} {}×{}",
                i + 1,
                if d.is_primary { " (主)" } else { "" },
                d.width,
                d.height
            );
        }
    }
    list
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn list_display_rects() -> Vec<DisplayRect> {
    Vec::new()
}

#[cfg(windows)]
fn capture_region_rgb(vx: i32, vy: i32, vw: i32, vh: i32) -> Result<CapturedScreen, String> {
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
        DIB_RGB_COLORS, SRCCOPY,
    };

    if vw <= 0 || vh <= 0 {
        return Err("无法获取屏幕分辨率".to_string());
    }

    unsafe {
        let hdc_screen = GetDC(std::ptr::null_mut());
        if hdc_screen.is_null() {
            return Err("GetDC 失败".to_string());
        }

        let hdc_mem = CreateCompatibleDC(hdc_screen);
        if hdc_mem.is_null() {
            ReleaseDC(std::ptr::null_mut(), hdc_screen);
            return Err("CreateCompatibleDC 失败".to_string());
        }

        let hbm = CreateCompatibleBitmap(hdc_screen, vw, vh);
        if hbm.is_null() {
            DeleteDC(hdc_mem);
            ReleaseDC(std::ptr::null_mut(), hdc_screen);
            return Err("CreateCompatibleBitmap 失败".to_string());
        }

        let old_obj = SelectObject(hdc_mem, hbm as _);
        let ok = BitBlt(
            hdc_mem,
            0,
            0,
            vw,
            vh,
            hdc_screen,
            vx,
            vy,
            SRCCOPY | CAPTUREBLT,
        );

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = vw;
        bmi.bmiHeader.biHeight = -vh; // top-down DIB
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        let pixel_count = (vw as usize) * (vh as usize);
        let mut bgra = vec![0u8; pixel_count * 4];
        let scanlines = if ok != 0 {
            GetDIBits(
                hdc_mem,
                hbm,
                0,
                vh as u32,
                bgra.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        SelectObject(hdc_mem, old_obj);
        DeleteObject(hbm as _);
        DeleteDC(hdc_mem);
        ReleaseDC(std::ptr::null_mut(), hdc_screen);

        if ok == 0 || scanlines == 0 {
            return Err("屏幕 BitBlt/GetDIBits 采集失败".to_string());
        }

        let mut rgb = Vec::with_capacity(pixel_count * 3);
        for chunk in bgra.chunks_exact(4) {
            rgb.push(chunk[2]); // R
            rgb.push(chunk[1]); // G
            rgb.push(chunk[0]); // B
        }

        Ok(CapturedScreen {
            width: vw as u32,
            height: vh as u32,
            rgb,
        })
    }
}

#[cfg(windows)]
pub fn capture_display_rgb(display_index: Option<usize>) -> Result<CapturedScreen, String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    if let Some(idx) = display_index {
        let displays = list_display_rects();
        if let Some(d) = displays.get(idx) {
            return capture_region_rgb(d.x, d.y, d.width as i32, d.height as i32);
        }
    }

    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        capture_region_rgb(vx, vy, vw, vh)
    }
}

#[cfg(target_os = "macos")]
pub fn capture_display_rgb(display_index: Option<usize>) -> Result<CapturedScreen, String> {
    let tmp = std::env::temp_dir().join(format!(
        "zjtie_cap_{}_{}.jpg",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut cmd = std::process::Command::new("screencapture");
    cmd.args(["-x", "-t", "jpg"]);
    if let Some(idx) = display_index {
        cmd.args(["-D", &(idx + 1).to_string()]);
    }
    cmd.arg(&tmp);
    let status = cmd
        .status()
        .map_err(|e| format!("调用 macOS screencapture 失败：{e}"))?;
    if !status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err("macOS 屏幕录制权限未授权或采集失败（请在系统设置→隐私与安全性→录屏中允许本应用）".to_string());
    }
    let bytes = std::fs::read(&tmp).map_err(|e| format!("读取截屏临时文件失败：{e}"))?;
    let _ = std::fs::remove_file(&tmp);

    let img = image::load_from_memory(&bytes)
        .map_err(|e| format!("解码 macOS 截屏失败：{e}"))?
        .into_rgb8();
    let (width, height) = img.dimensions();
    Ok(CapturedScreen {
        width,
        height,
        rgb: img.into_raw(),
    })
}

#[cfg(target_os = "linux")]
pub fn capture_display_rgb(display_index: Option<usize>) -> Result<CapturedScreen, String> {
    let tmp = std::env::temp_dir().join(format!(
        "zjtie_cap_{}_{}.png",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let tmp_str = tmp.to_string_lossy().to_string();

    // Try Wayland `grim`, then X11 `scrot`, ImageMagick `import`, or `gnome-screenshot`
    let candidates: &[(&str, &[&str])] = &[
        ("grim", &[&tmp_str]),
        ("scrot", &["-o", &tmp_str]),
        ("import", &["-window", "root", &tmp_str]),
        ("gnome-screenshot", &["-f", &tmp_str]),
    ];
    let mut captured = false;
    for &(bin, args) in candidates {
        if let Ok(st) = std::process::Command::new(bin).args(args).status() {
            if st.success() && tmp.exists() {
                captured = true;
                break;
            }
        }
    }
    if !captured {
        let _ = std::fs::remove_file(&tmp);
        return Err("Linux 屏幕采集失败（请安装 grim / scrot / imagemagick 之一）".to_string());
    }

    let bytes = std::fs::read(&tmp).map_err(|e| format!("读取截屏临时文件失败：{e}"))?;
    let _ = std::fs::remove_file(&tmp);

    let mut img = image::load_from_memory(&bytes)
        .map_err(|e| format!("解码 Linux 截屏失败：{e}"))?
        .into_rgb8();

    if let Some(idx) = display_index {
        let displays = list_display_rects();
        if let Some(d) = displays.get(idx) {
            let (iw, ih) = img.dimensions();
            let x = d.x.max(0) as u32;
            let y = d.y.max(0) as u32;
            if x < iw && y < ih {
                let cw = d.width.min(iw - x).max(1);
                let ch = d.height.min(ih - y).max(1);
                img = image::imageops::crop_imm(&img, x, y, cw, ch).to_image();
            }
        }
    }

    let (width, height) = img.dimensions();
    Ok(CapturedScreen {
        width,
        height,
        rgb: img.into_raw(),
    })
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn capture_display_rgb(_display_index: Option<usize>) -> Result<CapturedScreen, String> {
    Err("仅支持 Windows、macOS 与 Linux 屏幕采集".to_string())
}

pub fn capture_full_screen_rgb() -> Result<CapturedScreen, String> {
    capture_display_rgb(None)
}

pub fn encode_jpeg_scaled(
    screen: &CapturedScreen,
    max_pixels: f64,
    quality: u8,
) -> Result<Vec<u8>, String> {
    let img = ImageBuffer::<Rgb<u8>, Vec<u8>>::from_raw(
        screen.width,
        screen.height,
        screen.rgb.clone(),
    )
    .ok_or_else(|| "构造图像缓冲区失败".to_string())?;

    let total_px = (screen.width as f64) * (screen.height as f64);
    let final_img = if total_px > max_pixels && total_px > 0.0 {
        let scale = (max_pixels / total_px).sqrt();
        let tw = ((screen.width as f64) * scale).round().max(1.0) as u32;
        let th = ((screen.height as f64) * scale).round().max(1.0) as u32;
        image::imageops::resize(&img, tw, th, FilterType::Triangle)
    } else {
        img
    };

    let mut out = Cursor::new(Vec::new());
    let mut encoder = JpegEncoder::new_with_quality(&mut out, quality);
    encoder
        .encode_image(&final_img)
        .map_err(|e| format!("JPEG 编码失败: {e}"))?;
    let bytes = out.into_inner();
    if bytes.is_empty() || bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err("截图大小超出限制".to_string());
    }
    Ok(bytes)
}

pub fn capture_screenshot_jpeg() -> Result<(Vec<u8>, u32, u32), String> {
    let screen = capture_full_screen_rgb()?;
    let w = screen.width;
    let h = screen.height;
    let jpeg = encode_jpeg_scaled(&screen, MAX_PIXELS, 72)?;
    Ok((jpeg, w, h))
}

pub fn capture_live_frame_jpeg(display_index: Option<usize>) -> Result<Vec<u8>, String> {
    let screen = capture_display_rgb(display_index)?;
    // ~1280x720 = 921,600 px at quality 58 for smooth low-bandwidth live stream
    encode_jpeg_scaled(&screen, 921_600.0, 58)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_jpeg_scaled_valid_jpeg() {
        let screen = CapturedScreen {
            width: 320,
            height: 180,
            rgb: vec![120u8; 320 * 180 * 3],
        };
        let jpeg = encode_jpeg_scaled(&screen, MAX_PIXELS, 72).unwrap();
        assert!(jpeg.len() > 100);
        assert_eq!(&jpeg[0..2], &[0xff, 0xd8]);
    }
}
