use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{ImageBuffer, Rgb};
use serde::Serialize;
use std::io::Cursor;
use std::time::Duration;

const SCREENSHOT_MAX_PIXELS: f64 = 3_686_400.0; // 2560 * 1440
const SCREENSHOT_JPEG_QUALITY: u8 = 82;
const MAX_SCREENSHOT_BYTES: usize = 4 * 1024 * 1024;
#[cfg(windows)]
const MAX_CAPTURE_DIM: i32 = 16_384;
pub const THUMB_WIDTH: u32 = 32;
pub const THUMB_HEIGHT: u32 = 18;
pub const THUMB_PIXELS: usize = (THUMB_WIDTH * THUMB_HEIGHT) as usize;
pub const STATIC_DIFF_MAD_THRESHOLD: f32 = 2.0;
pub const DEDUP_KEEPALIVE_SECS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveQualityPreset {
    Sd,
    Hd,
    Uhd,
}

impl LiveQualityPreset {
    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "sd" | "720p" => Self::Sd,
            "uhd" | "original" | "2k" => Self::Uhd,
            _ => Self::Hd,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sd => "sd",
            Self::Hd => "hd",
            Self::Uhd => "uhd",
        }
    }

    pub fn max_pixels(self) -> f64 {
        match self {
            Self::Sd => 921_600.0,    // 1280 * 720
            Self::Hd => 2_073_600.0,  // 1920 * 1080
            Self::Uhd => 3_686_400.0, // 2560 * 1440 (1080p/2K native)
        }
    }

    pub fn jpeg_quality(self) -> u8 {
        match self {
            Self::Sd => 66,
            Self::Hd => 78,
            Self::Uhd => 86,
        }
    }

    pub fn min_interval_ms(self) -> u64 {
        match self {
            Self::Sd => 350,
            Self::Hd => 400,
            Self::Uhd => 500,
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(target_os = "macos")]
fn cleanup_stale_macos_capture_temps() {
    let prefix = format!("zjtie_cap_{}_", std::process::id());
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(name_str) = name.to_str()
                && name_str.starts_with(&prefix)
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

pub enum PeriodicCaptureOutcome {
    Changed {
        jpeg: Vec<u8>,
        thumb: Box<[u8; THUMB_PIXELS]>,
    },
    SkippedStatic,
}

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

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn finalize_display_rects(displays: &mut [DisplayRect], sort_by_x: bool) {
    if sort_by_x {
        displays.sort_by(|left, right| right.is_primary.cmp(&left.is_primary).then(left.x.cmp(&right.x)));
    } else {
        displays.sort_by(|left, right| right.is_primary.cmp(&left.is_primary));
    }
    for (display_index, display) in displays.iter_mut().enumerate() {
        display.index = display_index;
        display.label = format!(
            "屏幕 {}{} {}×{}",
            display_index + 1,
            if display.is_primary { " (主)" } else { "" },
            display.width,
            display.height
        );
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn default_primary_display_rect() -> DisplayRect {
    DisplayRect {
        index: 0,
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        is_primary: true,
        label: "屏幕 1 (主)".to_string(),
    }
}

#[cfg(windows)]
unsafe extern "system" fn enumerate_monitor_callback(
    monitor_handle: windows_sys::Win32::Graphics::Gdi::HMONITOR,
    _hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    _rect: *mut windows_sys::Win32::Foundation::RECT,
    user_data: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITORINFO};

    let displays = unsafe { &mut *(user_data as *mut Vec<DisplayRect>) };
    let mut monitor_info: MONITORINFO = unsafe { std::mem::zeroed() };
    monitor_info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    if unsafe { GetMonitorInfoW(monitor_handle, &mut monitor_info) } != 0 {
        let width = (monitor_info.rcMonitor.right - monitor_info.rcMonitor.left).max(0) as u32;
        let height = (monitor_info.rcMonitor.bottom - monitor_info.rcMonitor.top).max(0) as u32;
        if width > 0 && height > 0 {
            displays.push(DisplayRect {
                index: 0,
                x: monitor_info.rcMonitor.left,
                y: monitor_info.rcMonitor.top,
                width,
                height,
                is_primary: (monitor_info.dwFlags & 1) != 0,
                label: String::new(),
            });
        }
    }
    1
}

#[cfg(windows)]
pub fn list_display_rects() -> Vec<DisplayRect> {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::Graphics::Gdi::EnumDisplayMonitors;

    let mut displays: Vec<DisplayRect> = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(enumerate_monitor_callback),
            (&mut displays as *mut Vec<DisplayRect>) as LPARAM,
        );
    }
    finalize_display_rects(&mut displays, true);
    displays
}

#[cfg(target_os = "macos")]
fn parse_macos_displays_json(stdout: &[u8]) -> Vec<DisplayRect> {
    let mut displays = Vec::new();
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(stdout) else {
        return displays;
    };
    let Some(gpus) = parsed.get("SPDisplaysDataType").and_then(|val| val.as_array()) else {
        return displays;
    };
    for gpu in gpus {
        let Some(monitors) = gpu.get("spdisplays_ndrvs").and_then(|val| val.as_array()) else {
            continue;
        };
        for monitor in monitors {
            let resolution_text = monitor
                .get("_spdisplays_resolution")
                .or_else(|| monitor.get("spdisplays_resolution"))
                .and_then(|val| val.as_str())
                .unwrap_or("");
            let (width, height) = parse_macos_resolution(resolution_text).unwrap_or((1920, 1080));
            let is_primary = monitor
                .get("spdisplays_main")
                .and_then(|val| val.as_str())
                .map(|flag| flag == "spdisplays_yes")
                .unwrap_or(displays.is_empty());
            displays.push(DisplayRect {
                index: 0, x: 0, y: 0, width, height, is_primary, label: String::new(),
            });
        }
    }
    displays
}

#[cfg(target_os = "macos")]
pub fn list_display_rects() -> Vec<DisplayRect> {
    let mut displays = std::process::Command::new("system_profiler")
        .args(["SPDisplaysDataType", "-json"])
        .output()
        .map(|output| parse_macos_displays_json(&output.stdout))
        .unwrap_or_default();
    if displays.is_empty() {
        displays.push(default_primary_display_rect());
    } else {
        finalize_display_rects(&mut displays, false);
    }
    displays
}

#[cfg(target_os = "macos")]
fn parse_macos_resolution(raw_resolution: &str) -> Option<(u32, u32)> {
    let mut dimensions = Vec::new();
    let mut current_digits = String::new();
    for ch in raw_resolution.chars() {
        if ch.is_ascii_digit() {
            current_digits.push(ch);
        } else if !current_digits.is_empty() {
            if let Ok(value) = current_digits.parse::<u32>() {
                dimensions.push(value);
            }
            current_digits.clear();
            if dimensions.len() >= 2 {
                break;
            }
        }
    }
    if !current_digits.is_empty() && dimensions.len() < 2 {
        if let Ok(value) = current_digits.parse::<u32>() {
            dimensions.push(value);
        }
    }
    if dimensions.len() >= 2 && dimensions[0] > 0 && dimensions[1] > 0 {
        Some((dimensions[0], dimensions[1]))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn parse_xrandr_geometry_line(line: &str) -> Option<DisplayRect> {
    if !line.contains(" connected") {
        return None;
    }
    let is_primary = line.contains(" primary ");
    for token in line.split_whitespace() {
        let Some((size_part, offset_part)) = token.split_once('+') else { continue };
        let (Some((width_str, height_str)), Some((x_str, y_str))) =
            (size_part.split_once('x'), offset_part.split_once('+'))
        else {
            continue;
        };
        if let (Ok(width), Ok(height), Ok(x), Ok(y)) = (
            width_str.parse::<u32>(),
            height_str.parse::<u32>(),
            x_str.parse::<i32>(),
            y_str.parse::<i32>(),
        ) {
            if width > 0 && height > 0 {
                return Some(DisplayRect {
                    index: 0, x, y, width, height, is_primary, label: String::new(),
                });
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn list_display_rects() -> Vec<DisplayRect> {
    let mut displays = std::process::Command::new("xrandr")
        .arg("--query")
        .output()
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter_map(parse_xrandr_geometry_line)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if displays.is_empty() {
        displays.push(default_primary_display_rect());
    } else {
        finalize_display_rects(&mut displays, true);
    }
    displays
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn list_display_rects() -> Vec<DisplayRect> {
    Vec::new()
}

#[cfg(windows)]
fn build_top_down_bitmap_info(region_width: i32, region_height: i32) -> windows_sys::Win32::Graphics::Gdi::BITMAPINFO {
    use windows_sys::Win32::Graphics::Gdi::{BITMAPINFO, BITMAPINFOHEADER, BI_RGB};

    let mut bitmap_info: BITMAPINFO = unsafe { std::mem::zeroed() };
    bitmap_info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bitmap_info.bmiHeader.biWidth = region_width;
    bitmap_info.bmiHeader.biHeight = -region_height;
    bitmap_info.bmiHeader.biPlanes = 1;
    bitmap_info.bmiHeader.biBitCount = 32;
    bitmap_info.bmiHeader.biCompression = BI_RGB;
    bitmap_info
}

#[cfg(windows)]
fn convert_bgra_to_rgb(bgra_pixels: &[u8]) -> Vec<u8> {
    let mut rgb_pixels = Vec::with_capacity((bgra_pixels.len() / 4) * 3);
    for pixel in bgra_pixels.chunks_exact(4) {
        rgb_pixels.push(pixel[2]);
        rgb_pixels.push(pixel[1]);
        rgb_pixels.push(pixel[0]);
    }
    rgb_pixels
}

#[cfg(windows)]
struct ScreenDcGuard(windows_sys::Win32::Graphics::Gdi::HDC);

#[cfg(windows)]
impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Graphics::Gdi::ReleaseDC(std::ptr::null_mut(), self.0) };
        }
    }
}

#[cfg(windows)]
struct CompatibleDcGuard(windows_sys::Win32::Graphics::Gdi::HDC);

#[cfg(windows)]
impl Drop for CompatibleDcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Graphics::Gdi::DeleteDC(self.0) };
        }
    }
}

#[cfg(windows)]
struct BitmapGuard(windows_sys::Win32::Graphics::Gdi::HBITMAP);

#[cfg(windows)]
impl Drop for BitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Graphics::Gdi::DeleteObject(self.0 as _) };
        }
    }
}

#[cfg(windows)]
unsafe fn read_bitmap_bgra_pixels(
    hdc_mem: windows_sys::Win32::Graphics::Gdi::HDC,
    bitmap_handle: windows_sys::Win32::Graphics::Gdi::HBITMAP,
    region_width: i32,
    region_height: i32,
) -> Option<Vec<u8>> {
    use windows_sys::Win32::Graphics::Gdi::{GetDIBits, DIB_RGB_COLORS};

    let width = usize::try_from(region_width).ok()?;
    let height = usize::try_from(region_height).ok()?;
    let byte_len = width.checked_mul(height)?.checked_mul(4)?;
    let mut bitmap_info = build_top_down_bitmap_info(region_width, region_height);
    let mut bgra_pixels = vec![0u8; byte_len];
    let scanlines = unsafe {
        GetDIBits(
            hdc_mem,
            bitmap_handle,
            0,
            region_height as u32,
            bgra_pixels.as_mut_ptr() as *mut _,
            &mut bitmap_info,
            DIB_RGB_COLORS,
        )
    };
    (scanlines != 0).then_some(bgra_pixels)
}

#[cfg(windows)]
fn capture_region_bgra(
    hdc_screen: windows_sys::Win32::Graphics::Gdi::HDC,
    origin_x: i32,
    origin_y: i32,
    region_width: i32,
    region_height: i32,
) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, SelectObject, CAPTUREBLT, SRCCOPY,
    };

    const HGDI_ERROR_PTR: *mut core::ffi::c_void = (-1isize) as *mut core::ffi::c_void;

    unsafe {
        let hdc_mem = CompatibleDcGuard(CreateCompatibleDC(hdc_screen));
        if hdc_mem.0.is_null() {
            return Err("CreateCompatibleDC 失败".to_string());
        }
        let bitmap_handle = BitmapGuard(CreateCompatibleBitmap(hdc_screen, region_width, region_height));
        if bitmap_handle.0.is_null() {
            return Err("CreateCompatibleBitmap 失败".to_string());
        }
        let previous_object = SelectObject(hdc_mem.0, bitmap_handle.0 as _);
        if previous_object.is_null() || previous_object == HGDI_ERROR_PTR {
            return Err("SelectObject 失败".to_string());
        }
        let blt_ok = BitBlt(
            hdc_mem.0, 0, 0, region_width, region_height, hdc_screen, origin_x, origin_y,
            SRCCOPY | CAPTUREBLT,
        );
        // Win32 GDI requires the bitmap to be deselected from the DC before GetDIBits.
        SelectObject(hdc_mem.0, previous_object);
        let pixels = if blt_ok != 0 {
            read_bitmap_bgra_pixels(hdc_mem.0, bitmap_handle.0, region_width, region_height)
        } else {
            None
        };
        pixels.ok_or_else(|| "屏幕 BitBlt/GetDIBits 采集失败".to_string())
    }
}

#[cfg(windows)]
fn capture_region_rgb(
    origin_x: i32,
    origin_y: i32,
    region_width: i32,
    region_height: i32,
) -> Result<CapturedScreen, String> {
    use windows_sys::Win32::Graphics::Gdi::GetDC;

    if region_width <= 0
        || region_height <= 0
        || region_width > MAX_CAPTURE_DIM
        || region_height > MAX_CAPTURE_DIM
    {
        return Err("无法获取有效的屏幕分辨率".to_string());
    }
    let hdc_screen = ScreenDcGuard(unsafe { GetDC(std::ptr::null_mut()) });
    if hdc_screen.0.is_null() {
        return Err("GetDC 失败".to_string());
    }
    let bgra_pixels = capture_region_bgra(hdc_screen.0, origin_x, origin_y, region_width, region_height)?;
    Ok(CapturedScreen {
        width: region_width as u32,
        height: region_height as u32,
        rgb: convert_bgra_to_rgb(&bgra_pixels),
    })
}

#[cfg(windows)]
pub fn capture_display_rgb(display_index: Option<usize>) -> Result<CapturedScreen, String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    if let Some(index) = display_index {
        let displays = list_display_rects();
        if let Some(display) = displays.get(index)
            && let Ok(captured) =
                capture_region_rgb(display.x, display.y, display.width as i32, display.height as i32)
        {
            return Ok(captured);
        }
    }
    unsafe {
        let origin_x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let origin_y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let region_width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let region_height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        capture_region_rgb(origin_x, origin_y, region_width, region_height)
    }
}

#[cfg(target_os = "macos")]
pub fn capture_display_rgb(display_index: Option<usize>) -> Result<CapturedScreen, String> {
    cleanup_stale_macos_capture_temps();
    let temp_guard = TempFileGuard(std::env::temp_dir().join(format!(
        "zjtie_cap_{}_{}.jpg",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    )));
    let mut command = std::process::Command::new("screencapture");
    command.args(["-x", "-t", "jpg"]);
    if let Some(index) = display_index {
        command.args(["-D", &(index + 1).to_string()]);
    }
    command.arg(&temp_guard.0);
    let output = command
        .output()
        .map_err(|err| format!("调用 macOS screencapture 失败：{err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let hint = if stderr.is_empty() { String::new() } else { format!("（{stderr}）") };
        return Err(format!(
            "macOS 屏幕录制权限未授权或采集失败{hint}：请在「系统设置 → 隐私与安全性 → 录屏与系统音频录制」中勾选本客户端后重启应用"
        ));
    }
    let bytes = std::fs::read(&temp_guard.0)
        .map_err(|_| "macOS 屏幕采集未生成图像文件，请确认已开启屏幕录制权限并重启客户端".to_string())?;
    if bytes.is_empty() {
        return Err("macOS 屏幕采集返回空图像，请检查屏幕录制权限或外接显示器配置".to_string());
    }
    let rgb_image = image::load_from_memory(&bytes)
        .map_err(|err| format!("解码 macOS 截屏失败：{err}"))?
        .into_rgb8();
    let (width, height) = rgb_image.dimensions();
    Ok(CapturedScreen { width, height, rgb: rgb_image.into_raw() })
}

#[cfg(target_os = "linux")]
fn run_linux_screenshot_tool(temp_file: &std::path::Path) -> Result<(), String> {
    let temp_str = temp_file.to_string_lossy().to_string();
    let candidates: &[(&str, &[&str])] = &[
        ("grim", &[&temp_str]),
        ("scrot", &["-o", &temp_str]),
        ("import", &["-window", "root", &temp_str]),
        ("gnome-screenshot", &["-f", &temp_str]),
    ];
    for &(binary, args) in candidates {
        if let Ok(exit_status) = std::process::Command::new(binary).args(args).status() {
            if exit_status.success() && temp_file.exists() {
                return Ok(());
            }
        }
    }
    let _ = std::fs::remove_file(temp_file);
    Err("Linux 屏幕采集失败（请安装 grim / scrot / imagemagick 之一）".to_string())
}

#[cfg(target_os = "linux")]
fn crop_image_to_display(
    mut rgb_image: image::RgbImage,
    display_index: Option<usize>,
) -> image::RgbImage {
    if let Some(index) = display_index {
        let displays = list_display_rects();
        if let Some(display) = displays.get(index) {
            let (img_width, img_height) = rgb_image.dimensions();
            let crop_x = display.x.max(0) as u32;
            let crop_y = display.y.max(0) as u32;
            if crop_x < img_width && crop_y < img_height {
                let crop_width = display.width.min(img_width - crop_x).max(1);
                let crop_height = display.height.min(img_height - crop_y).max(1);
                rgb_image = image::imageops::crop_imm(&rgb_image, crop_x, crop_y, crop_width, crop_height).to_image();
            }
        }
    }
    rgb_image
}

#[cfg(target_os = "linux")]
pub fn capture_display_rgb(display_index: Option<usize>) -> Result<CapturedScreen, String> {
    let temp_guard = TempFileGuard(std::env::temp_dir().join(format!(
        "zjtie_cap_{}_{}.png",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    )));
    run_linux_screenshot_tool(&temp_guard.0)?;
    let bytes = std::fs::read(&temp_guard.0).map_err(|err| format!("读取截屏临时文件失败：{err}"))?;
    let decoded = image::load_from_memory(&bytes)
        .map_err(|err| format!("解码 Linux 截屏失败：{err}"))?
        .into_rgb8();
    let final_image = crop_image_to_display(decoded, display_index);
    let (width, height) = final_image.dimensions();
    Ok(CapturedScreen { width, height, rgb: final_image.into_raw() })
}

#[cfg(all(not(windows), not(target_os = "macos"), not(target_os = "linux")))]
pub fn capture_display_rgb(_display_index: Option<usize>) -> Result<CapturedScreen, String> {
    Err("仅支持 Windows、macOS 与 Linux 屏幕采集".to_string())
}

pub fn capture_full_screen_rgb() -> Result<CapturedScreen, String> {
    capture_display_rgb(None)
}

fn encode_rgb_jpeg(image_buf: &ImageBuffer<Rgb<u8>, Vec<u8>>, quality: u8) -> Result<Vec<u8>, String> {
    let mut jpeg_buffer = Cursor::new(Vec::new());
    JpegEncoder::new_with_quality(&mut jpeg_buffer, quality)
        .encode_image(image_buf)
        .map_err(|err| format!("JPEG 编码失败: {err}"))?;
    Ok(jpeg_buffer.into_inner())
}

pub fn encode_jpeg_scaled(
    screen: &CapturedScreen,
    max_pixels: f64,
    quality: u8,
) -> Result<Vec<u8>, String> {
    let source_img = ImageBuffer::<Rgb<u8>, Vec<u8>>::from_raw(
        screen.width,
        screen.height,
        screen.rgb.clone(),
    )
    .ok_or_else(|| "构造图像缓冲区失败".to_string())?;

    let total_pixels = (screen.width as f64) * (screen.height as f64);
    let scaled_img = if total_pixels > max_pixels && total_pixels > 0.0 {
        let scale = (max_pixels / total_pixels).sqrt();
        let target_width = ((screen.width as f64) * scale).round().max(1.0) as u32;
        let target_height = ((screen.height as f64) * scale).round().max(1.0) as u32;
        image::imageops::resize(&source_img, target_width, target_height, FilterType::CatmullRom)
    } else {
        source_img
    };

    let mut bytes = encode_rgb_jpeg(&scaled_img, quality)?;
    if bytes.len() > MAX_SCREENSHOT_BYTES && quality > 60 {
        bytes = encode_rgb_jpeg(&scaled_img, quality.saturating_sub(14).max(58))?;
    }
    if bytes.is_empty() || bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err("截图大小超出限制".to_string());
    }
    Ok(bytes)
}

pub fn compute_luma_thumbnail(screen: &CapturedScreen) -> [u8; THUMB_PIXELS] {
    let mut thumb = [0u8; THUMB_PIXELS];
    if screen.width == 0 || screen.height == 0 || screen.rgb.len() < 3 {
        return thumb;
    }
    let width = screen.width as usize;
    let height = screen.height as usize;
    for ty in 0..THUMB_HEIGHT as usize {
        let sy = (ty * height + height / 2) / (THUMB_HEIGHT as usize);
        let sy_clamped = sy.min(height - 1);
        for tx in 0..THUMB_WIDTH as usize {
            let sx = (tx * width + width / 2) / (THUMB_WIDTH as usize);
            let sx_clamped = sx.min(width - 1);
            let offset = (sy_clamped * width + sx_clamped) * 3;
            if offset + 2 < screen.rgb.len() {
                let r = screen.rgb[offset] as u32;
                let g = screen.rgb[offset + 1] as u32;
                let b = screen.rgb[offset + 2] as u32;
                thumb[ty * (THUMB_WIDTH as usize) + tx] = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
            }
        }
    }
    thumb
}

pub fn compute_thumbnail_mad(prev: &[u8; THUMB_PIXELS], curr: &[u8; THUMB_PIXELS]) -> f32 {
    let total_diff: u32 = prev
        .iter()
        .zip(curr.iter())
        .map(|(&a, &b)| a.abs_diff(b) as u32)
        .sum();
    (total_diff as f32) / (THUMB_PIXELS as f32)
}

pub fn should_upload_periodic_frame(
    prev_thumb: Option<&[u8; THUMB_PIXELS]>,
    curr_thumb: &[u8; THUMB_PIXELS],
    elapsed_since_upload: Duration,
    keepalive: Duration,
    mad_threshold: f32,
) -> (bool, f32) {
    let Some(prev) = prev_thumb else {
        return (true, 255.0);
    };
    let mad = compute_thumbnail_mad(prev, curr_thumb);
    let upload = mad >= mad_threshold || elapsed_since_upload >= keepalive;
    (upload, mad)
}

pub fn capture_periodic_screenshot_with_diff(
    prev_thumb: Option<[u8; THUMB_PIXELS]>,
    elapsed_since_upload: Duration,
) -> Result<PeriodicCaptureOutcome, String> {
    let screen = capture_full_screen_rgb()?;
    let thumb = compute_luma_thumbnail(&screen);
    let (should_upload, _) = should_upload_periodic_frame(
        prev_thumb.as_ref(),
        &thumb,
        elapsed_since_upload,
        Duration::from_secs(DEDUP_KEEPALIVE_SECS),
        STATIC_DIFF_MAD_THRESHOLD,
    );
    if !should_upload {
        return Ok(PeriodicCaptureOutcome::SkippedStatic);
    }
    let jpeg = encode_jpeg_scaled(&screen, SCREENSHOT_MAX_PIXELS, SCREENSHOT_JPEG_QUALITY)?;
    Ok(PeriodicCaptureOutcome::Changed {
        jpeg,
        thumb: Box::new(thumb),
    })
}

pub fn capture_screenshot_jpeg() -> Result<(Vec<u8>, u32, u32), String> {
    let screen = capture_full_screen_rgb()?;
    let jpeg = encode_jpeg_scaled(&screen, SCREENSHOT_MAX_PIXELS, SCREENSHOT_JPEG_QUALITY)?;
    Ok((jpeg, screen.width, screen.height))
}

pub fn capture_live_frame_jpeg(display_index: Option<usize>, quality: LiveQualityPreset) -> Result<Vec<u8>, String> {
    let screen = capture_display_rgb(display_index)?;
    encode_jpeg_scaled(&screen, quality.max_pixels(), quality.jpeg_quality())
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
        let jpeg = encode_jpeg_scaled(&screen, SCREENSHOT_MAX_PIXELS, SCREENSHOT_JPEG_QUALITY).unwrap();
        assert!(jpeg.len() > 100);
        assert_eq!(&jpeg[0..2], &[0xff, 0xd8]);
    }

    #[test]
    fn test_live_quality_presets_and_1080p_passthrough() {
        assert_eq!(LiveQualityPreset::from_str_lossy("sd"), LiveQualityPreset::Sd);
        assert_eq!(LiveQualityPreset::from_str_lossy("uhd"), LiveQualityPreset::Uhd);
        assert_eq!(LiveQualityPreset::from_str_lossy("unknown"), LiveQualityPreset::Hd);
        assert!(LiveQualityPreset::Hd.max_pixels() >= 1920.0 * 1080.0);
        assert!(LiveQualityPreset::Uhd.max_pixels() >= 2560.0 * 1440.0);
        assert!(LiveQualityPreset::Hd.jpeg_quality() >= 75);
    }

    #[test]
    fn test_static_screen_diff_dedup_and_keepalive() {
        let screen_a = CapturedScreen {
            width: 320,
            height: 180,
            rgb: vec![100u8; 320 * 180 * 3],
        };
        let mut screen_slightly_changed = CapturedScreen {
            width: 320,
            height: 180,
            rgb: vec![101u8; 320 * 180 * 3],
        };
        let screen_changed = CapturedScreen {
            width: 320,
            height: 180,
            rgb: vec![180u8; 320 * 180 * 3],
        };
        let thumb_a = compute_luma_thumbnail(&screen_a);
        let thumb_slight = compute_luma_thumbnail(&screen_slightly_changed);
        let thumb_changed = compute_luma_thumbnail(&screen_changed);

        // First frame always uploads.
        assert!(should_upload_periodic_frame(None, &thumb_a, Duration::from_secs(0), Duration::from_secs(120), 2.0).0);
        // Static / near-identical frame within keepalive is skipped.
        let (upload_static, mad_static) = should_upload_periodic_frame(
            Some(&thumb_a), &thumb_slight, Duration::from_secs(15), Duration::from_secs(120), 2.0,
        );
        assert!(!upload_static);
        assert!(mad_static < 2.0);
        // Same static frame after 120s keepalive forces upload.
        assert!(should_upload_periodic_frame(
            Some(&thumb_a), &thumb_slight, Duration::from_secs(120), Duration::from_secs(120), 2.0,
        ).0);
        // Noticeable visual change uploads immediately.
        let (upload_changed, mad_changed) = should_upload_periodic_frame(
            Some(&thumb_a), &thumb_changed, Duration::from_secs(15), Duration::from_secs(120), 2.0,
        );
        assert!(upload_changed);
        assert!(mad_changed > 50.0);

        // Keep compiler happy if mutable test var adjusted.
        screen_slightly_changed.rgb[0] = 102;
        assert_eq!(screen_slightly_changed.rgb[0], 102);
    }

    #[test]
    fn test_temp_file_guard_removes_file_on_drop() {
        let tmp = std::env::temp_dir().join(format!("zjtie_guard_test_{}.tmp", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, b"hello").unwrap();
        assert!(tmp.exists());
        {
            let _guard = TempFileGuard(tmp.clone());
            assert!(tmp.exists());
        }
        assert!(!tmp.exists());
    }
}
