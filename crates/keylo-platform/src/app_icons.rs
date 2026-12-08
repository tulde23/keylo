//! Reading a program's own icon, for the Apps page (cached by [`keylo_core::app_icons`]).
//!
//! - Windows: the icon its shortcut names (Start menu, desktop, taskbar), else the first icon in the
//!   .exe, at 256 px, as a PNG.
//! - macOS: the .app bundle's icon (`CFBundleIconFile` in its Info.plist), converted to a 256 px
//!   PNG by `sips`.
//! - Linux: the desktop entry's `Icon=`, looked up in the icon themes (the largest PNG, else the
//!   scalable SVG) and in /usr/share/pixmaps. Flatpak and Snap export theirs to places searched too.

use keylo_core::app_icons::IconImage;

/// The icon of `program`, or None when it has none Keylo can read. `app_name`: the app it is, so a
/// shortcut that already starts it through Keylo counts as its shortcut.
pub fn read(program: &str, app_name: Option<&str>) -> Option<IconImage> {
    imp::read(program, app_name)
}

/// The PNG of a `width`×`height` RGBA image.
#[cfg(any(windows, test))]
fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().ok()?;
        w.write_image_data(rgba).ok()?;
        w.finish().ok()?;
    }
    Some(out)
}

/// Undoes premultiplied alpha when the pixels are premultiplied (no colour brighter than its own
/// alpha anywhere), and makes an image with no alpha at all opaque. BGRA in place.
#[cfg(any(windows, test))]
fn fix_alpha(bgra: &mut [u8]) {
    if bgra.chunks_exact(4).all(|p| p[3] == 0) {
        for p in bgra.chunks_exact_mut(4) {
            p[3] = 255;
        }
        return;
    }
    let premultiplied = bgra.chunks_exact(4).all(|p| p[0] <= p[3] && p[1] <= p[3] && p[2] <= p[3]);
    let partial = bgra.chunks_exact(4).any(|p| p[3] > 0 && p[3] < 255);
    if premultiplied && partial {
        for p in bgra.chunks_exact_mut(4) {
            let a = p[3] as u32;
            if a > 0 && a < 255 {
                for c in &mut p[..3] {
                    *c = ((*c as u32 * 255 + a / 2) / a).min(255) as u8;
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------ Windows

#[cfg(windows)]
mod imp {
    use super::*;
    use std::path::Path;
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HGDIOBJ,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, PrivateExtractIconsW, HICON, ICONINFO};

    const SIZE: i32 = 256;

    pub fn read(program: &str, app_name: Option<&str>) -> Option<IconImage> {
        if let Some((file, index)) = crate::apps::shortcut_icon(program, app_name) {
            if let Some(png) = extract(&file, index) {
                return Some(IconImage { bytes: png, mime: "image/png", source: file });
            }
        }
        if !Path::new(program).is_file() {
            return None;
        }
        extract(program, 0).map(|png| IconImage { bytes: png, mime: "image/png", source: program.to_string() })
    }

    /// The icon at `index` in `file` (an .exe, .dll or .ico; a negative index is a resource ID),
    /// at 256 px, as a PNG.
    pub fn extract(file: &str, index: i32) -> Option<Vec<u8>> {
        let wide: Vec<u16> = file.encode_utf16().collect();
        if wide.len() >= 260 {
            return None;
        }
        let mut name = [0u16; 260];
        name[..wide.len()].copy_from_slice(&wide);
        let mut icons = [HICON::default(); 1];
        let mut id = 0u32;
        let n = unsafe { PrivateExtractIconsW(&name, index, SIZE, SIZE, Some(&mut icons), Some(&mut id), 0) };
        if n == 0 || n == u32::MAX || icons[0].is_invalid() {
            return None;
        }
        let out = unsafe { icon_png(icons[0]) };
        unsafe {
            let _ = DestroyIcon(icons[0]);
        }
        out
    }

    unsafe fn icon_png(icon: HICON) -> Option<Vec<u8>> {
        let mut info = ICONINFO::default();
        unsafe { GetIconInfo(icon, &mut info) }.ok()?;
        let out = unsafe { pixels(info.hbmColor, info.hbmMask) }.and_then(|(w, h, mut bgra)| {
            fix_alpha(&mut bgra);
            if bgra.chunks_exact(4).all(|p| p[3] == 0) {
                return None;
            }
            for p in bgra.chunks_exact_mut(4) {
                p.swap(0, 2);
            }
            encode_png(w, h, &bgra)
        });
        unsafe {
            if !info.hbmColor.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(info.hbmColor.0));
            }
            if !info.hbmMask.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(info.hbmMask.0));
            }
        }
        out
    }

    /// A colour icon's pixels as top-down BGRA. An icon without an alpha channel (old 24-bit
    /// ones) takes its transparency from the mask.
    unsafe fn pixels(color: HBITMAP, mask: HBITMAP) -> Option<(u32, u32, Vec<u8>)> {
        if color.is_invalid() {
            return None;
        }
        let mut bm = BITMAP::default();
        if unsafe { GetObjectW(HGDIOBJ(color.0), std::mem::size_of::<BITMAP>() as i32, Some(&mut bm as *mut _ as *mut _)) } == 0 {
            return None;
        }
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if w <= 0 || h <= 0 || w > 1024 || h > 1024 {
            return None;
        }
        let dc = unsafe { CreateCompatibleDC(None) };
        let bits = |bmp: HBITMAP| -> Option<Vec<u8>> {
            let mut bi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut buf = vec![0u8; (w * h * 4) as usize];
            let lines = unsafe { GetDIBits(dc, bmp, 0, h as u32, Some(buf.as_mut_ptr() as *mut _), &mut bi, DIB_RGB_COLORS) };
            (lines == h).then_some(buf)
        };
        let mut out = bits(color);
        if let Some(bgra) = out.as_mut() {
            if bgra.chunks_exact(4).all(|p| p[3] == 0) && !mask.is_invalid() {
                // White in the mask is transparent.
                if let Some(m) = bits(mask) {
                    for (p, q) in bgra.chunks_exact_mut(4).zip(m.chunks_exact(4)) {
                        p[3] = if q[0] == 0 { 255 } else { 0 };
                    }
                }
            }
        }
        unsafe {
            let _ = DeleteDC(dc);
        }
        out.map(|b| (w as u32, h as u32, b))
    }
}

// ------------------------------------------------------------------------------------------ macOS

/// Uncompiled on the machines this was written on: kept to plain std and the system's own tools.
#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    pub fn read(program: &str, _app_name: Option<&str>) -> Option<IconImage> {
        // The bundle a program is in: /Applications/X.app/Contents/MacOS/x → /Applications/X.app.
        let bundle: PathBuf = Path::new(program).ancestors().find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))?.to_path_buf();
        let plist = bundle.join("Contents/Info.plist");
        let out = Command::new("/usr/bin/plutil").args(["-extract", "CFBundleIconFile", "raw", "-o", "-"]).arg(&plist).output().ok()?;
        let mut name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || name.is_empty() {
            return None;
        }
        if Path::new(&name).extension().is_none() {
            name.push_str(".icns");
        }
        let icns = bundle.join("Contents/Resources").join(&name);
        if !icns.is_file() {
            return None;
        }
        let temp = std::env::temp_dir().join(format!("keylo-icon-{}-{}.png", std::process::id(), keylo_core::app_icons::key(program)));
        let ok = Command::new("/usr/bin/sips")
            .args(["-s", "format", "png", "-Z", "256"])
            .arg(&icns)
            .arg("--out")
            .arg(&temp)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let bytes = if ok { std::fs::read(&temp).ok() } else { None };
        let _ = std::fs::remove_file(&temp);
        bytes.filter(|b| b.starts_with(b"\x89PNG")).map(|bytes| IconImage { bytes, mime: "image/png", source: icns.to_string_lossy().into_owned() })
    }
}

// ------------------------------------------------------------------------------------------ Linux

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::path::{Path, PathBuf};

    pub fn read(program: &str, app_name: Option<&str>) -> Option<IconImage> {
        let name = crate::apps::shortcut_icon(program, app_name).map(|(n, _)| n).unwrap_or_else(|| keylo_core::apps::program_stem(program));
        let path = if name.starts_with('/') { Some(PathBuf::from(&name)).filter(|p| p.is_file()) } else { lookup(&name) }?;
        let mime = match path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
            Some("png") => "image/png",
            Some("svg") => "image/svg+xml",
            _ => return None,
        };
        let bytes = std::fs::read(&path).ok().filter(|b| !b.is_empty() && b.len() <= 4 * 1024 * 1024)?;
        Some(IconImage { bytes, mime, source: path.to_string_lossy().into_owned() })
    }

    fn home() -> PathBuf {
        std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default()
    }

    /// Where icon themes are: the XDG data folders' `icons`, ~/.icons, and Flatpak's and Snap's exports.
    fn bases() -> Vec<PathBuf> {
        let mut v = vec![home().join(".icons")];
        v.push(std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".local/share")).join("icons"));
        let dirs = std::env::var("XDG_DATA_DIRS").ok().filter(|d| !d.is_empty()).unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        v.extend(dirs.split(':').filter(|d| !d.is_empty()).map(|d| Path::new(d).join("icons")));
        v.push(home().join(".local/share/flatpak/exports/share/icons"));
        v.push(PathBuf::from("/var/lib/flatpak/exports/share/icons"));
        v.push(PathBuf::from("/var/lib/snapd/desktop/icons"));
        v
    }

    /// The best file for a theme icon name: the largest PNG in any theme (hicolor, the fallback
    /// every app installs into, is searched like the rest), else a scalable SVG, else pixmaps.
    fn lookup(name: &str) -> Option<PathBuf> {
        if name.is_empty() || name.contains('/') {
            return None;
        }
        let (mut best_png, mut best_size, mut svg): (Option<PathBuf>, u32, Option<PathBuf>) = (None, 0, None);
        for base in bases() {
            let Ok(themes) = std::fs::read_dir(&base) else { continue };
            for theme in themes.flatten().map(|t| t.path()).filter(|t| t.is_dir()) {
                let Ok(sizes) = std::fs::read_dir(&theme) else { continue };
                for size_dir in sizes.flatten().map(|s| s.path()) {
                    let dir_name = size_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    let png = size_dir.join("apps").join(format!("{name}.png"));
                    if png.is_file() {
                        // "256x256" or "256x256@2" (a doubled size).
                        let (dims, scale) = dir_name.split_once('@').map(|(d, s)| (d.to_string(), s.parse::<u32>().unwrap_or(1))).unwrap_or((dir_name.clone(), 1));
                        let px = dims.split_once('x').and_then(|(w, _)| w.parse::<u32>().ok()).unwrap_or(0) * scale;
                        if px > best_size {
                            best_size = px;
                            best_png = Some(png);
                        }
                    }
                    let s = size_dir.join("apps").join(format!("{name}.svg"));
                    if svg.is_none() && dir_name == "scalable" && s.is_file() {
                        svg = Some(s);
                    }
                }
            }
        }
        // A small bitmap scales up badly; a scalable icon is better then.
        if best_size >= 64 || svg.is_none() {
            if let Some(p) = best_png {
                return Some(p);
            }
        }
        if svg.is_some() {
            return svg;
        }
        ["png", "svg"].iter().map(|ext| PathBuf::from(format!("/usr/share/pixmaps/{name}.{ext}"))).find(|p| p.is_file())
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use super::*;
    pub fn read(_program: &str, _app_name: Option<&str>) -> Option<IconImage> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn premultiplied_pixels_are_restored_and_opaque_ones_kept() {
        // Half-transparent mid grey, premultiplied: 64 of 128.
        let mut px = vec![64, 64, 64, 128, 10, 20, 30, 255];
        fix_alpha(&mut px);
        assert_eq!(px, vec![128, 128, 128, 128, 10, 20, 30, 255]);
        // Straight alpha (a colour brighter than its alpha): left alone.
        let mut px = vec![200, 200, 200, 128];
        fix_alpha(&mut px);
        assert_eq!(px, vec![200, 200, 200, 128]);
        // No alpha at all: opaque.
        let mut px = vec![1, 2, 3, 0];
        fix_alpha(&mut px);
        assert_eq!(px, vec![1, 2, 3, 255]);
    }

    #[test]
    fn a_png_is_encoded() {
        let png = encode_png(2, 1, &[255, 0, 0, 255, 0, 255, 0, 128]).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    /// Notepad's own icon, read from the .exe, comes back as a real 256 px PNG with transparency.
    #[cfg(windows)]
    #[test]
    fn notepads_icon_is_a_png() {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let exe = ["System32\\notepad.exe", "explorer.exe"].iter().map(|p| format!("{windir}\\{p}")).find(|p| std::path::Path::new(p).is_file()).unwrap();
        let png = imp::extract(&exe, 0).expect("an icon");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        // IHDR: width and height at bytes 16..24.
        let w = u32::from_be_bytes(png[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(png[20..24].try_into().unwrap());
        assert_eq!((w, h), (256, 256));
        // Through the shortcut lookup too (Notepad has none of its own, so the .exe's).
        let img = read(&exe, None).expect("an icon");
        assert_eq!(img.mime, "image/png");
        // Save a copy to look at, when asked.
        if let Ok(out) = std::env::var("KEYLO_ICON_TEST_OUT") {
            let _ = std::fs::write(out, &png);
        }
    }
}
