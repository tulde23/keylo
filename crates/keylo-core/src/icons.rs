//! Uploaded icon images, stored as icons/{hash}.png (a 128×128 PNG, made by the app). A secret,
//! category or type refers to one by the icon name "img" + hash, which stays a plain alphanumeric
//! icon name in the OS store.

use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use crate::{bail, paths, Result};

const PREFIX: &str = "img";
/// Images are 128×128 PNGs; anything much larger isn't one of ours.
const MAX_BYTES: usize = 512 * 1024;
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

pub fn is_image(icon: &str) -> bool {
    icon.len() == PREFIX.len() + 32 && icon.starts_with(PREFIX) && icon[PREFIX.len()..].chars().all(|c| c.is_ascii_hexdigit())
}

fn path_of(icon: &str) -> PathBuf {
    paths::icon_dir().join(format!("{}.png", &icon[PREFIX.len()..]))
}

/// Stores a PNG; returns its icon name. The same image always gets the same name.
pub fn save_png(png: &[u8]) -> Result<String> {
    if !png.starts_with(PNG_MAGIC) {
        bail!("That isn't a PNG image.");
    }
    if png.len() > MAX_BYTES {
        bail!("That image is too large ({} KB; the most is {} KB).", png.len() / 1024, MAX_BYTES / 1024);
    }
    let hash: String = hex::encode(Sha256::digest(png))[..32].to_string();
    let name = format!("{PREFIX}{hash}");
    let path = path_of(&name);
    if !path.exists() {
        fs::create_dir_all(paths::icon_dir())?;
        let temp = path.with_extension("png.tmp");
        fs::write(&temp, png)?;
        fs::rename(&temp, &path)?;
    }
    Ok(name)
}

/// The stored PNG for an "img…" icon name, or None (not an image name, or the file is gone).
pub fn load(icon: &str) -> Option<Vec<u8>> {
    if !is_image(icon) {
        return None;
    }
    fs::read(path_of(icon)).ok()
}

/// Whether a stored icon picture is a dark mark on a clear background: most of its edge is
/// see-through and what it draws is dark, so it would vanish on a dark screen. The apps give those a
/// light backing in dark mode (the desktop checks the same in iconImages.ts). False for anything that
/// isn't a readable PNG.
pub fn is_dark_mark(png: &[u8]) -> bool {
    let Ok(img) = image::load_from_memory_with_format(png, image::ImageFormat::Png) else { return false };
    let img = img.into_rgba8();
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 || w > 1024 || h > 1024 {
        return false;
    }
    // A 32×32 sample, like the desktop's check.
    const N: u32 = 32;
    let (mut edge, mut edge_clear, mut inked, mut light) = (0u32, 0u32, 0u32, 0f32);
    for y in 0..N {
        for x in 0..N {
            let p = img.get_pixel(x * w / N, y * h / N);
            let a = p[3];
            if x == 0 || y == 0 || x == N - 1 || y == N - 1 {
                edge += 1;
                if a < 40 {
                    edge_clear += 1;
                }
            }
            if a >= 40 {
                inked += 1;
                light += 0.2126 * p[0] as f32 + 0.7152 * p[1] as f32 + 0.0722 * p[2] as f32;
            }
        }
    }
    inked > 0 && edge_clear as f32 / edge as f32 > 0.6 && light / (inked as f32) < 90.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(fill: [u8; 4], bg: [u8; 4]) -> Vec<u8> {
        let mut img = image::RgbaImage::from_pixel(64, 64, image::Rgba(bg));
        for y in 16..48 {
            for x in 16..48 {
                img.put_pixel(x, y, image::Rgba(fill));
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn dark_marks_on_clear_backgrounds_are_spotted() {
        assert!(is_dark_mark(&png([20, 20, 20, 255], [0, 0, 0, 0])), "black logo, clear edge");
        assert!(!is_dark_mark(&png([250, 250, 250, 255], [0, 0, 0, 0])), "white logo");
        assert!(!is_dark_mark(&png([20, 20, 20, 255], [255, 255, 255, 255])), "dark logo on its own white square");
        assert!(!is_dark_mark(b"not a png"));
    }

    #[test]
    fn names_are_img_plus_32_hex() {
        assert!(is_image("img0123456789abcdef0123456789abcdef"));
        assert!(!is_image("Key24"));
        assert!(!is_image("img0123"));
        assert!(!is_image("imgzz23456789abcdef0123456789abcdef"));
    }

    #[test]
    fn only_pngs_are_stored() {
        assert!(save_png(b"GIF89a....").is_err());
    }
}
