//! Pictures from the web for icons: an image address a person pasted, or a website's own icon
//! ("Use the website's icon"). Both run only when the person asks, for that one address or site.
//!
//! Every request here:
//! - is `https://` only, on every redirect hop too (at most [`MAX_REDIRECTS`]), with no user name
//!   or password in the URL;
//! - connects only to public internet addresses: a name that resolves to this machine, its link
//!   (where cloud metadata services live) or a private network is refused at connect time, by
//!   [`PublicOnly`], so a name can't be checked once and then point somewhere else;
//! - skips any proxy set in the environment (the proxy would resolve the name, not us);
//! - sends no cookies or credentials and a plain `User-Agent: Keylo`, and times out after
//!   [`TIMEOUT`];
//! - reads a bounded amount: [`MAX_PAGE`] of a site's HTML, and a capped image size;
//! - keeps only PNG, ICO, JPEG, GIF or WebP, judged by the bytes themselves. SVG is refused: it can
//!   carry scripts and outside references, and Keylo has no vetted rasterizer for it;
//! - and is then redrawn ([`redraw`]): decoded here, in memory-safe Rust, within a pixel limit, and
//!   drawn again as a fresh [`ICON_SIDE`]-pixel PNG. Only that new PNG goes on, so the app's web
//!   view never decodes bytes a website chose, and nothing else they carried (other frames,
//!   metadata, data hidden after the picture) is kept.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine;

use crate::{diag, egress, net};

/// Per request.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Redirect hops followed per request.
pub const MAX_REDIRECTS: usize = 3;
/// How much of a site's home page is read to find its icon links.
pub const MAX_PAGE: u64 = 256 * 1024;
/// The largest site icon kept.
pub const MAX_SITE_ICON: u64 = 1024 * 1024;
/// The largest pasted image address kept (it may be a photo; the app shrinks it to 128×128).
pub const MAX_PASTED_IMAGE: u64 = 5 * 1024 * 1024;
/// Icon links tried before falling back to /favicon.ico.
const MAX_CANDIDATES: usize = 3;
/// Icons are drawn into a transparent square this many pixels on a side.
pub const ICON_SIDE: u32 = 128;
/// The widest or tallest picture Keylo will decode; a bigger one is refused before it's unpacked.
pub const MAX_SIDE: u32 = 4096;
/// The most memory one picture may take while it's decoded.
const MAX_DECODE: u64 = 64 * 1024 * 1024;

/// A downloaded image, its type judged from its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub mime: &'static str,
    pub bytes: Vec<u8>,
}

impl Image {
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime, base64::engine::general_purpose::STANDARD.encode(&self.bytes))
    }
}

// ---------------------------------------------------------------------------- public entry points

/// Downloads a pasted image address. Errors are short and meant for the person.
pub fn fetch_image(url: &str) -> Result<Image, String> {
    let target = https_target(url.trim()).map_err(|e| e.to_string())?;
    diag::info("icon", format!("downloading an image from {}", target.host));
    let agent = agent();
    let mut response = get(&agent, &target.uri.to_string()).map_err(|e| format!("Couldn't download it: {e}"))?.1;
    let bytes = read_capped(&mut response, MAX_PASTED_IMAGE)
        .map_err(|_| format!("That image is too large (the most is {} MB).", MAX_PASTED_IMAGE / 1024 / 1024))?;
    redraw(&sniff(bytes)?)
}

/// The website's own icon for `site` (a URL or a bare host name; only its host is used, and Keylo
/// always asks for it over https). Looks for `<link rel=icon|apple-touch-icon>` on the home page,
/// best first, then `/favicon.ico`.
pub fn site_icon(site: &str) -> Result<Image, String> {
    let host = site_host(site).ok_or_else(|| "That website's address isn't valid.".to_string())?;
    diag::info("icon", format!("getting the website icon for {host}"));
    let found = find_site_icon(&host);
    if found.is_err() {
        diag::info("icon", format!("no website icon from {host}"));
    }
    found.map_err(|_| format!("Couldn't get an icon from {host}."))
}

fn find_site_icon(host: &str) -> Result<Image, String> {
    let agent = agent();
    let home = format!("https://{host}/");
    let mut candidates = Vec::new();
    if let Ok((page_url, mut response)) = get(&agent, &home) {
        let mut html = Vec::new();
        let _ = response.body_mut().as_reader().take(MAX_PAGE).read_to_end(&mut html);
        let html = String::from_utf8_lossy(&html);
        candidates = icon_links(&html)
            .into_iter()
            .filter_map(|l| resolve(&page_url, &l.href))
            .collect::<Vec<_>>();
        candidates.dedup();
        candidates.truncate(MAX_CANDIDATES);
    }
    candidates.push(format!("https://{host}/favicon.ico"));
    let mut last = "no icon".to_string();
    for url in candidates {
        match fetch_icon(&agent, &url) {
            Ok(image) => return Ok(image),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn fetch_icon(agent: &ureq::Agent, url: &str) -> Result<Image, String> {
    let (_, mut response) = get(agent, url)?;
    let bytes = read_capped(&mut response, MAX_SITE_ICON)?;
    let image = sniff(bytes)?;
    let image = if image.mime == "image/x-icon" { best_ico_entry(&image.bytes).unwrap_or(image) } else { image };
    // A picture that won't decode cleanly counts as missing, so the next candidate is tried.
    redraw(&image)
}

/// The host of a website field: "https://Example.com/login" or "example.com" → "example.com".
pub fn site_host(site: &str) -> Option<String> {
    let site = site.trim();
    if site.is_empty() {
        return None;
    }
    let url = if site.contains("://") { site.to_string() } else { format!("https://{site}") };
    let t = egress::target(&url).ok()?;
    let host = t.host.trim_end_matches('.').to_string();
    (!host.is_empty() && !host.contains(['/', '@', '\\'])).then_some(host)
}

// ---------------------------------------------------------------------------- requests

/// An agent that connects only to public addresses, follows no redirects itself and ignores any
/// environment proxy.
fn agent() -> ureq::Agent {
    let config = net::agent_config(TIMEOUT)
        .proxy(None)
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    ureq::Agent::with_parts(config, ureq::unversioned::transport::DefaultConnector::new(), PublicOnly)
}

fn https_target(url: &str) -> Result<egress::Target, &'static str> {
    let t = egress::target(url).map_err(|_| "That address isn't valid.")?;
    if t.scheme != "https" {
        return Err("Use an address that starts with https://.");
    }
    Ok(t)
}

/// GETs `url`, following up to [`MAX_REDIRECTS`] https redirects, each checked like the first.
/// Returns the final URL and its (2xx) response.
fn get(agent: &ureq::Agent, url: &str) -> Result<(String, ureq::http::Response<ureq::Body>), String> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let target = https_target(&url).map_err(str::to_string)?;
        let response = agent.get(target.uri.clone()).call().map_err(|e| match e {
            ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => io.to_string(),
            ureq::Error::Timeout(_) => "it took too long".to_string(),
            _ => "the site didn't answer".to_string(),
        })?;
        let status = response.status();
        if status.is_redirection() {
            let location = response.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
            url = resolve(&target.uri.to_string(), location).ok_or("it redirected to an address Keylo won't follow")?;
            continue;
        }
        if !status.is_success() {
            return Err(format!("the site answered {}", status.as_u16()));
        }
        return Ok((target.uri.to_string(), response));
    }
    Err("it redirected too many times".into())
}

fn read_capped(response: &mut ureq::http::Response<ureq::Body>, cap: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    response
        .body_mut()
        .with_config()
        .limit(cap + 1)
        .reader()
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "too large or cut off".to_string())?;
    check_size(bytes.len(), cap)?;
    Ok(bytes)
}

fn check_size(len: usize, cap: u64) -> Result<(), String> {
    if len as u64 > cap {
        return Err("too large".into());
    }
    if len == 0 {
        return Err("empty".into());
    }
    Ok(())
}

/// A resolver that keeps only public internet addresses (see the module docs). An address on this
/// machine, its link, or a private network is refused.
#[derive(Debug)]
struct PublicOnly;

impl ureq::unversioned::resolver::Resolver for PublicOnly {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let found = ureq::unversioned::resolver::DefaultResolver::default().resolve(uri, config, timeout)?;
        let addrs: Vec<SocketAddr> = found.iter().copied().collect();
        let keep = public_addrs(uri.host().unwrap_or(""), addrs)
            .map_err(|why| ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, why)))?;
        let mut out = self.empty();
        for a in keep {
            out.push(a);
        }
        Ok(out)
    }
}

/// Of `addrs`, the public ones; errs, saying why, when none is left.
fn public_addrs(host: &str, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    let (keep, refused): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| is_public(a.ip()));
    if !keep.is_empty() {
        return Ok(keep);
    }
    match refused.first() {
        Some(a) => Err(format!("'{host}' points to {} (this machine or a private network)", a.ip())),
        None => Err(format!("'{host}' didn't resolve to any address")),
    }
}

/// Whether `ip` is on the public internet: not this machine, its link (169.254/16, fe80::/10:
/// cloud metadata), a private network (10/8, 172.16/12, 192.168/16, 100.64/10, 198.18/15,
/// fc00::/7), unspecified, multicast or broadcast. An IPv4 address carried in IPv6 (mapped, NAT64,
/// 6to4) counts as that IPv4 address. (The same lines as `egress::reach` in the egress-address
/// change; this can use that once both are on main.)
pub fn is_public(ip: IpAddr) -> bool {
    let v4 = |a: Ipv4Addr| {
        let o = a.octets();
        !(a.is_loopback()
            || a.is_link_local()
            || a.is_unspecified()
            || a.is_broadcast()
            || a.is_multicast()
            || a.is_private()
            || o[0] == 0
            || o[0] >= 240
            || (o[0] == 100 && (o[1] & 0xc0) == 64)
            || (o[0] == 198 && (o[1] & 0xfe) == 18))
    };
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            if let Some(m) = a.to_ipv4_mapped() {
                return v4(m);
            }
            let s = a.segments();
            let embedded = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            if s[0] == 0x64 && s[1] == 0xff9b {
                return v4(embedded(s[6], s[7]));
            }
            if s[0] == 0x2002 {
                return v4(embedded(s[1], s[2]));
            }
            if a == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) {
                return false;
            }
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfec0)
        }
    }
}

// ---------------------------------------------------------------------------- pure parts

/// What an image's bytes say it is. SVG and anything else are refused.
pub fn sniff(bytes: Vec<u8>) -> Result<Image, String> {
    let b = &bytes[..];
    let mime = if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        "image/gif"
    } else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        "image/webp"
    } else if b.len() >= 6 && b[..4] == [0, 0, 1, 0] && u16::from_le_bytes([b[4], b[5]]) > 0 {
        "image/x-icon"
    } else {
        let head = String::from_utf8_lossy(&b[..b.len().min(512)]).to_ascii_lowercase();
        if head.contains("<svg") {
            return Err("SVG images aren't supported. Use a PNG, JPEG, GIF, WebP or ICO image.".into());
        }
        return Err("That isn't a PNG, JPEG, GIF, WebP or ICO image.".into());
    };
    Ok(Image { mime, bytes })
}

/// Decodes a downloaded picture (its type already judged by [`sniff`]) and draws it again, fitted
/// into a transparent [`ICON_SIDE`] square (aspect kept, centred, at most 2× enlarged), as a new PNG.
/// Pictures over [`MAX_SIDE`] pixels a side, or that would take over [`MAX_DECODE`] to unpack (a
/// "decompression bomb"), are refused before they're decoded. Only the first frame of an
/// animation is kept.
pub fn redraw(picture: &Image) -> Result<Image, String> {
    use image::{imageops, ImageFormat, ImageReader, Limits};
    let unreadable = || "That picture couldn't be read.".to_string();
    let format = match picture.mime {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/gif" => ImageFormat::Gif,
        "image/webp" => ImageFormat::WebP,
        "image/x-icon" => ImageFormat::Ico,
        _ => return Err(unreadable()),
    };
    let mut reader = ImageReader::with_format(std::io::Cursor::new(&picture.bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODE);
    reader.limits(limits);
    let decoded = reader.decode().map_err(|_| unreadable())?.into_rgba8();
    let (w, h) = decoded.dimensions();
    if w == 0 || h == 0 {
        return Err(unreadable());
    }
    let side = ICON_SIDE as f32;
    let scale = (side / w as f32).min(side / h as f32).min(2.0);
    let (nw, nh) = (((w as f32 * scale).round() as u32).clamp(1, ICON_SIDE), ((h as f32 * scale).round() as u32).clamp(1, ICON_SIDE));
    let resized = imageops::resize(&decoded, nw, nh, imageops::FilterType::Lanczos3);
    let mut canvas = image::RgbaImage::new(ICON_SIDE, ICON_SIDE);
    imageops::overlay(&mut canvas, &resized, ((ICON_SIDE - nw) / 2) as i64, ((ICON_SIDE - nh) / 2) as i64);
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(canvas)
        .write_to(&mut std::io::Cursor::new(&mut out), ImageFormat::Png)
        .map_err(|_| unreadable())?;
    Ok(Image { mime: "image/png", bytes: out })
}

/// From an ICO file, the largest picture: as a PNG when it's stored as one, otherwise as an ICO
/// holding just that picture (which the app's web view decodes). None if the file is malformed.
pub fn best_ico_entry(ico: &[u8]) -> Option<Image> {
    let count = u16::from_le_bytes([*ico.get(4)?, *ico.get(5)?]) as usize;
    let mut best: Option<(u32, u16, &[u8], &[u8])> = None;
    for i in 0..count {
        let e = ico.get(6 + i * 16..6 + i * 16 + 16)?;
        let side = |v: u8| if v == 0 { 256u32 } else { v as u32 };
        let area = side(e[0]) * side(e[1]);
        let bpp = u16::from_le_bytes([e[6], e[7]]);
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let Some(data) = ico.get(offset..offset.checked_add(size)?) else { continue };
        if best.is_none_or(|(a, b, _, _)| (area, bpp) > (a, b)) {
            best = Some((area, bpp, e, data));
        }
    }
    let (_, _, entry, data) = best?;
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(Image { mime: "image/png", bytes: data.to_vec() });
    }
    let mut out = Vec::with_capacity(22 + data.len());
    out.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&entry[..12]);
    out.extend_from_slice(&22u32.to_le_bytes());
    out.extend_from_slice(data);
    Some(Image { mime: "image/x-icon", bytes: out })
}

/// An icon a page links to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconLink {
    pub href: String,
    /// The largest side it declares (`sizes="180x180"`); apple-touch-icon defaults to 180.
    pub size: u32,
    pub touch: bool,
    pub png: bool,
}

/// The `<link rel="icon" | "shortcut icon" | "apple-touch-icon">` tags in `html`, best first:
/// largest, then apple-touch-icon or PNG. SVG icons (by type or extension) and `mask-icon` are left
/// out. Plain string scanning, no HTML engine.
pub fn icon_links(html: &str) -> Vec<IconLink> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<link") {
        let start = from + i + 5;
        let end = lower[start..].find('>').map_or(lower.len(), |e| start + e);
        from = end;
        if !lower[start..].starts_with(|c: char| c.is_ascii_whitespace() || c == '/') {
            continue;
        }
        let attrs = attributes(&html[start..end]);
        let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        let rel = get("rel").unwrap_or("").to_ascii_lowercase();
        let rels: Vec<&str> = rel.split_ascii_whitespace().collect();
        let touch = rels.iter().any(|r| *r == "apple-touch-icon" || *r == "apple-touch-icon-precomposed");
        if !touch && !rels.contains(&"icon") {
            continue;
        }
        let Some(href) = get("href").map(decode_entities).filter(|h| !h.trim().is_empty()) else { continue };
        let kind = get("type").unwrap_or("").to_ascii_lowercase();
        let path = href.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
        if kind.contains("svg") || path.ends_with(".svg") || path.ends_with(".svgz") || href.trim_start().starts_with("data:") {
            continue;
        }
        let declared = get("sizes")
            .unwrap_or("")
            .split_ascii_whitespace()
            .filter_map(|s| {
                let (w, h) = s.to_ascii_lowercase().split_once('x').map(|(w, h)| (w.to_string(), h.to_string()))?;
                Some(w.parse::<u32>().ok()?.max(h.parse::<u32>().ok()?))
            })
            .max();
        let png = kind == "image/png" || path.ends_with(".png");
        let size = declared.unwrap_or(if touch { 180 } else if png { 32 } else { 16 });
        out.push(IconLink { href: href.trim().to_string(), size, touch, png });
    }
    out.sort_by(|a, b| (b.size, b.touch || b.png).cmp(&(a.size, a.touch || a.png)));
    out
}

/// `name=value` pairs of a tag's inside, names lowercased; values quoted with " or ', or bare.
fn attributes(tag: &str) -> Vec<(String, String)> {
    let b = tag.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let ns = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        if ns == i {
            i += 1;
            continue;
        }
        let name = tag[ns..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                let vs = i + 1;
                let ve = b[vs..].iter().position(|&c| c == q).map_or(b.len(), |p| vs + p);
                value = tag[vs..ve].to_string();
                i = ve + 1;
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = tag[vs..i].to_string();
            }
        }
        out.push((name, value));
    }
    out
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#47;", "/")
        .replace("&#x2F;", "/")
        .replace("&#x2f;", "/")
}

/// `href` resolved against the page `base` (an https URL), as an https URL; None for any other
/// scheme (http, data:, javascript:…) or an address that isn't valid.
pub fn resolve(base: &str, href: &str) -> Option<String> {
    let href = href.trim();
    let href = href.split('#').next().unwrap_or("");
    let base = egress::target(base).ok()?;
    let origin = format!("https://{}", base.uri.authority()?.as_str());
    let joined = if let Some(rest) = href.strip_prefix("//") {
        format!("https://{rest}")
    } else if let Some(colon) = href.find(':').filter(|&c| !href[..c].contains(['/', '?'])) {
        if !href[..colon].eq_ignore_ascii_case("https") {
            return None;
        }
        format!("https{}", &href[colon..])
    } else if href.starts_with('/') {
        format!("{origin}{href}")
    } else if href.starts_with('?') {
        format!("{origin}{}{href}", base.path)
    } else if href.is_empty() {
        return None;
    } else {
        let dir = &base.path[..base.path.rfind('/').map_or(0, |i| i + 1)];
        format!("{origin}{dir}{href}")
    };
    let t = https_target(&joined).ok()?;
    Some(t.uri.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_of(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(w, h, image::Rgba([200, 30, 30, 255])))
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn redraws_a_picture_as_a_fresh_square_png() {
        // A wide picture with junk hidden after its end: it comes back as a new 128×128 PNG, centred,
        // and the junk is gone.
        let mut bytes = png_of(64, 32);
        bytes.extend_from_slice(b"<script>alert(1)</script>");
        let out = redraw(&sniff(bytes).unwrap()).unwrap();
        assert_eq!(out.mime, "image/png");
        assert!(!out.bytes.windows(8).any(|w| w == b"<script>"));
        let back = image::load_from_memory(&out.bytes).unwrap().into_rgba8();
        assert_eq!(back.dimensions(), (ICON_SIDE, ICON_SIDE));
        assert_eq!(back.get_pixel(64, 64)[3], 255, "the picture fills the middle");
        assert_eq!(back.get_pixel(64, 2)[3], 0, "letterboxed with transparency");
    }

    #[test]
    fn refuses_pictures_too_big_to_unpack() {
        assert!(redraw(&sniff(png_of(MAX_SIDE + 1, 1)).unwrap()).is_err());
        assert!(redraw(&sniff(png_of(MAX_SIDE, 1)).unwrap()).is_ok());
    }

    #[test]
    fn refuses_a_picture_that_only_starts_right() {
        let mut bytes = png_of(8, 8);
        bytes.truncate(40);
        assert!(redraw(&sniff(bytes).unwrap()).is_err());
    }


    #[test]
    fn finds_icon_links_best_first() {
        let html = r#"<html><head>
            <link rel="stylesheet" href="/a.css">
            <link rel="shortcut icon" href="/favicon.ico">
            <LINK REL='icon' type='image/png' sizes='32x32' href='/i/32.png'>
            <link rel=icon href=/i/192.png sizes=192x192>
            <link rel="apple-touch-icon" href="/touch.png?v=2&amp;x=1">
            <link rel="icon" type="image/svg+xml" href="/logo.svg">
            <link rel="mask-icon" href="/mask.svg" color="black">
            <linkfoo rel="icon" href="/nope.png">
        </head></html>"#;
        let links = icon_links(html);
        let hrefs: Vec<&str> = links.iter().map(|l| l.href.as_str()).collect();
        assert_eq!(hrefs, ["/i/192.png", "/touch.png?v=2&x=1", "/i/32.png", "/favicon.ico"]);
    }

    #[test]
    fn a_touch_icon_or_png_wins_a_tie() {
        let links = icon_links(r#"<link rel="icon" href="/a.ico" sizes="180x180"><link rel="apple-touch-icon" href="/t.png">"#);
        assert_eq!(links[0].href, "/t.png");
    }

    #[test]
    fn resolves_relative_addresses_to_https() {
        let base = "https://example.com/app/login?next=1";
        assert_eq!(resolve(base, "/favicon.png").as_deref(), Some("https://example.com/favicon.png"));
        assert_eq!(resolve(base, "img/i.png").as_deref(), Some("https://example.com/app/img/i.png"));
        assert_eq!(resolve(base, "../i.png").as_deref(), Some("https://example.com/i.png"));
        assert_eq!(resolve(base, "//cdn.example.net/i.png").as_deref(), Some("https://cdn.example.net/i.png"));
        assert_eq!(resolve(base, "HTTPS://cdn.example.net/i.png#x").as_deref(), Some("https://cdn.example.net/i.png"));
        assert_eq!(resolve(base, "?icon=1").as_deref(), Some("https://example.com/app/login?icon=1"));
    }

    #[test]
    fn refuses_other_schemes() {
        let base = "https://example.com/";
        assert_eq!(resolve(base, "http://example.com/i.png"), None);
        assert_eq!(resolve(base, "data:image/png;base64,AAAA"), None);
        assert_eq!(resolve(base, "javascript:alert(1)"), None);
        assert_eq!(resolve(base, "https://user:pw@example.com/i.png"), None);
        assert_eq!(resolve(base, "file:///etc/passwd"), None);
        assert!(https_target("http://example.com/i.png").is_err());
        assert!(fetch_image("http://example.com/i.png").unwrap_err().contains("https://"));
    }

    #[test]
    fn takes_the_host_of_a_website_field() {
        assert_eq!(site_host("https://Example.com/login?x=1").as_deref(), Some("example.com"));
        assert_eq!(site_host("example.com").as_deref(), Some("example.com"));
        assert_eq!(site_host("http://example.com").as_deref(), Some("example.com"));
        assert_eq!(site_host(""), None);
        assert_eq!(site_host("ftp://example.com"), None);
        assert_eq!(site_host("https://a@example.com"), None);
    }

    #[test]
    fn knows_images_by_their_bytes_and_refuses_svg() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest".to_vec()).unwrap().mime, "image/png");
        assert_eq!(sniff(vec![0xff, 0xd8, 0xff, 0xe0]).unwrap().mime, "image/jpeg");
        assert_eq!(sniff(b"GIF89a..".to_vec()).unwrap().mime, "image/gif");
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 ".to_vec()).unwrap().mime, "image/webp");
        assert_eq!(sniff(vec![0, 0, 1, 0, 1, 0]).unwrap().mime, "image/x-icon");
        assert!(sniff(b"<?xml version='1.0'?><svg xmlns='http://www.w3.org/2000/svg'/>".to_vec()).unwrap_err().contains("SVG"));
        assert!(sniff(b"<html>not an image</html>".to_vec()).is_err());
        assert!(sniff(Vec::new()).is_err());
    }

    #[test]
    fn size_limits() {
        assert!(check_size(MAX_SITE_ICON as usize, MAX_SITE_ICON).is_ok());
        assert!(check_size(MAX_SITE_ICON as usize + 1, MAX_SITE_ICON).is_err());
        assert!(check_size(0, MAX_SITE_ICON).is_err());
    }

    fn ico(entries: &[(u8, u16, &[u8])]) -> Vec<u8> {
        let mut head = vec![0, 0, 1, 0];
        head.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        let mut offset = 6 + 16 * entries.len();
        let mut data = Vec::new();
        for (side, bpp, bytes) in entries {
            head.extend_from_slice(&[*side, *side, 0, 0, 1, 0]);
            head.extend_from_slice(&bpp.to_le_bytes());
            head.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            head.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += bytes.len();
            data.extend_from_slice(bytes);
        }
        head.extend(data);
        head
    }

    #[test]
    fn picks_the_largest_ico_picture() {
        let png = b"\x89PNG\r\n\x1a\nbig";
        let best = best_ico_entry(&ico(&[(16, 32, b"small-bmp"), (0, 32, png), (32, 32, b"mid-bmp")])).unwrap();
        assert_eq!(best, Image { mime: "image/png", bytes: png.to_vec() });
        let only_bmp = best_ico_entry(&ico(&[(16, 32, b"aaaa"), (48, 32, b"bbbbbb")])).unwrap();
        assert_eq!(only_bmp.mime, "image/x-icon");
        assert!(only_bmp.bytes.ends_with(b"bbbbbb") && only_bmp.bytes[4] == 1 && only_bmp.bytes[6] == 48);
        // An entry pointing past the end is skipped; nothing left is None.
        assert_eq!(best_ico_entry(&[0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0, 99, 0, 0, 0, 22, 0, 0, 0]), None);
    }

    #[test]
    fn only_public_addresses() {
        for s in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1",
            "fe80::1", "fd00:ec2::254", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:c0a8:0101::1", "224.0.0.1"] {
            assert!(!is_public(s.parse().unwrap()), "{s}");
        }
        for s in ["93.184.216.34", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public(s.parse().unwrap()), "{s}");
        }
    }

    /// "localhost" resolves to this machine, so the request is refused before any connection.
    #[test]
    fn refuses_a_name_that_points_at_this_machine() {
        let err = get(&agent(), "https://localhost:9/").unwrap_err();
        assert!(err.contains("this machine"), "{err}");
        let err = get(&agent(), "https://127.0.0.1:9/").unwrap_err();
        assert!(err.contains("this machine"), "{err}");
        assert_eq!(site_icon("localhost").unwrap_err(), "Couldn't get an icon from localhost.");
    }

    /// Needs the network: `cargo test -p keylo-core -- --ignored site_icon::`.
    #[test]
    #[ignore = "needs the network"]
    fn gets_real_site_icons() {
        for site in ["github.com", "https://www.wikipedia.org/wiki/x", "rust-lang.org"] {
            let image = site_icon(site).unwrap_or_else(|e| panic!("{site}: {e}"));
            assert!(!image.bytes.is_empty(), "{site}");
            eprintln!("{site}: {} {} bytes", image.mime, image.bytes.len());
        }
    }
}
