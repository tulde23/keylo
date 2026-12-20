// Icon images: uploaded, pasted or downloaded pictures used as icons. Each is resized here to fit a
// 128×128 transparent square (aspect ratio kept, centred, never cropped, at most 2× enlarged),
// then stored by Rust as icons/{hash}.png and named "img" + hash.
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

const CANVAS = 128;

export const isImageIcon = (icon: string | null | undefined): icon is string =>
  !!icon && /^img[0-9a-f]{32}$/i.test(icon);

// ---------------------------------------------------------------------------- display

const cache = new Map<string, Promise<string | null>>();

function load(name: string): Promise<string | null> {
  let p = cache.get(name);
  if (!p) {
    p = invoke<string | null>("icon_image", { name }).catch(() => null);
    cache.set(name, p);
  }
  return p;
}

/** The data: URL of an icon image (null while loading, or if the file is gone). */
export function useIconImage(icon: string | null | undefined): string | null {
  return useIconImageInfo(icon).url;
}

const darkCache = new Map<string, Promise<boolean>>();

/**
 * Whether a picture is a dark mark on a clear background (most of its edge is see-through and what
 * it draws is dark), so it would vanish on a dark screen. Looked at once per icon, on a small copy.
 * The picture is one Keylo made (icons are stored as its own PNGs), not a site's original file.
 */
function isDarkMark(name: string, url: string): Promise<boolean> {
  let p = darkCache.get(name);
  if (!p) {
    p = new Promise<boolean>((resolve) => {
      const img = new Image();
      img.onerror = () => resolve(false);
      img.onload = () => {
        const N = 32;
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = N;
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx) return resolve(false);
        ctx.drawImage(img, 0, 0, N, N);
        const px = ctx.getImageData(0, 0, N, N).data;
        let edge = 0, edgeClear = 0, inked = 0, light = 0;
        for (let y = 0; y < N; y++) {
          for (let x = 0; x < N; x++) {
            const i = (y * N + x) * 4;
            const a = px[i + 3];
            if (x === 0 || y === 0 || x === N - 1 || y === N - 1) { edge++; if (a < 40) edgeClear++; }
            if (a >= 40) {
              inked++;
              // Relative luminance (0–255), weighted by how solid the pixel is.
              light += (0.2126 * px[i] + 0.7152 * px[i + 1] + 0.0722 * px[i + 2]);
            }
          }
        }
        resolve(inked > 0 && edgeClear / edge > 0.6 && light / inked < 90);
      };
      img.src = url;
    });
    darkCache.set(name, p);
  }
  return p;
}

/** An icon image's data: URL, and whether it's a dark mark that needs a light backing in dark mode. */
export function useIconImageInfo(icon: string | null | undefined): { url: string | null; dark: boolean } {
  const [info, setInfo] = useState<{ url: string | null; dark: boolean }>({ url: null, dark: false });
  useEffect(() => {
    let live = true;
    setInfo({ url: null, dark: false });
    if (isImageIcon(icon)) {
      load(icon).then(async (url) => {
        const dark = url ? await isDarkMark(icon, url) : false;
        if (live) setInfo({ url, dark });
      });
    }
    return () => { live = false; };
  }, [icon]);
  return info;
}

// ---------------------------------------------------------------------------- import

function decode(src: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error("That isn't an image Keylo can read."));
    img.src = src;
  });
}

function readAsDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(new Error("Couldn't read that file."));
    reader.readAsDataURL(blob);
  });
}

/** Resizes an image (a data: URL) to the 128×128 icon PNG; returns the PNG as base64. */
async function toIconPng(dataUrl: string): Promise<string> {
  const img = await decode(dataUrl);
  const w = img.naturalWidth || CANVAS, h = img.naturalHeight || CANVAS;
  const scale = Math.min(CANVAS / w, CANVAS / h, 2);
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = CANVAS;
  const ctx = canvas.getContext("2d")!;
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(img, (CANVAS - w * scale) / 2, (CANVAS - h * scale) / 2, w * scale, h * scale);
  return canvas.toDataURL("image/png").split(",")[1];
}

async function store(dataUrl: string): Promise<string> {
  const name = await invoke<string>("save_icon_image", { png: await toIconPng(dataUrl) });
  cache.delete(name);
  return name;
}

/** A picked or pasted file; returns the icon name. */
export async function importImageFile(file: Blob): Promise<string> {
  if (file.type && !file.type.startsWith("image/")) throw new Error("That file isn't an image.");
  if (file.size > 5 * 1024 * 1024) throw new Error("That image is too large (the most is 5 MB).");
  return store(await readAsDataUrl(file));
}

/** An image address (downloaded by Keylo, not the web view); returns the icon name. */
export async function importImageUrl(url: string): Promise<string> {
  const trimmed = url.trim();
  const dataUrl = trimmed.startsWith("data:image/") ? trimmed : await invoke<string>("fetch_image", { url: trimmed });
  return store(dataUrl);
}

/**
 * A website's own icon (found and downloaded by Keylo, only when the person asks, for this one
 * site); returns the icon name.
 */
export async function importSiteIcon(site: string): Promise<string> {
  return store(await invoke<string>("site_icon", { site }));
}

/** The host of a website address or a bare name ("https://Example.com/x" → "example.com"), or null. */
export function hostOf(address: string): string | null {
  const a = address.trim();
  if (!a) return null;
  try {
    const u = new URL(a.includes("://") ? a : `https://${a}`);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    return host.includes(".") ? host : null;
  } catch {
    return null;
  }
}

/** The distinct hosts of website fields (each may hold several addresses, one per line). */
export function sitesOf(values: (string | null | undefined)[]): string[] {
  const out: string[] = [];
  for (const v of values) {
    for (const line of (v ?? "").split(/\r?\n/)) {
      const h = hostOf(line);
      if (h && !out.includes(h)) out.push(h);
    }
  }
  return out;
}

/** The hosts named by egress rules ("[METHODS ]host[:port][/path]"; "*.x.com" gives "x.com"). */
export function ruleHosts(rules: string[]): string[] {
  return sitesOf(rules.map((r) => (r.trim().split(/\s+/).pop() ?? "").replace(/^\*\./, "")));
}
