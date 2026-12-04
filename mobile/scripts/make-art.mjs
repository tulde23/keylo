#!/usr/bin/env node
/**
 * Renders every PNG of the phone app's art from the Keylo mark (app/public/keylo.svg):
 * the app icons (iOS light/dark/tinted, Android adaptive layers, web favicon), the native splash
 * image, and the store art in mobile/store-art/ (not bundled).
 *
 *   node scripts/make-art.mjs
 *
 * Rasterised with @resvg/resvg-js: a self-contained renderer with no browser or system graphics
 * stack, so the same SVG gives the same pixels on any machine. (Only the feature graphic's text
 * depends on the fonts installed; it asks for Segoe UI, then SF Pro, then any sans-serif.)
 */
import { Resvg } from '@resvg/resvg-js';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const MOBILE = join(dirname(fileURLToPath(import.meta.url)), '..');
const ASSETS = join(MOBILE, 'assets');
const STORE = join(MOBILE, 'store-art');
const LOGO = readFileSync(join(MOBILE, '..', 'app', 'public', 'keylo.svg'), 'utf8');

// The mark's insides (defs, clip paths, facets), placed anywhere through a nested <svg>.
const MARK_INNER = LOGO.replace(/^[\s\S]*?<svg[^>]*>/, '').replace(/<\/svg>\s*$/, '');
const PIECES = [...LOGO.matchAll(/<clipPath id="piece\d"><path d="([^"]+)"\/><\/clipPath>/g)].map((m) => m[1]);
if (PIECES.length !== 2) throw new Error('keylo.svg: expected two clip-path pieces');

/** Colours shared with the app (src/brand/). */
const SPLASH_BG = '#14121B';
const TILE = ['#2A2540', '#1B1A21'];

/** The full-colour mark, its 256-unit box drawn at (x, y) with side `size`. */
const mark = (x, y, size) =>
  `<svg x="${x}" y="${y}" width="${size}" height="${size}" viewBox="0 0 256 256">${MARK_INNER}</svg>`;

/** Both pieces as one flat shape (Android's themed icon, the tinted icon's silhouette). */
const silhouette = (x, y, size, fill) =>
  `<svg x="${x}" y="${y}" width="${size}" height="${size}" viewBox="0 0 256 256">${PIECES.map((d) => `<path fill="${fill}" d="${d}"/>`).join('')}</svg>`;

/** A CSS-style linear gradient (angle in degrees, 0 = upwards, clockwise) across a w x h box. */
function cssGradient(id, angle, w, h, stops) {
  const a = (angle * Math.PI) / 180;
  const dx = Math.sin(a);
  const dy = -Math.cos(a);
  const half = (Math.abs(w * dx) + Math.abs(h * dy)) / 2;
  const [cx, cy] = [w / 2, h / 2];
  const f = (n) => n.toFixed(2);
  return `<linearGradient id="${id}" gradientUnits="userSpaceOnUse" x1="${f(cx - dx * half)}" y1="${f(cy - dy * half)}" x2="${f(cx + dx * half)}" y2="${f(cy + dy * half)}">${stops
    .map((c, i) => `<stop offset="${i / (stops.length - 1)}" stop-color="${c}"/>`)
    .join('')}</linearGradient>`;
}

const tileBg = (w, h) => `<defs>${cssGradient('tile', 145, w, h, TILE)}</defs><rect width="${w}" height="${h}" fill="url(#tile)"/>`;

const doc = (w, h, body) => `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">${body}</svg>`;

/** The 145-degree dark tile with the mark's box at `ratio` of the side, centred (the approved icon "C"). */
const tile = (side, ratio) => {
  const m = Math.round(side * ratio);
  return doc(side, side, tileBg(side, side) + mark((side - m) / 2, (side - m) / 2, m));
};

const centred = (side, ratio, draw) => {
  const m = Math.round(side * ratio);
  return doc(side, side, draw((side - m) / 2, (side - m) / 2, m));
};

// iOS icons and the Play icon: the mark's box is 62% of the tile, as in the approved preview
// (a 112 px mark on a 180 px tile).
const ICON_RATIO = 112 / 180;
// Android adaptive layers are 108 dp, of which the launcher shows the middle 72 dp; the mark's box
// keeps the iOS proportion of that visible part. Its farthest corner is then ~20 dp from the
// centre, well inside the 33 dp safe circle.
const ADAPTIVE_RATIO = (ICON_RATIO * 72) / 108;

// Tinted (iOS 18): a light greyscale mark on black. Each facet keeps its own grey (its luminance,
// lifted), so the system tint still reads as the faceted mark.
function greyMark(x, y, size) {
  const grey = (hex) => {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
    const v = Math.min(1, 0.3 + 1.2 * (0.3 * r + 0.59 * g + 0.11 * b));
    const h = Math.round(v * 255).toString(16).padStart(2, '0');
    return `#${h}${h}${h}`;
  };
  const inner = MARK_INNER.replace(/fill="(#[0-9A-Fa-f]{6})"/g, (_, c) => `fill="${grey(c)}"`);
  return `<svg x="${x}" y="${y}" width="${size}" height="${size}" viewBox="0 0 256 256">${inner}</svg>`;
}

/** The feature graphic's violet aurora: blurred radial glows on the splash colour. */
function aurora(w, h) {
  const glows = [
    [0.3, 0.38, 0.4, 0.32, 'rgb(147,51,234)', 0.55],
    [0.72, 0.58, 0.36, 0.3, 'rgb(109,40,217)', 0.5],
    [0.5, 0.9, 0.5, 0.4, 'rgb(167,139,250)', 0.25],
  ];
  const defs = glows
    .map(
      ([, , , , c, o], i) =>
        `<radialGradient id="g${i}"><stop offset="0" stop-color="${c}" stop-opacity="${o}"/><stop offset="0.7" stop-color="${c}" stop-opacity="0"/></radialGradient>`,
    )
    .join('');
  const ells = glows
    .map(([x, y, rx, ry], i) => `<ellipse cx="${x * w}" cy="${y * h}" rx="${rx * w}" ry="${ry * h}" fill="url(#g${i})"/>`)
    .join('');
  return `<defs>${defs}<filter id="blur" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="18"/></filter></defs><rect width="${w}" height="${h}" fill="${SPLASH_BG}"/><g filter="url(#blur)">${ells}</g>`;
}

function featureGraphic() {
  const [w, h] = [1024, 500];
  const m = 220;
  const font = `font-family="Segoe UI, SF Pro Display, Helvetica Neue, Arial, sans-serif"`;
  const glow = `<radialGradient id="halo"><stop offset="0" stop-color="rgb(168,85,247)" stop-opacity="0.45"/><stop offset="0.6" stop-color="rgb(109,40,217)" stop-opacity="0.12"/><stop offset="1" stop-color="rgb(109,40,217)" stop-opacity="0"/></radialGradient>`;
  return doc(
    w,
    h,
    aurora(w, h) +
      `<defs>${glow}</defs><circle cx="${150 + m / 2}" cy="${h / 2}" r="${m * 0.95}" fill="url(#halo)"/>` +
      mark(150, (h - m) / 2, m) +
      `<text x="420" y="248" ${font} font-size="76" font-weight="700" fill="#F4F2FA" letter-spacing="1">Keylo <tspan fill="#C4B5FD" font-weight="400">Vault</tspan></text>` +
      `<text x="424" y="306" ${font} font-size="34" fill="#A9A3B8" letter-spacing="0.5">Your secrets, in hand.</text>`,
  );
}

// The native splash image: the mark's whole 256-unit box, 120 pt wide on screen, exactly as the
// intro draws it (src/brand/Intro.tsx), so the hand-off from native splash to intro is invisible.
// Android gets one file per density so nothing is resampled at build time; iOS gets the @3x size.
const SPLASH_PT = 120;
const DENSITIES = { mdpi: 1, hdpi: 1.5, xhdpi: 2, xxhdpi: 3, xxxhdpi: 4 };

const OUT = [
  ['assets/icon.png', tile(1024, ICON_RATIO), { opaque: true }],
  ['assets/icon-ios-dark.png', centred(1024, ICON_RATIO, (x, y, s) => mark(x, y, s))],
  [
    'assets/icon-ios-tinted.png',
    centred(1024, ICON_RATIO, (x, y, s) => `<rect width="1024" height="1024" fill="#000"/>` + greyMark(x, y, s)),
    { opaque: true },
  ],
  ['assets/android-icon-foreground.png', centred(1024, ADAPTIVE_RATIO, (x, y, s) => mark(x, y, s))],
  ['assets/android-icon-background.png', doc(1024, 1024, tileBg(1024, 1024)), { opaque: true }],
  ['assets/android-icon-monochrome.png', centred(1024, ADAPTIVE_RATIO, (x, y, s) => silhouette(x, y, s, '#FFFFFF'))],
  ['assets/favicon.png', centred(48, 1, (x, y, s) => mark(x, y, s))],
  ['assets/splash-icon.png', centred(SPLASH_PT * 3, 1, (x, y, s) => mark(x, y, s))],
  ...Object.entries(DENSITIES).map(([d, k]) => [
    `assets/splash/splash-icon-${d}.png`,
    centred(SPLASH_PT * k, 1, (x, y, s) => mark(x, y, s)),
  ]),
  ['store-art/play-icon-512.png', tile(512, ICON_RATIO)],
  ['store-art/play-feature-graphic-1024x500.png', featureGraphic(), { opaque: true }],
];

for (const [rel, svg, opts = {}] of OUT) {
  const resvg = new Resvg(svg, {
    // Opaque art gets a solid backdrop so the PNG has no transparent pixels to begin with.
    background: opts.opaque ? '#000000' : undefined,
    font: { loadSystemFonts: true, defaultFontFamily: 'Segoe UI' },
    shapeRendering: 2,
  });
  let png = resvg.render().asPng();
  if (opts.opaque) png = dropAlpha(png);
  const out = join(MOBILE, rel);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, png);
  console.log(`${rel}  ${resvg.width}x${resvg.height}${opts.opaque ? ' (no alpha)' : ''}`);
}

/**
 * Re-encodes an RGBA PNG as RGB (App Store icons must have no alpha channel). resvg always writes
 * RGBA, so decode its (unfiltered-by-us) IDAT with zlib, strip every fourth byte, and re-encode.
 */
function dropAlpha(png) {
  let off = 8;
  let w = 0;
  let h = 0;
  const idat = [];
  while (off < png.length) {
    const len = png.readUInt32BE(off);
    const type = png.toString('ascii', off + 4, off + 8);
    const data = png.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') {
      w = data.readUInt32BE(0);
      h = data.readUInt32BE(4);
      if (data[8] !== 8 || data[9] !== 6) throw new Error('expected 8-bit RGBA');
    } else if (type === 'IDAT') idat.push(data);
    off += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = w * 4 + 1;
  const rgba = Buffer.alloc(w * h * 4);
  // Undo the PNG row filters.
  for (let y = 0; y < h; y++) {
    const ft = raw[y * stride];
    for (let x = 0; x < w * 4; x++) {
      const v = raw[y * stride + 1 + x];
      const a = x >= 4 ? rgba[y * w * 4 + x - 4] : 0;
      const b = y > 0 ? rgba[(y - 1) * w * 4 + x] : 0;
      const c = x >= 4 && y > 0 ? rgba[(y - 1) * w * 4 + x - 4] : 0;
      let p;
      if (ft === 0) p = 0;
      else if (ft === 1) p = a;
      else if (ft === 2) p = b;
      else if (ft === 3) p = (a + b) >> 1;
      else {
        const pa = Math.abs(b - c);
        const pb = Math.abs(a - c);
        const pc = Math.abs(a + b - 2 * c);
        p = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
      }
      rgba[y * w * 4 + x] = (v + p) & 0xff;
    }
  }
  const rgb = Buffer.alloc(h * (w * 3 + 1));
  for (let y = 0; y < h; y++) {
    rgb[y * (w * 3 + 1)] = 0;
    for (let x = 0; x < w; x++) {
      const s = y * w * 4 + x * 4;
      const d = y * (w * 3 + 1) + 1 + x * 3;
      rgb[d] = rgba[s];
      rgb[d + 1] = rgba[s + 1];
      rgb[d + 2] = rgba[s + 2];
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr.set([8, 2, 0, 0, 0], 8);
  return Buffer.concat([png.subarray(0, 8), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(rgb, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td) >>> 0);
  return Buffer.concat([len, td, crc]);
}

function crc32(buf) {
  let c = ~0;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  }
  return ~c;
}
