"""Renders the App Store product page artwork (header, search results, universal) with headless Edge.

header-5244x2950 and search-results-5244x2950 lead with open source and privacy, using the screenshots in
app-store/ipad-13-inch and app-store/iphone-6.3-inch. The older three use the first screenshot set.

Builds each image as an HTML page from the screenshots in app-store/ and the logo, then screenshots it
at Apple's exact size. Key art stays inside Apple's safe area for each size; --guides outlines it.

Usage (Windows, Microsoft Edge installed):  python mobile/store-art/make-product-page-art.py [--guides]
Writes mobile/store-art/app-store/product-page/*.png.
"""
import base64, pathlib, subprocess, sys

repo = pathlib.Path(__file__).resolve().parents[2]
out = repo / 'mobile/store-art/app-store/product-page'
guides = '--guides' in sys.argv
out.mkdir(parents=True, exist_ok=True)
shots = repo / 'mobile/store-art/app-store'

def data(p, mime='image/png'):
    return f'data:{mime};base64,' + base64.b64encode(pathlib.Path(p).read_bytes()).decode()

IPAD = data(shots / 'ipad-2-list.png')
PHONE = data(shots / 'iphone-3-one-time-code.png')
MARK = data(repo / 'site/public/favicon.svg', 'image/svg+xml')
EDGE = r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'

# name, canvas, safe area (x, y, w, h), with tagline
ASSETS = [
    ('universal-5244x2950', (5244, 2950), (1921, 660, 1402, 962), False),
    ('header-3840x1646', (3840, 1646), (1097, 493, 1646, 661), False),
    ('search-results-3840x2560', (3840, 2560), (836, 765, 2168, 1030), True),
]

def devices(h):
    """An iPad (portrait) with an iPhone in front, fitted to height h. Returns (html, width)."""
    ih = h * 0.96; iw = ih * 2064 / 2752
    ph = h * 0.80; pw = ph * 1320 / 2868
    over = pw * 0.42                      # how far the phone hangs past the iPad's right edge
    w = iw + over
    ipad_b, phone_b = ih * 0.025, ph * 0.035
    html = f'''
    <div style="position:relative;width:{w}px;height:{h}px">
      <div class="dev" style="left:0;top:0;width:{iw}px;height:{ih}px;border-radius:{ih*0.045}px;padding:{ipad_b}px">
        <img src="{IPAD}" style="border-radius:{ih*0.03}px">
      </div>
      <div class="dev" style="left:{w-pw}px;top:{h-ph}px;width:{pw}px;height:{ph}px;border-radius:{ph*0.11}px;padding:{phone_b}px">
        <img src="{PHONE}" style="border-radius:{ph*0.085}px">
      </div>
    </div>'''
    return html, w

for name, (W, H), (sx, sy, sw, sh), tagline in ASSETS:
    if tagline:
        dh = sh
        dev, dw = devices(dh)
        fs = sh * 0.13
        inner = f'''<div style="display:flex;align-items:center;gap:{sw*0.06}px;height:100%;justify-content:center">
          {dev}
          <div style="color:#F4F1FF;font-size:{fs}px;font-weight:650;line-height:1.08;letter-spacing:-0.01em">
            Your secrets,<br><span style="color:#C4B5FD">in hand.</span>
            <div style="font-size:{fs*0.36}px;font-weight:450;color:#A9A3BF;margin-top:{fs*0.35}px;letter-spacing:0">
              Passwords, codes and keys, locked on your device.</div>
          </div></div>'''
    else:
        dev, dw = devices(sh)
        inner = f'<div style="display:flex;justify-content:center;height:100%">{dev}</div>'
    # Background only: dimmed phones fanning out beside the safe area, fading toward the edges.
    flank = ''
    if not tagline:
        ph = sh * 0.80; pw = ph * 1320 / 2868; gap = pw * 0.28
        cy = sy + sh - ph                     # bottoms line up with the hero phone
        left = ['iphone-4-check-passwords.png', 'iphone-5-generator.png', 'iphone-2-list.png', 'iphone-1-lock.png']
        right = ['iphone-1-lock.png', 'iphone-2-list.png', 'iphone-5-generator.png', 'iphone-4-check-passwords.png']
        cx = sx + sw / 2
        for side, files in ((-1, left), (1, right)):
            for i, f in enumerate(files):
                x = cx + side * (dw / 2 + gap + i * (pw + gap)) - (pw if side < 0 else 0)
                if x + pw < 0 or x > W: continue
                op = max(0.10, 0.42 - i * 0.10)
                flank += (f'<div class="dev" style="left:{x}px;top:{cy}px;width:{pw}px;height:{ph}px;opacity:{op};'
                          f'border-radius:{ph*0.11}px;padding:{ph*0.035}px"><img src="{data(shots / f)}" '
                          f'style="border-radius:{ph*0.085}px"></div>')
    m = min(W, H)
    guide = f'<div style="position:absolute;left:{sx}px;top:{sy}px;width:{sw}px;height:{sh}px;outline:{m*0.003}px dashed #22d3ee;z-index:9"></div>' if guides else ''
    html = f'''<!DOCTYPE html><html><head><meta charset="utf-8"><style>
      html,body{{margin:0;width:{W}px;height:{H}px;overflow:hidden;background:#121019;
        font-family:"Segoe UI Variable Display","Segoe UI",system-ui,sans-serif}}
      .glow{{position:absolute;border-radius:50%;filter:blur({m*0.09}px)}}
      .dev{{position:absolute;box-sizing:border-box;background:#0B0A10;
        box-shadow:0 0 0 {m*0.0015}px #3B3550, 0 {m*0.02}px {m*0.06}px rgba(0,0,0,.6)}}
      .dev img{{display:block;width:100%;height:100%;object-fit:cover}}
    </style></head><body>
      <div class="glow" style="left:{W*0.08}px;top:{H*0.05}px;width:{W*0.5}px;height:{H*0.75}px;background:rgba(124,58,237,.55)"></div>
      <div class="glow" style="left:{W*0.5}px;top:{H*0.35}px;width:{W*0.45}px;height:{H*0.6}px;background:rgba(147,51,234,.38)"></div>
      <div class="glow" style="left:{W*0.3}px;top:{H*0.7}px;width:{W*0.4}px;height:{H*0.4}px;background:rgba(76,70,110,.45)"></div>
      <img src="{MARK}" style="position:absolute;width:{H*1.3}px;left:{W*0.62}px;top:{-H*0.12}px;opacity:.07;transform:rotate(-12deg)">
      <img src="{MARK}" style="position:absolute;width:{H*0.9}px;left:{-H*0.25}px;top:{H*0.35}px;opacity:.05;transform:rotate(18deg)">
      {flank}
      <div style="position:absolute;left:{sx}px;top:{sy}px;width:{sw}px;height:{sh}px">{inner}</div>
      {guide}
    </body></html>'''
    page = out / f'{name}.html'
    page.write_text(html, encoding='utf-8')
    png = out / f'{name}{"-guides" if guides else ""}.png'
    subprocess.run([EDGE, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=1',
                    f'--window-size={W},{H}', f'--screenshot={png}', page.as_uri()], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    page.unlink()
    print(png)

# ---------------------------------------------------------------------------------------------------
# Open source and privacy art: one 5244 x 2950 image for the product page header and one for search
# results. Apple shows only the safe area everywhere (1402 x 962 at 1921, 660), so the message lives
# inside it; the rest of the canvas adds the screens and the supporting points where there's room.
W, H = 5244, 2950
SX, SY, SW, SH = 1921, 660, 1402, 962
new = shots / 'ipad-13-inch'
newp = shots / 'iphone-6.3-inch'
CHECK = ('<svg viewBox="0 0 24 24" width="{s}" height="{s}" fill="none" stroke="#C4B5FD" stroke-width="2.6" '
         'stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>')

def device(src, x, y, h, aspect, phone, extra=''):
    w = h * aspect
    r, pad, ir = (h * 0.11, h * 0.035, h * 0.085) if phone else (h * 0.045, h * 0.025, h * 0.03)
    return (f'<div class="dev" style="left:{x}px;top:{y}px;width:{w}px;height:{h}px;border-radius:{r}px;'
            f'padding:{pad}px;{extra}"><img src="{data(src)}" style="border-radius:{ir}px"></div>')

IPAD_A, PHONE_A = 2064 / 2752, 1206 / 2622

def pills(items, fs):
    return ''.join(f'<span style="display:inline-flex;align-items:center;gap:{fs*0.35}px;padding:{fs*0.42}px {fs*0.8}px;'
                   f'border-radius:{fs*2}px;background:rgba(196,181,253,.12);border:{fs*0.06}px solid rgba(196,181,253,.35);'
                   f'color:#EDE9FE;font-size:{fs}px;font-weight:550;white-space:nowrap">{CHECK.format(s=fs*1.05)}{t}</span>'
                   for t in items)

def shell(body):
    m = min(W, H)
    guide = (f'<div style="position:absolute;left:{SX}px;top:{SY}px;width:{SW}px;height:{SH}px;'
             f'outline:{m*0.003}px dashed #22d3ee;z-index:9"></div>') if guides else ''
    return f'''<!DOCTYPE html><html><head><meta charset="utf-8"><style>
      html,body{{margin:0;width:{W}px;height:{H}px;overflow:hidden;background:#121019;
        font-family:"Segoe UI Variable Display","Segoe UI",system-ui,sans-serif}}
      .glow{{position:absolute;border-radius:50%;filter:blur({m*0.09}px)}}
      .dev{{position:absolute;box-sizing:border-box;background:#0B0A10;
        box-shadow:0 0 0 {m*0.0015}px #3B3550, 0 {m*0.02}px {m*0.06}px rgba(0,0,0,.6)}}
      .dev img{{display:block;width:100%;height:100%;object-fit:cover}}
    </style></head><body>
      <div class="glow" style="left:{W*0.18}px;top:{H*0.08}px;width:{W*0.5}px;height:{H*0.75}px;background:rgba(124,58,237,.5)"></div>
      <div class="glow" style="left:{W*0.45}px;top:{H*0.35}px;width:{W*0.45}px;height:{H*0.6}px;background:rgba(147,51,234,.34)"></div>
      <img src="{MARK}" style="position:absolute;width:{H*1.3}px;left:{W*0.66}px;top:{-H*0.14}px;opacity:.06;transform:rotate(-12deg)">
      <img src="{MARK}" style="position:absolute;width:{H*0.9}px;left:{-H*0.2}px;top:{H*0.4}px;opacity:.05;transform:rotate(18deg)">
      {body}{guide}
    </body></html>'''

def shoot(name, html):
    page = out / f'{name}.html'
    page.write_text(html, encoding='utf-8')
    png = out / f'{name}{"-guides" if guides else ""}.png'
    subprocess.run([EDGE, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--force-device-scale-factor=1',
                    f'--window-size={W},{H}', f'--screenshot={png}', page.as_uri()], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    page.unlink()
    print(png)

# Header: the promise and the app side by side in the safe area; more screens fan out beside it.
dh = SH * 0.84
ih, ph = dh, dh * 0.80
iw, pw = ih * IPAD_A, ph * PHONE_A
devw = iw + pw * 0.42
dx = SX + SW - devw - SW * 0.02
body = (device(new / 'ipad-1-secrets.png', dx, SY + (SH - dh) / 2, ih, IPAD_A, False)
        + device(newp / 'iphone-2-github.png', dx + devw - pw, SY + (SH - dh) / 2 + dh - ph, ph, PHONE_A, True))
fs = SH * 0.075
body += f'''<div style="position:absolute;left:{SX + SW*0.03}px;top:{SY}px;width:{SW - devw - SW*0.07}px;height:{SH}px;
  display:flex;flex-direction:column;justify-content:center;color:#F4F1FF">
  <div style="font-size:{fs}px;font-weight:700;line-height:1.08;letter-spacing:-0.015em;white-space:nowrap">Open source.<br>
    <span style="color:#C4B5FD">Private by design.</span></div>
  <div style="font-size:{fs*0.4}px;line-height:1.4;color:#B7B0CC;margin-top:{fs*0.4}px">
    No account. No Keylo server. No tracking. Your passwords are encrypted on your devices, and anyone can read the code.</div>
</div>'''
flank_l = ['iphone-3-passwords.png', 'iphone-5-profile.png', 'iphone-1-list.png']
flank_r = ['iphone-4-folders.png', 'iphone-1-list.png', 'iphone-3-passwords.png']
fp = SH * 0.80; fw = fp * PHONE_A; gap = fw * 0.25; fy = SY + (SH - dh) / 2 + dh - fp
for i, f in enumerate(flank_l):
    body += device(newp / f, SX - (i + 1) * (fw + gap), fy, fp, PHONE_A, True, f'opacity:{max(0.12, 0.42 - i*0.12)}')
for i, f in enumerate(flank_r):
    body += device(newp / f, SX + SW + gap + i * (fw + gap), fy, fp, PHONE_A, True, f'opacity:{max(0.12, 0.42 - i*0.12)}')
shoot('header-5244x2950', shell(body))

# Search results: the promise up front, as a short list, with the iPad and iPhone behind it on wider crops.
fs = SH * 0.12
pf = SH * 0.046
side_h = SH * 1.45
body = (device(new / 'ipad-4-passwords.png', SX - side_h * IPAD_A - SW * 0.06, SY + SH / 2 - side_h / 2, side_h, IPAD_A, False, 'opacity:.55')
        + device(newp / 'iphone-2-github.png', SX + SW + SW * 0.06, SY + SH / 2 - side_h * 0.42, side_h * 0.84, PHONE_A, True, 'opacity:.55'))
body += f'''<div style="position:absolute;left:{SX}px;top:{SY}px;width:{SW}px;height:{SH}px;display:flex;flex-direction:column;
  align-items:center;justify-content:center;text-align:center;color:#F4F1FF">
  <img src="{MARK}" style="width:{SH*0.17}px;margin-bottom:{SH*0.035}px">
  <div style="font-size:{fs}px;font-weight:700;line-height:1.02;letter-spacing:-0.015em">Your passwords.<br>
    <span style="color:#C4B5FD">Nobody else's.</span></div>
  <div style="display:flex;flex-wrap:wrap;justify-content:center;gap:{pf*0.55}px {pf*0.5}px;margin-top:{SH*0.06}px;max-width:{SW*0.98}px">
    {pills(["Open source (MIT)", "No account", "No tracking", "Encrypted on your device"], pf)}
  </div>
</div>'''
shoot('search-results-5244x2950', shell(body))
