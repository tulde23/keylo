"""Makes the browser extension's icons and its store images (Chrome Web Store, Edge Add-ons, Firefox AMO).

How to regenerate (Windows, Microsoft Edge installed, Python with Pillow):

    python browser/store/make-images.py

It writes:
  browser/extension/icons/16.png, 48.png, 64.png, 96.png   (32.png and 128.png are kept as they are)
  browser/store/images/icon-128.png        Chrome store icon: 96x96 artwork, 16 px transparent padding
  browser/store/images/logo-300.png        Edge Add-ons logo
  browser/store/images/icon-64.png, icon-32.png   Firefox AMO
  browser/store/images/promo-small-440x280.png, promo-marquee-1400x560.png   promo tiles (Edge's
      large 1400x560 promo uses the marquee file)
  browser/store/images/screenshot-*.png    1280x800 screenshots

The logo comes from site/public/favicon.svg. The screenshots show the extension's real pages
(menu.html, popup.html, popup.css, view.js), copied to a temp folder with a small stand-in for the
`chrome` extension API that answers with made-up demo data (shaped like the background worker's
replies). Each Keylo view is rendered on its own (at the screenshots' scale, with a transparent
background), then placed where the extension shows it (under a field, under the toolbar button, or at
the top right of the page) on a fictional site (Acme Cloud, acme.example) inside a plain browser
window. Everything renders in headless Edge with a throwaway profile; nothing talks to the Keylo app.
"""
import base64, io, json, pathlib, shutil, subprocess, tempfile

from PIL import Image

REPO = pathlib.Path(__file__).resolve().parents[2]
EXT = REPO / 'browser/extension'
OUT = REPO / 'browser/store/images'
LOGO = REPO / 'site/public/favicon.svg'
EDGE = r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
TAGLINE = 'Your logins, filled only on the right site.'
W, H, SCALE = 1024, 640, 1.25  # the screenshots' window, in CSS pixels; the PNGs are 1280x800

TMP = pathlib.Path(tempfile.mkdtemp(prefix='keylo-store-'))


def shoot(html_or_url, w, h, out, scale=1, transparent=False):
    """Renders an HTML page (or a file: URL) at w x h CSS pixels (times `scale`) to the PNG `out`."""
    url = html_or_url
    if not url.startswith('file:'):
        page = TMP / (out.stem + '.html')
        page.write_text(html_or_url, encoding='utf-8')
        url = page.as_uri()
    args = [EDGE, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', f'--user-data-dir={TMP / "profile"}',
            f'--force-device-scale-factor={scale}', f'--window-size={w},{h}', '--virtual-time-budget=5000',
            '--blink-settings=preferredColorScheme=1', f'--screenshot={out}', url]
    if transparent:
        args.insert(1, '--default-background-color=00000000')
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    im = Image.open(out)
    im.load()
    if not transparent:  # the stores want screenshots and tiles without an alpha channel
        im.convert('RGB').save(out, optimize=True)
    return im


def data_uri(p, mime):
    return f'data:{mime};base64,' + base64.b64encode(pathlib.Path(p).read_bytes()).decode()


MARK = data_uri(LOGO, 'image/svg+xml')

# ---------------------------------------------------------------- icons


def icons():
    big = shoot(f'<html><body style="margin:0"><img src="{MARK}" style="display:block;width:1024px;height:1024px">',
                1024, 1024, TMP / 'logo-1024.png', transparent=True).convert('RGBA')
    fit = lambda s: big.resize((s, s), Image.LANCZOS)
    for s in (16, 48, 64, 96):  # same drawing (and padding) as the existing 32.png and 128.png
        fit(s).save(EXT / f'icons/{s}.png', optimize=True)
    fit(64).save(OUT / 'icon-64.png', optimize=True)
    fit(32).save(OUT / 'icon-32.png', optimize=True)
    fit(300).save(OUT / 'logo-300.png', optimize=True)
    # Chrome's store icon: the artwork itself fills 96x96, centered in 128x128.
    art = big.crop(big.getchannel('A').getbbox())
    k = 96 / max(art.size)
    art = art.resize((round(art.width * k), round(art.height * k)), Image.LANCZOS)
    icon = Image.new('RGBA', (128, 128), (0, 0, 0, 0))
    icon.alpha_composite(art, ((128 - art.width) // 2, (128 - art.height) // 2))
    icon.save(OUT / 'icon-128.png', optimize=True)


# ---------------------------------------------------------------- the extension's pages, with demo data

# Replies shaped like background.js's (pageLogins, generate, saveAct, passkeyAct), per demo scene.
VERIFIER = 'Windows Hello'
ACME = {'ok': True, 'fillable': True, 'site': 'acme.example', 'warning': None, 'verifier': VERIFIER, 'frame': None, 'passkeys': [],
        'logins': [{'name': 'Web/Acme Cloud', 'title': 'Acme Cloud', 'username': 'alex@example.com', 'site': 'acme.example', 'hasCode': True, 'last': True},
                   {'name': 'Work/Acme Cloud (team admin)', 'title': 'Acme Cloud (team admin)', 'username': 'admin@northwind.example', 'site': 'acme.example', 'hasCode': False}]}
MAIL = {**ACME, 'site': 'mail.northwind.example',
        'logins': [{'name': 'Web/Northwind Mail', 'title': 'Northwind Mail', 'username': 'alex@example.com', 'site': 'northwind.example', 'hasCode': True},
                   {'name': 'Family/Northwind Mail', 'title': 'Northwind Mail', 'username': 'family@example.com', 'site': 'northwind.example', 'hasCode': False}]}
SCENES = {
    'signin': {'logins': ACME},
    'popup': {'logins': MAIL, 'field': {'ok': True, 'hasField': True, 'minLength': 0, 'maxLength': 0, 'rules': '', 'pattern': ''}},
    'signup': {'logins': {**ACME, 'logins': []}, 'generate': {'ok': True, 'password': 'qT7v#Rk2m!Zx9w-Lp4h&', 'bits': 129}},
    'save': {'save-info': {'ok': True, 'offer': 'save', 'name': 'acme.example', 'to': None, 'site': 'acme.example', 'locked': False, 'username': 'alex@example.com'}},
    'passkey': {'passkey-info': {'ok': True, 'kind': 'create', 'site': 'acme.example', 'rpId': 'acme.example', 'userName': 'alex@example.com',
                                 'displayName': 'Alex', 'passkeys': [], 'existing': None, 'verifier': VERIFIER}},
}

STUB = '''"use strict";
// Demo stand-in for the extension API: canned replies to view.js's requests.
(() => {
  const scene = SCENES[new URLSearchParams(location.search).get("demo")] || {};
  window.chrome = {
    runtime: {
      id: "demo",
      lastError: undefined,
      getURL: (p) => p,
      sendMessage(msg, cb) {
        const reply = msg.action in scene ? scene[msg.action] : { ok: true };
        setTimeout(() => cb && cb(reply), 0);
      },
    },
    storage: { local: { get: async () => ({}) }, onChanged: { addListener() {} } },
  };
  // For the screenshot: the view at its real width (the frame's or the popup's), and nothing painted
  // past its own box (the gradient stops the body's background from filling the window).
  const css = document.createElement("style");
  css.textContent = "html { width: 340px; background-image: linear-gradient(transparent, transparent); }";
  document.head.append(css);
})();
'''


def views():
    """Renders each Keylo view used below. Returns {scene: (PNG data URI, height in CSS px)}."""
    ext = extension_copy()
    out = {}
    for scene, page, query, scale in [('signin', 'menu.html', 'mode=login', SCALE), ('popup', 'popup.html', '', SCALE),
                                      ('signup', 'menu.html', 'mode=suggest&min=12', SCALE), ('save', 'menu.html', 'mode=save', SCALE),
                                      ('passkey', 'menu.html', 'mode=passkey&kind=create', SCALE), ('promo', 'menu.html', 'mode=login', 1.5)]:
        url = f'{(ext / page).as_uri()}?{query}&demo={"signin" if scene == "promo" else scene}'
        im = shoot(url, 600, 600, TMP / f'view-{scene}.png', scale, transparent=True).convert('RGBA')
        im = im.crop((0, 0, round(340 * scale), im.getchannel('A').getbbox()[3]))  # the view's own box
        buf = io.BytesIO()
        im.save(buf, 'PNG')
        out[scene] = ('data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode(), im.height / scale)
    return out


def extension_copy():
    """A copy of the extension with the demo stub loaded before its scripts. Returns its folder."""
    ext = TMP / 'extension'
    shutil.copytree(EXT, ext)
    (ext / 'stub.js').write_text(f'const SCENES = {json.dumps(SCENES)};\n' + STUB, encoding='utf-8')
    for name in ('menu.html', 'popup.html'):
        p = ext / name
        p.write_text(p.read_text(encoding='utf-8').replace('<script src="fields.js">', '<script src="stub.js"></script>\n  <script src="fields.js">'), encoding='utf-8')
    return ext


# ---------------------------------------------------------------- the browser window and the demo site


CSS = '''
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; overflow: hidden; font: 14px/1.45 "Segoe UI", system-ui, sans-serif; color: #1f2430; }
.win { position: absolute; inset: 0; display: flex; flex-direction: column; background: #dfe3ea; }
.tabs { height: 34px; display: flex; align-items: flex-end; padding: 0 10px; gap: 4px; }
.tab { height: 28px; width: 220px; background: #f7f8fa; border-radius: 8px 8px 0 0; display: flex; align-items: center; gap: 8px; padding: 0 12px; font-size: 12px; }
.fav { width: 14px; height: 14px; border-radius: 4px; flex: none; }
.bar { height: 42px; background: #f7f8fa; display: flex; align-items: center; gap: 10px; padding: 0 12px; border-bottom: 1px solid #d6dae2; }
.nav { width: 18px; height: 18px; border-radius: 50%; border: 2px solid #9aa1ad; opacity: .55; }
.url { flex: 1; height: 30px; border-radius: 15px; background: #e9ecf1; display: flex; align-items: center; gap: 8px; padding: 0 14px; font-size: 13px; color: #3b4150; }
.url b { font-weight: 400; color: #1f2430; }
.lock { width: 10px; height: 12px; border: 2px solid #5b6270; border-radius: 3px; position: relative; top: 2px; }
.lock::before { content: ""; position: absolute; left: 0; top: -8px; width: 6px; height: 7px; border: 2px solid #5b6270; border-bottom: 0; border-radius: 5px 5px 0 0; }
.ext { width: 30px; height: 30px; border-radius: 7px; display: grid; place-items: center; }
.ext.on { background: #e4e0f3; }
.dots { width: 4px; height: 16px; background: radial-gradient(circle, #8a909c 1.6px, transparent 2px) 0 0/4px 6px; }
.page { position: relative; flex: 1; overflow: hidden; }
.acme { position: absolute; inset: 0; background: #f3f6f9; }
.top { height: 54px; background: #fff; border-bottom: 1px solid #e3e8ee; display: flex; align-items: center; gap: 10px; padding: 0 28px; font-weight: 600; }
.brand { width: 26px; height: 26px; border-radius: 8px; background: linear-gradient(135deg, #0f9f8f, #0b7285); position: relative; }
.brand::after { content: ""; position: absolute; left: 6px; top: 9px; width: 14px; height: 8px; border-radius: 6px; background: #fff; }
.card { position: absolute; left: 60px; top: 84px; width: 380px; background: #fff; border-radius: 14px; border: 1px solid #e3e8ee;
        box-shadow: 0 8px 26px rgba(20, 40, 60, .07); padding: 28px 28px 24px; }
.card h1 { margin: 0 0 4px; font-size: 22px; font-weight: 650; }
.card p { margin: 0 0 18px; color: #66707e; font-size: 13px; }
label { display: block; font-size: 12.5px; font-weight: 600; margin: 0 0 6px; color: #3b4352; }
.in { position: relative; height: 40px; border: 1px solid #cfd6de; border-radius: 9px; background: #fff; margin-bottom: 14px; padding: 0 12px; display: flex; align-items: center; color: #1f2430; }
.in.focus { border-color: #0b7285; box-shadow: 0 0 0 3px rgba(11, 114, 133, .16); }
.in .ph { color: #9aa3ae; }
.caret { width: 1px; height: 18px; background: #1f2430; margin-left: 1px; }
.go { height: 40px; border-radius: 9px; background: #0b7285; color: #fff; font-weight: 600; display: grid; place-items: center; margin-top: 6px; }
.small { margin-top: 14px; font-size: 12.5px; color: #66707e; text-align: center; }
.small a { color: #0b7285; text-decoration: none; font-weight: 600; }
/* The Keylo mark in a field: the same look as inline.js's. */
.kmark { position: absolute; right: 8px; top: 8px; width: 22px; height: 22px; border: 1px solid #e3e1ee; border-radius: 6px; background: #fff;
         display: grid; place-items: center; box-shadow: 0 1px 2px rgba(0,0,0,.12); }
/* Keylo's popover frame: the same width, corners and shadow as inline.js's and passkey-bridge.js's. */
.kframe { position: absolute; width: 340px; border-radius: 14px; z-index: 5; box-shadow: 0 14px 34px rgba(29, 27, 38, 0.16), 0 2px 6px rgba(29, 27, 38, 0.08); }
.popup { position: absolute; right: 8px; top: 6px; width: 340px; z-index: 5; border-radius: 8px;
         box-shadow: 0 12px 32px rgba(20, 20, 40, .22), 0 0 0 1px rgba(20, 20, 40, .08); }
.side { position: absolute; left: 480px; top: 84px; right: 40px; color: #66707e; }
.blk { background: #fff; border: 1px solid #e3e8ee; border-radius: 12px; padding: 16px 18px; margin-bottom: 14px; }
.blk h3 { margin: 0 0 6px; font-size: 14px; color: #1f2430; }
.ln { height: 8px; border-radius: 4px; background: #e6ebf0; margin: 8px 0; }
.btnp { display: inline-block; padding: 8px 14px; border-radius: 8px; background: #0b7285; color: #fff; font-weight: 600; font-size: 13px; }
'''

FRAME_JS = '''
// The popover under a field opens 6 px below it, at its left edge, or above it when there's no room
// below (as inline.js places it; 640 is the window height, as headless Edge reports a smaller
// innerHeight while the page loads).
addEventListener("DOMContentLoaded", () => {
  const f = document.querySelector("[data-anchor]"), a = document.querySelector(".in.focus");
  if (!f || !a) return;
  const r = a.getBoundingClientRect(), p = f.offsetParent.getBoundingClientRect(), h = parseFloat(f.style.height);
  f.style.left = (r.left - p.left) + "px";
  f.style.top = (r.bottom + 6 + h <= 640 ? r.bottom + 6 : Math.max(p.top + 8, r.top - h - 6)) - p.top + "px";
});
'''


def window(url, title, page, toolbar_on=False):
    ext_icon = data_uri(EXT / 'icons/32.png', 'image/png')
    return f'''<!DOCTYPE html><html><head><meta charset="utf-8"><style>{CSS}</style><script>{FRAME_JS}</script></head><body>
    <div class="win">
      <div class="tabs"><div class="tab"><span class="fav brand" style="width:14px;height:14px;border-radius:4px"></span>{title}</div></div>
      <div class="bar"><span class="nav"></span><span class="nav"></span>
        <div class="url"><span class="lock"></span><b>{url}</b></div>
        <span class="ext{' on' if toolbar_on else ''}" title="Keylo"><img src="{ext_icon}" width="18" height="18"></span><span class="dots"></span></div>
      <div class="page"><div class="acme">
        <div class="top"><span class="brand"></span>Acme Cloud</div>
        {page}
      </div></div>
    </div></body></html>'''


def field(label, value='', ph='', focus=False, mark=False):
    mark_html = f'<span class="kmark"><img src="{data_uri(EXT / "icons/32.png", "image/png")}" width="16" height="16"></span>' if mark else ''
    text = value or f'<span class="ph">{ph}</span>'
    caret = '<span class="caret"></span>' if focus and value else ''
    return f'<label>{label}</label><div class="in{" focus" if focus else ""}">{text}{caret}{mark_html}</div>'


def screenshots(v):
    def keylo(scene, cls='kframe', style='', anchor=False):
        src, height = v[scene]
        return f'<img class="{cls}"{" data-anchor" if anchor else ""} style="height:{height}px;{style}" src="{src}" alt="">'
    side = '''<div class="side"><div class="blk"><h3>Acme Cloud</h3><div class="ln" style="width:90%"></div><div class="ln" style="width:70%"></div></div>
              <div class="blk"><div class="ln" style="width:80%"></div><div class="ln" style="width:60%"></div><div class="ln" style="width:75%"></div></div></div>'''

    # 1. The popover under the email field of a sign-in page.
    signin = f'''<div class="card"><h1>Sign in</h1><p>Welcome back to Acme Cloud.</p>
        {field('Email', ph='you@example.com', focus=True, mark=True)}{field('Password', ph='Password')}
        <div class="go">Sign in</div><div class="small">New here? <a>Create an account</a></div></div>
        {keylo('signin', anchor=True)}{side}'''
    shoot(window('acme.example/sign-in', 'Sign in · Acme Cloud', signin), W, H, OUT / 'screenshot-1-inline-menu.png', SCALE)

    # 2. The toolbar popup on another site's sign-in page.
    mail = f'''<div class="card"><h1>Northwind Mail</h1><p>Sign in to read your mail.</p>
        {field('Email address', ph='name@example.com')}{field('Password', ph='Password')}
        <div class="go">Sign in</div></div>{side.replace('Acme Cloud', 'Northwind Mail')}
        {keylo('popup', 'popup')}'''
    shoot(window('mail.northwind.example/login', 'Northwind Mail', mail, toolbar_on=True).replace('Acme Cloud</div>', 'Northwind</div>', 1),
          W, H, OUT / 'screenshot-2-popup.png', SCALE)

    # 3. A suggested password under the password field of a sign-up form.
    signup = f'''<div class="card" style="top:60px"><h1 style="margin-bottom:10px">Create your account</h1>
        {field('Email', 'alex@example.com')}{field('Choose a password', ph='At least 12 characters', focus=True, mark=True)}
        <div class="go">Create account</div></div>
        {keylo('signup', anchor=True)}{side}'''
    shoot(window('acme.example/sign-up', 'Create account · Acme Cloud', signup), W, H, OUT / 'screenshot-3-suggest-password.png', SCALE)

    # 4. Keylo's offer to save the login you just signed in with, at the top right of the page.
    home = '''<div style="position:absolute;left:60px;top:84px;width:560px"><h1 style="margin:0 0 6px;font-size:26px">Welcome back, Alex</h1>
        <p style="margin:0 0 22px;color:#66707e">Here's what's new in your workspace.</p>
        <div class="blk"><h3>Projects</h3><div class="ln" style="width:85%"></div><div class="ln" style="width:65%"></div><div class="ln" style="width:72%"></div></div>
        <div class="blk"><h3>Storage</h3><div class="ln" style="width:55%;background:#b7e0e6"></div><div class="ln" style="width:90%"></div></div>
        <div class="blk"><h3>Activity</h3><div class="ln" style="width:78%"></div><div class="ln" style="width:60%"></div></div></div>'''
    save = home + keylo('save', style='right:12px;top:12px')
    shoot(window('acme.example/home', 'Home · Acme Cloud', save), W, H, OUT / 'screenshot-4-save-after-sign-in.png', SCALE)

    # 5. Keylo's window when the site asks to make a passkey.
    passkey = '''<div style="position:absolute;left:60px;top:84px;width:560px"><h1 style="margin:0 0 6px;font-size:26px">Security</h1>
        <p style="margin:0 0 22px;color:#66707e">Choose how you sign in to Acme Cloud.</p>
        <div class="blk"><h3>Passkeys</h3><p style="margin:0 0 12px">Sign in with your fingerprint, face or device PIN instead of a password.</p>
          <span class="btnp">Add a passkey</span></div>
        <div class="blk"><h3>Password</h3><div class="ln" style="width:60%"></div></div>
        <div class="blk"><h3>Two-step verification</h3><div class="ln" style="width:70%"></div></div></div>'''
    passkey += keylo('passkey', style='right:12px;top:12px')
    shoot(window('acme.example/settings/security', 'Security · Acme Cloud', passkey), W, H, OUT / 'screenshot-5-passkey.png', SCALE)


# ---------------------------------------------------------------- promo tiles


def promo(v):
    bg = 'background: radial-gradient(120% 140% at 0% 0%, #A855F7 0%, #7C3AED 45%, #5B21B6 80%, #4C1D95 100%);'
    base = f'''<!DOCTYPE html><html><head><meta charset="utf-8"><style>
      html, body {{ margin: 0; height: 100%; overflow: hidden; {bg} color: #fff; font-family: "Segoe UI Variable Display", "Segoe UI", system-ui, sans-serif; }}
      .chip {{ background: #fff; display: grid; place-items: center; box-shadow: 0 10px 30px rgba(30, 10, 70, .35); }}
      h1 {{ margin: 0; font-weight: 700; letter-spacing: -0.02em; line-height: 1; }}
      p {{ margin: 0; color: #EDE9FE; font-weight: 450; }}
    </style></head><body>'''
    small = base + f'''<div style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;gap:14px;text-align:center">
        <div style="display:flex;align-items:center;gap:16px"><div class="chip" style="width:76px;height:76px;border-radius:20px">
        <img src="{MARK}" width="62" height="62"></div><h1 style="font-size:56px">Keylo</h1></div>
        <p style="font-size:19px;max-width:360px">{TAGLINE}</p></div></body></html>'''
    shoot(small, 440, 280, OUT / 'promo-small-440x280.png')
    marquee = base + f'''<div style="position:absolute;left:120px;top:0;bottom:0;display:flex;flex-direction:column;justify-content:center;gap:26px">
        <div style="display:flex;align-items:center;gap:26px"><div class="chip" style="width:128px;height:128px;border-radius:32px">
        <img src="{MARK}" width="104" height="104"></div><h1 style="font-size:104px">Keylo</h1></div>
        <p style="font-size:34px;max-width:620px;line-height:1.25">{TAGLINE}</p></div>
        <img src="{v['promo'][0]}" alt="" style="position:absolute;right:120px;top:50%;width:{340 * 1.5}px;transform:translateY(-50%);
          border-radius:{14 * 1.5}px;box-shadow:0 24px 60px rgba(30,10,70,.45)"></body></html>'''
    shoot(marquee, 1400, 560, OUT / 'promo-marquee-1400x560.png')


if __name__ == '__main__':
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        icons()
        v = views()
        screenshots(v)
        promo(v)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    for p in sorted([*OUT.glob('*.png'), *(EXT / 'icons').glob('*.png')]):
        print(p.relative_to(REPO), Image.open(p).size)
