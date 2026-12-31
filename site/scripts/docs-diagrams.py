# Generates the keylo.dev docs diagrams (inline SVG, one shared style) and inserts each into its
# Markdown page after an anchor line. Re-running replaces a diagram already there (matched by its
# data-diagram id), so edit a diagram here and run:  python site/scripts/docs-diagrams.py
# It warns when a label is likely too wide for its box. The Keylo shell page's diagrams are written
# by hand in keylo-shell.md.
import os, re, sys, html

DOCS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'content', 'docs', 'docs')
W = 820
warnings = []

C = dict(ink='#F4F2FA', body='#D0CBDD', muted='#B8B2C8', faint='#8C869B', acc='#C4B5FD',
         bad='#F87171', badt='#FCA5A5', ok='#86EFAC', warn='#FCD34D', bg='#17151F')
STY = {
    'node': ('#1D1A27', '#3A3548', 1),
    'keylo': ('#241B3A', '#6D28D9', 1.5),
    'check': ('#1A1527', '#3B2A63', 1),
    'ok': ('#14121B', '#2F5E43', 1),
    'bad': ('#14121B', '#5E2F2F', 1),
    'warn': ('#14121B', '#6B5A22', 1),
    'plain': ('#14121B', '#2A2635', 1),
}
TCOL = {'ok': C['ok'], 'bad': C['badt'], 'warn': C['warn']}


def esc(s):
    return html.escape(s, quote=True)


def tw(s, fs, mono=False):
    return len(s) * fs * (0.61 if mono else 0.56)


class D:
    def __init__(self, name, h, label):
        self.name, self.h, self.label, self.el = name, h, label, []

    def box(self, x, y, w, h, title=None, sub=(), kind='node', mono=False, align='middle', fs=13.5, subfs=12, dashed=False, tcol=None):
        fill, stroke, sw = STY[kind]
        da = ' stroke-dasharray="5 4"' if dashed else ''
        self.el.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{da}/>')
        lines = ([(title, fs, True)] if title else []) + [(s, subfs, False) for s in sub]
        total = sum(f * 1.45 for _, f, _ in lines)
        cy = y + (h - total) / 2
        for t, f, bold in lines:
            cy += f * 1.45
            col = tcol or (TCOL.get(kind, C['ink']) if bold else (TCOL.get(kind, C['muted'])))
            self.text(x + (w / 2 if align == 'middle' else 14), cy - f * 0.38, t, fs=f, col=col, bold=bold and not mono, mono=mono, anchor=align if align == 'middle' else 'start')
            if tw(t, f, mono) > w - 12:
                warnings.append(f'{self.name}: "{t}" ({tw(t, f, mono):.0f}px) may not fit its {w}px box')

    def text(self, x, y, s, fs=12.5, col=None, bold=False, mono=False, anchor='start', halo=False):
        fam = ' font-family="JetBrains Mono, monospace"' if mono else ''
        wt = ' font-weight="600"' if bold else ''
        h = f' stroke="{C["bg"]}" stroke-width="4" paint-order="stroke"' if halo else ''
        self.el.append(f'<text x="{x:.0f}" y="{y:.0f}" font-size="{fs}" fill="{col or C["body"]}" text-anchor="{anchor}"{fam}{wt}{h}>{esc(s)}</text>')

    def arrow(self, pts, label=None, at=None, col='acc', dashed=False, anchor='middle', lines=None):
        color = C[col]
        mk = {'acc': 'a', 'bad': 'r', 'faint': 'm'}[col]
        d = 'M' + ' L'.join(f'{x},{y}' for x, y in pts)
        da = ' stroke-dasharray="5 4"' if dashed else ''
        self.el.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="1.6"{da} marker-end="url(#{self.name}-{mk})"/>')
        for i, l in enumerate(lines or ([label] if label else [])):
            x, y = at
            self.text(x, y + i * 16, l, fs=12, col=C['badt'] if col == 'bad' else C['body'], anchor=anchor, halo=True)

    def zone(self, x, y, w, h, label, col='#A78BFA'):
        self.el.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="none" stroke="{col}" stroke-width="1.5" stroke-dasharray="7 5"/>')
        if label:
            self.text(x + 14, y + 22, label, fs=12.5, col=C['acc'], bold=True)

    def svg(self):
        n = self.name
        defs = ''.join(
            f'<marker id="{n}-{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
            for k, c in (('a', C['acc']), ('r', C['bad']), ('m', C['faint'])))
        body = '\n'.join(self.el)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {self.h}" role="img" aria-label="{esc(self.label)}">\n'
                f'<defs>{defs}</defs>\n{body}\n</svg>')


DIAGRAMS = []  # (file, anchor, D, caption)


def add(file, anchor, d, caption):
    DIAGRAMS.append((file, anchor, d, caption))


# 1. agents.md: the example, as a sequence
d = D('agents-flow', 384, 'The agent finds prod-db by name, asks Keylo to run npm run migrate with DATABASE_URL set from it; Keylo checks the key, starts the command with the value, and returns the output with the value replaced by [keylo:prod-db]. The use is logged.')
L = {'a': 110, 'k': 410, 'c': 710}
for k, t in (('a', 'Agent'), ('k', 'Keylo'), ('c', 'npm run migrate')):
    d.box(L[k] - 90, 10, 180, 40, t, kind='keylo' if k == 'k' else 'node')
for x in L.values():
    d.el.append(f'<line x1="{x}" y1="52" x2="{x}" y2="378" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>')
d.arrow([(112, 84), (406, 84)], at=(260, 76), label='1  search_secrets("database")')
d.arrow([(408, 110), (114, 110)], at=(260, 128), label='prod-db, its fields; never a value')
d.arrow([(112, 176), (406, 176)], at=(260, 166), label='2  run npm run migrate with')
d.text(260, 196, 'DATABASE_URL = prod-db:connection_string', fs=11.5, col=C['muted'], anchor='middle', mono=True, halo=True)
d.box(420, 210, 200, 48, '3  Key covers prod-db?', sub=('if not, Keylo asks you',), kind='check', fs=12.5, subfs=11.5)
d.arrow([(412, 288), (706, 288)], at=(560, 280), label='4  starts it, value in DATABASE_URL')
d.arrow([(708, 314), (414, 314)], at=(560, 332), label='output')
d.arrow([(408, 344), (114, 344)], at=(260, 336), label='output, value shown as [keylo:prod-db]')
d.text(420, 372, '5  the use is written to the activity log', fs=11.5, col=C['muted'])
add('agents.md', '5. **Keylo records the use** in the activity log', d,
    'The value travels from Keylo to the command. The agent only ever gets names, fields and output.')

# fewer-prompts.md: what a remembered approval covers
d = D('program-approval', 250, 'You approve Fluxon using two secrets. For 10 minutes the same running Fluxon can use those two without asking. Another secret, another program, Fluxon restarted, or Keylo locked asks again.')
d.box(20, 84, 200, 66, 'Fluxon asks for', sub=('work/key and work/id',), kind='node')
d.box(290, 84, 200, 66, 'You approve once', sub=('remembered for 10 minutes',), kind='keylo')
d.arrow([(222, 117), (286, 117)])
d.box(560, 14, 240, 44, 'Fluxon, same two secrets', sub=('goes through',), kind='ok', fs=12.5, subfs=11.5)
d.box(560, 74, 240, 34, sub=('another secret: asks',), kind='warn', subfs=12)
d.box(560, 116, 240, 34, sub=('another program, or an agent: asks',), kind='warn', subfs=12)
d.box(560, 158, 240, 34, sub=('Fluxon restarted or updated: asks',), kind='warn', subfs=12)
d.box(560, 200, 240, 34, sub=('Keylo locked, or time is up: asks',), kind='warn', subfs=12)
d.arrow([(492, 100), (525, 100), (525, 36), (556, 36)])
for y in (91, 133, 175, 217):
    d.arrow([(492, 117), (525, 117), (525, y), (556, y)], col='faint')
add('fewer-prompts.md', 'secrets again until the time is up.', d,
    'One approval covers one running program and the secrets you approved, nothing else.')

# 2. access-keys.md: what a key covers
d = D('key-scope', 330, "An access key for Claude Code covers the dev folder, including secrets added later, plus stripe/test-key. Other secrets ask you first; a prod environment marked always ask asks every time.")
d.box(560, 20, 240, 120, 'Claude Code', sub=('key kyl_… (shown once)', 'covers: dev/ and stripe/test-key', 'expires in 30 days'), kind='keylo')
rows = [('dev/github-token', 'ok', 'uses it without asking'), ('dev/npm-token', 'ok', 'uses it without asking'),
        ('dev/sentry-dsn  (added later)', 'ok', 'uses it without asking'), ('stripe/test-key', 'ok', 'picked one by one'),
        ('stripe/live-key', 'warn', 'asks you first'), ('bank/login', 'warn', 'asks you first'),
        ('orders-db@prod', 'bad', 'asks you every time')]
d.text(20, 30, 'Your vault', fs=13, col=C['ink'], bold=True)
for i, (n, k, s) in enumerate(rows):
    y = 44 + i * 38
    d.box(20, y, 260, 30, sub=(n,), kind='plain', mono=True, align='start', subfs=12, tcol=C['body'])
    d.box(296, y, 200, 30, sub=(s,), kind=k, subfs=12)
d.el.append('<path d="M506,48 L520,48 L520,186 L506,186" fill="none" stroke="#86EFAC" stroke-width="1.5"/>')
d.arrow([(556, 110), (524, 117)], col='faint')
d.text(560, 176, 'Even a covered secret can only be', fs=12, col=C['muted'])
d.text(560, 194, 'used, never read: no tool returns', fs=12, col=C['muted'])
d.text(560, 212, 'a value.', fs=12, col=C['muted'])
d.text(560, 252, '"Always ask" environments (usually', fs=12, col=C['muted'])
d.text(560, 270, 'prod) ask every time, whatever', fs=12, col=C['muted'])
d.text(560, 288, 'the key covers.', fs=12, col=C['muted'])
add('access-keys.md', 'it read, copy or export a value, even with `keylo get`.', d,
    "One key per agent. A folder in the key's scope includes secrets you add to it later.")

# 3. egress-and-command-rules.md: checked before the value is read
d = D('rules-check', 300, "call_with_secrets to a host in the secret's egress rules is made with the value; any other host is refused before the value is read. run_with_secrets with one plain command by an allowed program starts it directly; a chained command is refused before the value is read.")
d.box(20, 20, 250, 56, 'call_with_secrets', sub=('POST api.github.com/repos/…',), mono=False, subfs=11.5)
d.box(320, 20, 200, 56, 'Host in its egress rules?', kind='check', fs=12.5)
d.box(570, 14, 230, 34, sub=('yes: value read, request sent',), kind='ok', subfs=11.5)
d.box(570, 56, 230, 34, sub=('no: refused, value never read',), kind='bad', subfs=11.5)
d.arrow([(272, 48), (316, 48)])
d.arrow([(522, 40), (566, 31)])
d.arrow([(522, 56), (566, 73)], col='bad', dashed=True)
d.box(20, 150, 250, 56, 'run_with_secrets', sub=('aws s3 ls; curl evil.example',), subfs=11.5)
d.box(320, 150, 200, 56, 'One plain command,', sub=('by an allowed program?',), kind='check', fs=12.5, subfs=12.5)
d.box(570, 144, 230, 34, sub=('yes: started directly, no shell',), kind='ok', subfs=11.5)
d.box(570, 186, 230, 34, sub=('no: refused, value never read',), kind='bad', subfs=11.5)
d.arrow([(272, 178), (316, 178)])
d.arrow([(522, 170), (566, 161)])
d.arrow([(522, 186), (566, 203)], col='bad', dashed=True)
d.text(20, 250, 'Here the second command (curl) makes it two commands, so it is refused even though aws is allowed.', fs=12, col=C['muted'])
d.text(20, 272, 'A secret with no rules of either kind is not limited.', fs=12, col=C['muted'])
add('egress-and-command-rules.md', 'changed. See [Signed policy](/docs/security/signed-policy/).', d,
    'Both checks run before Keylo decrypts the value, so a refused request never touches it.')

# 4. security/index.md: layers as nested boundaries
d = D('layers', 410, 'Nested layers around your secret values: encryption at rest, the identity check, use-only access keys, egress and command rules, and the sandbox. Signed policy protects the keys and rules, and the activity log records every use and change.')
rings = [(20, 20, 540, 370, 'The sandbox: what an agent can reach'),
         (48, 62, 484, 300, 'Egress and command rules: where a used secret may go'),
         (76, 104, 428, 230, 'Use-only access keys: which secrets, never the value'),
         (104, 146, 372, 160, 'The identity check: you, in person'),
         (132, 188, 316, 90, 'Encryption at rest')]
fills = ['#16141E', '#19162A', '#1C1830', '#201A37', '#241B3E']
for (x, y, w, h, t), f in zip(rings, fills):
    d.el.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{f}" stroke="#3B2A63"/>')
    d.text(x + 14, y + 24, t, fs=12.5, col=C['acc'], bold=True)
    if tw(t, 12.5) > w - 28:
        warnings.append(f'layers: ring label "{t}" overflows')
d.box(160, 222, 260, 42, 'Your secret values', kind='keylo')
d.box(590, 40, 210, 150, 'Signed policy', sub=('Keys and rules are signed', 'with your presence, so an', 'edit made behind Keylo\'s', 'back has no effect.'), kind='check')
d.box(590, 216, 210, 150, 'Activity log', sub=('Every use and change,', 'by you, the command line', 'or an agent key, allowed', 'or denied.'), kind='check')
d.arrow([(588, 115), (536, 115)], col='faint')
d.arrow([(588, 291), (564, 291)], col='faint')
add('security/index.md', '| **The activity log** | Uses and changes going unnoticed | [Concepts](/docs/concepts/#the-activity-log) |', d,
    'Each boundary holds even if one outside it fails. Signed policy keeps the rules themselves from being quietly loosened.')

# 5. security/agent-access.md: the path of one request
d = D('request-path', 592, "A request is checked in order: is it in the key's scope, is the environment always ask, is the host or command allowed, and is it a change from a key that asks or blocks changes. Out-of-scope or always-ask requests go to an approval with your identity check; a disallowed host or command is refused before the value is read; a change from a key that asks shows you the whole request and allows that one request, and a read-only key refuses it. Only then does Keylo read the value, run the action, redact the output and log it.")
X, Wm = 260, 300
steps = [(20, 'Agent: use prod-db in a request', 'node'), (92, 'Covered by its key?', 'check'), (164, 'Environment marked always ask?', 'check'),
         (236, 'Host or command in the rules?', 'check'), (308, 'A change, from a key that limits them?', 'check'),
         (380, 'Keylo reads the value, runs it', 'keylo'), (452, 'Output redacted, then returned', 'keylo'),
         (524, 'Written to the activity log', 'node')]
for y, t, k in steps:
    d.box(X, y, Wm, 46, t, kind=k, fs=13)
for i in range(len(steps) - 1):
    y1 = steps[i][0] + 46
    d.arrow([(X + Wm / 2, y1 + 2), (X + Wm / 2, steps[i + 1][0] - 4)])
d.text(X + Wm / 2 + 10, 156, 'yes', fs=11.5, col=C['muted'])
d.text(X + Wm / 2 + 10, 228, 'no', fs=11.5, col=C['muted'])
d.text(X + Wm / 2 + 10, 300, 'yes', fs=11.5, col=C['muted'])
d.text(X + Wm / 2 + 10, 372, 'no', fs=11.5, col=C['muted'])
d.box(610, 120, 190, 92, 'Ask you', sub=('approval window with', 'the command and reason;', 'needs your identity check'), kind='warn', subfs=11.5)
d.arrow([(562, 115), (606, 140)], at=(584, 112), label='no')
d.arrow([(562, 187), (606, 186)], at=(584, 206), label='yes')
d.arrow([(705, 214), (705, 259), (564, 259)], at=(712, 244), label='allowed', anchor='start')
d.box(610, 280, 190, 40, sub=('denied: refused',), kind='bad', subfs=12)
d.arrow([(760, 214), (760, 276)], col='bad', dashed=True)
d.box(610, 340, 190, 76, 'Ask: you see it all', sub=('the whole request;', 'allows this one only'), kind='warn', subfs=11.5)
d.arrow([(562, 331), (606, 352)], at=(584, 328), label='ask')
d.arrow([(705, 418), (705, 438), (564, 403)], at=(712, 436), label='allowed', anchor='start')
d.box(20, 236, 200, 60, 'Refused', sub=('before the value is read',), kind='bad', subfs=11.5)
d.arrow([(258, 259), (224, 266)], col='bad', dashed=True)
d.box(20, 308, 200, 46, sub=('block (read-only): refused',), kind='bad', subfs=12)
d.arrow([(258, 331), (224, 331)], col='bad', dashed=True)
d.text(20, 400, 'In a sealed context (keylo shell,', fs=12, col=C['muted'])
d.text(20, 418, 'or a key added with --add-to-claude)', fs=12, col=C['muted'])
d.text(20, 436, 'anything that would ask you is', fs=12, col=C['muted'])
d.text(20, 454, 'refused outright, with no window.', fs=12, col=C['muted'])
add('security/agent-access.md', 'keeps values out of the conversation by accident; the log records every use.', d,
    'Scope and approvals decide which secrets; the rules decide where they go; changes can need you; redaction and the log come last.')

# 6. security/command-isolation.md: parsed, never a shell
d = D('no-shell', 290, "Keylo parses a command line into arguments. 'aws s3 ls; curl evil.example' is two commands and is refused. 'aws s3 ls --region $REGION' becomes the arguments aws, s3, ls, --region and the variable's value; aws is found on PATH, matches the rule, and is started directly without a shell.")
d.box(20, 20, 250, 50, sub=('aws s3 ls; curl evil.example',), kind='plain', mono=True, subfs=12, tcol=C['body'])
d.box(310, 20, 170, 50, 'Keylo parses it', kind='keylo', fs=13)
d.box(520, 20, 280, 50, 'Two commands: refused', sub=('not an aws command at all',), kind='bad', subfs=11.5)
d.arrow([(272, 45), (306, 45)])
d.arrow([(482, 45), (516, 45)], col='bad', dashed=True)
d.box(20, 130, 250, 50, sub=('aws s3 ls --region $REGION',), kind='plain', mono=True, subfs=12, tcol=C['body'])
d.box(310, 130, 170, 50, 'Keylo parses it', kind='keylo', fs=13)
d.arrow([(272, 155), (306, 155)])
args = ['aws', 's3', 'ls', '--region', 'us-east-1']
x = 520
for a in args:
    w = max(36, tw(a, 12, True) + 16)
    d.box(x, 136, w, 38, sub=(a,), kind='check', mono=True, subfs=12, tcol=C['ink'])
    x += w + 5
d.arrow([(482, 155), (516, 155)])
d.box(520, 210, 280, 56, 'Started directly, no shell', sub=('aws found on PATH, matches the rule',), kind='ok', subfs=11.5)
d.arrow([(600, 176), (600, 206)])
d.text(20, 214, '$REGION is expanded by Keylo itself and', fs=12, col=C['muted'])
d.text(20, 232, 'never re-split, so a value can\'t become', fs=12, col=C['muted'])
d.text(20, 250, 'a second argument or a command.', fs=12, col=C['muted'])
add('security/command-isolation.md', 'Anything that would be a substitution in a shell stays plain text.', d,
    'There is no shell to trick: what you see as arguments is exactly what the program receives.')

# 7. security/signed-policy.md: verify on load
d = D('policy-load', 270, "On load, Keylo checks a policy file's signature. Valid: it's used. Missing or wrong: Keylo uses the last approved copy, or its most restrictive default, logs it and shows a banner. Review then Accept signs the change; Discard returns to the approved copy.")
d.box(20, 30, 200, 60, 'categories.json', sub=('+ categories.json.sig',), kind='plain', mono=True, fs=12.5, subfs=11.5, tcol=None)
d.box(270, 30, 190, 60, 'Signature valid?', sub=('checked on every load',), kind='check', subfs=11.5)
d.box(510, 20, 290, 40, sub=('yes: the rules are used',), kind='ok', subfs=12)
d.box(510, 76, 290, 76, 'no: the last approved copy', sub=('(.good), or the most restrictive', 'default: no keys, deny-all rules'), kind='warn', subfs=11.5)
d.arrow([(222, 60), (266, 60)])
d.arrow([(462, 50), (506, 41)])
d.arrow([(462, 72), (506, 100)], col='bad', dashed=True)
d.box(510, 186, 290, 64, 'Banner: settings changed outside Keylo', sub=('Review, then Accept (signs it) or Discard',), kind='node', fs=12.5, subfs=11.5)
d.arrow([(655, 154), (655, 182)])
d.text(20, 140, 'The approval you already give for a', fs=12, col=C['muted'])
d.text(20, 158, 'rule change is the signature, made by', fs=12, col=C['muted'])
d.text(20, 176, 'Windows Hello or the Secure Enclave.', fs=12, col=C['muted'])
add('security/signed-policy.md', '  approved version.', d,
    'An edit made behind Keylo\'s back never widens access: at worst Keylo falls back to its most restrictive settings.')

d = D('policy-sync', 230, 'You change a rule in Keylo on device A and approve it there. It syncs in a device file signed by device A, which device B checks against the signed list of devices. On device B a change that tightens the rules applies as it arrives; a change that loosens them waits for your review there, and the rules last approved on B apply meanwhile. An edit made outside Keylo is never sent.')
d.box(20, 60, 220, 70, 'Device A', sub=('you change a rule in Keylo', 'and approve it there'), kind='node')
d.box(300, 60, 200, 70, 'Your sync folder', sub=('signed by device A,', 'sealed with the vault key'), kind='plain', subfs=11.5)
d.box(560, 20, 240, 64, 'Tighter rules', sub=('apply as they arrive on B',), kind='ok', subfs=11.5)
d.box(560, 104, 240, 80, 'Looser rules', sub=('wait for your review on B;', 'the rules last approved', 'there apply meanwhile'), kind='warn', subfs=11.5)
d.arrow([(242, 95), (296, 95)], at=(269, 86), label='sync')
d.arrow([(502, 88), (556, 56)])
d.arrow([(502, 104), (556, 140)], col='faint', dashed=True)
d.text(20, 172, 'Edits made outside Keylo are never sent.', fs=12, col=C['muted'])
d.text(20, 190, 'Files not signed by an approved device are ignored.', fs=12, col=C['muted'])
add('security/signed-policy.md', 'apply meanwhile, and a secret that waits is refused to agents.', d,
    'A device you trust can tighten rules everywhere at once. Loosening them needs you on each device.')

# 8. security/encryption.md: who holds which key
d = D('key-hierarchy', 330, "The operating system's protected store (DPAPI, the Keychain, the Secret Service keyring, the Android Keystore or the Secure Enclave) wraps a random 256-bit vault key. HKDF-SHA256 derives sub-keys from it, and each value is encrypted with AES-256-GCM and bound to its entry in keylo.db. An optional master passphrase, through Argon2id, also wraps the vault key.")
holders = ['DPAPI', 'Keychain', 'Secret Service', 'Android Keystore', 'Secure Enclave']
x = 20
for hname in holders:
    w = 148
    d.box(x, 20, w, 40, sub=(hname,), kind='check', subfs=12, tcol=C['ink'])
    x += w + 8
d.text(410, 82, 'your system protects', fs=12, col=C['muted'], anchor='middle')
d.el.append('<path d="M94,62 L94,92 L710,92 L710,62" fill="none" stroke="#3B2A63" stroke-width="1.5"/>')
d.arrow([(410, 94), (410, 118)])
d.box(290, 122, 240, 50, 'Vault key', sub=('random, 256-bit',), kind='keylo')
d.arrow([(410, 174), (410, 198)], at=(420, 192), label='HKDF-SHA256', anchor='start')
d.box(290, 202, 240, 44, 'Sub-keys', kind='keylo', fs=13)
d.arrow([(410, 248), (410, 268)])
d.box(200, 272, 420, 46, 'Each value: AES-256-GCM, bound to its entry', sub=('in keylo.db; decrypted only when used',), kind='node', fs=13, subfs=11.5)
d.box(600, 122, 200, 70, 'Master passphrase', sub=('optional, Argon2id;', 'also wraps the vault key'), kind='warn', subfs=11.5)
d.arrow([(598, 150), (534, 150)], col='faint')
d.box(20, 122, 220, 70, 'Windows Hello, Touch ID', sub=('can release it from the', 'TPM or Secure Enclave'), kind='node', fs=12.5, subfs=11.5)
d.arrow([(242, 150), (286, 150)], col='faint')
add('security/encryption.md', '  read your data folder can see those names and how many secrets you have.', d,
    'Values and details (names, usernames, notes and other fields) are both encrypted in keylo.db.')

# 9. security/unlocking.md: the session window
d = D('session', 190, 'In session mode, one identity check opens a 15-minute window in which running commands and agent uses don\'t ask again. Showing a value and changing a rule still ask, inside the window too. The window ends after 15 minutes or when your screen locks.')
x0, x1 = 40, 780
d.el.append(f'<line x1="{x0}" y1="80" x2="{x1}" y2="80" stroke="#3A3548" stroke-width="2"/>')
d.el.append('<rect x="80" y="56" width="560" height="48" rx="10" fill="#241B3A" stroke="#6D28D9"/>')
d.text(360, 85, 'session: 15 minutes by default', fs=12.5, col=C['ink'], bold=True, anchor='middle')
d.el.append('<circle cx="80" cy="80" r="9" fill="#6D28D9" stroke="#C4B5FD" stroke-width="2"/>')
d.text(80, 42, 'identity check', fs=12.5, col=C['ink'], bold=True, anchor='middle')
d.text(640, 42, 'ends; next use asks', fs=12.5, col=C['ink'], bold=True, anchor='middle')
d.el.append('<line x1="640" y1="52" x2="640" y2="108" stroke="#C4B5FD" stroke-width="2"/>')
marks = [(180, 'run a command', 'no prompt', C['ok']), (330, 'agent uses a secret', 'no prompt', C['ok']),
         (470, 'keylo get', 'asks again', C['warn']), (580, 'edit a rule', 'asks again', C['warn'])]
for x, a, b, col in marks:
    d.el.append(f'<line x1="{x}" y1="106" x2="{x}" y2="122" stroke="{col}" stroke-width="2"/>')
    d.text(x, 142, a, fs=12, col=C['body'], anchor='middle')
    d.text(x, 160, b, fs=12, col=col, anchor='middle')
d.text(700, 142, 'screen lock', fs=12, col=C['body'], anchor='middle')
d.text(700, 160, 'ends it early', fs=12, col=C['muted'], anchor='middle')
add('security/unlocking.md', 'Quitting the Keylo app locks Keylo too. Shortening the session takes effect at once.', d,
    'A session saves prompts for using secrets, never for reading them or loosening the rules.')

# 10. sync.md: each device writes its own file
d = D('sync', 300, 'Each device writes its own encrypted, signed file into a folder in your cloud storage and reads the others. The storage service only sees encrypted files. A device counts only once you approve it, and only files signed by an approved device are read.')
d.box(270, 90, 280, 120, 'Sync folder', sub=('in Google Drive, iCloud Drive…', 'keylo-sync.json', 'devices/<id>.keylo-sync (one each)'), kind='plain', subfs=11.5)
d.box(20, 20, 190, 60, 'Windows PC', sub=('writes devices/pc…',), kind='node', subfs=11.5)
d.box(20, 210, 190, 60, 'Mac', sub=('writes devices/mac…',), kind='node', subfs=11.5)
d.box(610, 110, 190, 80, 'Phone or tablet', sub=('writes its own file;', 'reads the others'), kind='node', subfs=11.5)
d.arrow([(212, 56), (266, 110)], at=(250, 62), label='write', anchor='start')
d.arrow([(212, 236), (266, 196)], at=(240, 236), label='write')
d.arrow([(606, 150), (554, 150)], at=(580, 142), label='write')
d.arrow([(266, 128), (214, 72)], col='faint', dashed=True)
d.arrow([(266, 180), (214, 222)], col='faint', dashed=True)
d.text(410, 236, 'The service sees only encrypted files:', fs=12, col=C['muted'], anchor='middle')
d.text(410, 254, 'AES-256-GCM under the vault key.', fs=12, col=C['muted'], anchor='middle')
d.text(610, 230, 'Each file is signed by its', fs=12, col=C['muted'])
d.text(610, 248, 'device. Only devices you', fs=12, col=C['muted'])
d.text(610, 266, 'approved are read.', fs=12, col=C['muted'])
add('sync.md', '(iPhone), so the device can reach it too.', d,
    'No Keylo server is involved. Solid arrows write a device\'s own file; dashed arrows read the others.')

# 10b. sync.md: joining waits for your approval
d = D('sync-join', 400, 'A device that already syncs, a computer or a phone, shows a one-time code. The new device joins with it and sends a request with its own public keys, then waits. Nothing it sends applies yet. On the device that showed the code, you approve the request with an identity check. That device adds the new device to the signed list of devices and sends it the vault key, encrypted to the new device\'s own keys. On its next sync, the new device gets the key and your secrets.')
L = {'n': 130, 'f': 410, 't': 690}
for k, t in (('n', 'New device'), ('f', 'Sync folder'), ('t', 'A device that syncs')):
    d.box(L[k] - 100, 10, 200, 40, t, kind='plain' if k == 'f' else 'node')
for x in L.values():
    d.el.append(f'<line x1="{x}" y1="52" x2="{x}" y2="372" stroke="#2E2A3B" stroke-width="1.5" stroke-dasharray="4 4"/>')
d.arrow([(686, 86), (134, 86)], at=(410, 78), label='1  one-time code, by QR or typed', col='faint', dashed=True)
d.arrow([(134, 132), (406, 132)], at=(270, 124), label='2  asks to join, with its own keys')
d.box(30, 150, 200, 48, 'Waiting for approval', sub=('nothing it sends applies',), kind='warn', fs=12.5, subfs=11.5)
d.arrow([(414, 176), (686, 176)], at=(550, 168), label='3  the request shows up')
d.box(590, 194, 200, 48, '4  You approve it', sub=('with an identity check',), kind='check', fs=12.5, subfs=11.5)
d.arrow([(686, 270), (414, 270)], at=(550, 262), label='5  adds it to the device list;')
d.text(550, 292, 'vault key, sealed to its keys', fs=12, col=C['body'], anchor='middle', halo=True)
d.arrow([(406, 326), (134, 326)], at=(270, 318), label='6  key, then your secrets')
d.text(410, 392, 'The code works once, for one device, and expires after 24 hours. It can\'t open anything itself.', fs=12, col=C['muted'], anchor='middle')
add('sync.md', 'and the new device gets the vault key and your secrets on its next sync.', d,
    'A device only gets your secrets after you approve it on a device that already syncs.')

# 11. servers-and-containers.md: publish a subset
d = D('headless', 290, 'From your desktop vault you choose secrets and folders. keylo headless publish writes only those into headless-vault.db, locked with a passphrase, in the folder you choose. WSL, a container or a server reads it with the passphrase.')
d.box(20, 20, 220, 250, kind='keylo')
d.text(130, 42, 'Your desktop vault', fs=13, col=C['ink'], bold=True, anchor='middle')
items = [('deploy-key', True), ('work/ci/build-token', True), ('work/ci/registry', True), ('bank/login', False), ('personal/email', False), ('dev/github-token', False)]
for i, (n, on) in enumerate(items):
    d.box(34, 56 + i * 34, 192, 28, sub=(n,), kind='ok' if on else 'plain', mono=True, subfs=11, tcol=C['ok'] if on else C['faint'])
d.arrow([(244, 120), (296, 120)], at=(270, 108), label='only these')
d.box(300, 70, 230, 100, 'headless-vault.db', sub=('locked with a passphrase', 'written by keylo headless', 'publish --to FOLDER'), kind='warn', fs=13, subfs=11.5)
for i, (t, s) in enumerate((('WSL', '\\\\wsl$\\…\\Keylo'), ('Docker container', 'KEYLO_HOME=/keylo'), ('Server or SSH', '~/.local/share/Keylo'))):
    y = 20 + i * 86
    d.box(590, y, 210, 66, t, sub=(s,), kind='node', subfs=11.5)
    d.arrow([(532, 120), (586, y + 33)])
d.text(300, 210, 'Keep in sync republishes a secret or', fs=12, col=C['muted'])
d.text(300, 228, 'folder automatically when it changes.', fs=12, col=C['muted'])
add('servers-and-containers.md', 'only the secrets you choose.', d,
    'The other machine never holds the rest of your vault, and needs only the passphrase: no Windows Hello or Touch ID.')

# 12. linked-vaults.md: read live, never copied
d = D('linked', 230, "Keylo stores only where a linked secret points, such as prod-db pointing at prod/db in AWS. On each use Keylo asks the vault's own command-line tool (aws, op, bw, az, gcloud, vault or doppler), signed in as you, for the value, and hands it to the command. The value isn't saved in Keylo's vault.")
d.box(20, 60, 170, 70, 'You or an agent', sub=('use prod-db',), kind='node')
d.box(240, 50, 220, 90, 'Keylo', sub=('stores only the pointer:', 'prod-db → aws: prod/db', 'same rules, approvals, log'), kind='keylo', subfs=11.5)
d.box(510, 20, 290, 56, "the vault's command-line tool", sub=('aws, op, bw, az… · your own sign-in',), kind='node', fs=12.5, subfs=11.5)
d.box(510, 110, 290, 56, '1Password, AWS, Azure, Doppler…', sub=('where the value lives',), kind='check', fs=12.5, subfs=11.5)
d.arrow([(192, 95), (236, 95)])
d.arrow([(462, 70), (506, 52)], at=(484, 50), label='read')
d.arrow([(655, 78), (655, 106)])
d.arrow([(506, 150), (462, 120)], col='faint', dashed=True, at=(380, 162), label='value, each use', anchor='start')
d.text(20, 200, 'The value goes straight to the command and is never written to keylo.db, so a rotation there applies at once.', fs=12, col=C['muted'])
add('linked-vaults.md', 'never handles your sign-in for', d,
    'A linked secret behaves like any other: same names, rules, approvals, redaction and activity log.')

# 13. app-only.md: the order Keylo decides in
d = D('app-only-order', 300, "Keylo decides in order. If the secret's folder or any folder above it is app only, the secret is app only. Otherwise the secret's own choice applies, if it made one. Otherwise its type's default applies: credit cards, bank accounts and identity documents are app only.")
d.box(20, 20, 220, 64, '1  A folder above it', sub=('set to app only?',), kind='check', fs=13, subfs=12)
d.box(20, 118, 220, 64, '2  The secret itself', sub=('chose one way?',), kind='check', fs=13, subfs=12)
d.box(20, 216, 220, 64, '3  Its type', sub=('app only by default?',), kind='check', fs=13, subfs=12)
d.arrow([(130, 86), (130, 114)], at=(140, 104), label='no', anchor='start')
d.arrow([(130, 184), (130, 212)], at=(140, 202), label='no', anchor='start')
d.box(330, 26, 230, 52, 'App only', sub=('no secret inside can opt out',), kind='ok', fs=13, subfs=11.5)
d.box(330, 124, 230, 52, 'Its own choice', sub=('app only, or agents can use',), kind='node', fs=13, subfs=11.5)
d.box(330, 222, 230, 52, "The type's default", sub=('set in Settings → Secret types',), kind='node', fs=13, subfs=11.5)
d.arrow([(242, 52), (326, 52)], at=(284, 44), label='yes')
d.arrow([(242, 150), (326, 150)], at=(284, 142), label='yes')
d.arrow([(242, 248), (326, 248)])
d.text(590, 60, 'App only by default:', fs=12.5, col=C['ink'], bold=True)
d.text(590, 82, 'credit cards', fs=12, col=C['muted'])
d.text(590, 100, 'bank accounts', fs=12, col=C['muted'])
d.text(590, 118, 'identity documents', fs=12, col=C['muted'])
d.text(590, 170, 'Making anything reachable', fs=12, col=C['muted'])
d.text(590, 188, 'again asks for your', fs=12, col=C['muted'])
d.text(590, 206, 'identity check.', fs=12, col=C['muted'])
add('app-only.md', "every secret of that type that hasn't chosen for itself.", d,
    'A folder is a floor: once it says app only, nothing inside can opt out.')

# doctor.md: how Doctor matches, and what combining does
d = D('doctor-flow', 318, "Doctor checks each secret. Logins with the same site and username: the same password is safe to combine, a different one is worth a look. Other secrets with the same value are safe to combine. The same name but a different account is kept apart, with clearer names. Combining keeps one: fields only the others have are copied, their passwords go to its earlier passwords, rules move to it, and the others are deleted.")
d.box(20, 20, 200, 52, 'Login', sub=('same site + username',), kind='node', fs=13, subfs=11.5)
d.box(20, 128, 200, 52, 'Other secret', sub=('same value',), kind='node', fs=13, subfs=11.5)
d.box(20, 236, 200, 52, 'Same name', sub=('different account',), kind='node', fs=13, subfs=11.5)
d.box(270, 8, 180, 36, sub=('same password',), kind='ok', subfs=12)
d.box(270, 52, 180, 36, sub=('different password',), kind='warn', subfs=12)
d.box(500, 8, 150, 36, sub=('Safe to combine',), kind='ok', subfs=12)
d.box(500, 52, 150, 36, sub=('Worth a look',), kind='warn', subfs=12)
d.box(500, 136, 150, 36, sub=('Safe to combine',), kind='ok', subfs=12)
d.box(500, 244, 150, 36, sub=('Keep apart',), kind='plain', subfs=12, tcol=C['body'])
d.arrow([(222, 40), (266, 27)])
d.arrow([(222, 52), (266, 70)])
d.arrow([(452, 26), (496, 26)])
d.arrow([(452, 70), (496, 70)])
d.arrow([(222, 154), (496, 154)])
d.arrow([(222, 262), (496, 262)], at=(360, 254), label='clearer names')
d.box(676, 20, 130, 268, 'Combine', sub=('keeps one', 'copies fields', 'old passwords', 'to history', 'rules move', 'others deleted'), kind='keylo', fs=13, subfs=11.5)
d.arrow([(652, 26), (672, 40)], col='faint')
d.arrow([(652, 70), (672, 80)], col='faint')
d.arrow([(652, 154), (672, 154)], col='faint')
add('doctor.md', '"Same", "Different" or when each one last changed. The check asks for your identity check first,', d,
    'Doctor matches on what a secret is, never its name alone. Values are compared without being shown.')

# launch-apps.md: who may start an app without asking
d = D('launch-paths', 300, "Double-clicking an app in Keylo starts it without asking, because the click is your approval and Keylo keeps the run's token in its own memory. A shortcut asks first unless you turned on Shortcuts start apps without asking. keylo launch in a terminal, or from an agent, always asks. While the app runs, its secrets go through without asking while Keylo is unlocked; once Keylo locks, the next request asks you to unlock.")
rows = [
    (20, 'Double-click in Keylo', ('the click is your approval',), 'keylo', 'Run token, kept in', ("Keylo's memory only",), 'ok', 'Starts, no prompt', ()),
    (110, 'A shortcut', ('any program can run one',), 'node', 'Setting on, and Keylo', ('unlocked and open?',), 'warn', 'Asks you first', ('unless the setting is on',)),
    (200, 'Terminal, MCP, an agent', ('keylo launch',), 'node', None, (), 'warn', 'Always asks', ()),
]
for y, t, sub, k, mt, msub, rk, rt, rsub in rows:
    d.box(20, y, 230, 64, t, sub=sub, kind=k, fs=13, subfs=11.5)
    if mt:
        d.box(300, y, 220, 64, mt, sub=msub, kind='check', fs=12.5, subfs=12)
        d.arrow([(252, y + 32), (296, y + 32)])
        d.arrow([(522, y + 32), (566, y + 32)])
    else:
        d.arrow([(252, y + 32), (566, y + 32)])
    d.box(570, y, 230, 64, rt, sub=rsub, kind=rk, fs=13, subfs=11.5)
d.text(20, 290, 'While it runs: its secrets go through while Keylo is unlocked. Once Keylo locks, the next request asks you to unlock.', fs=12, col=C['muted'])
add('launch-apps.md', 'any program could start it that way. (To let shortcuts skip it, see [Shortcuts](#shortcuts).)', d,
    'Only a start you make in Keylo skips the prompt. Anything another program can do asks first.')

# panic-button.md: the three steps
d = D('panic-steps', 250, "The panic button in three steps. Cut off access now: every access key revoked, agents and sandboxes stopped; the vault key is replaced, under a new passphrase, when you lock. Remove other devices: the devices left get a new sync key. Change passwords: a ranked list, most important first, each with a change-password link.")
steps = [
    (20, '1  Cut off access', ('every access key revoked', 'agents and sandboxes stopped', 'new vault key when you lock'), 'keylo'),
    (290, '2  Remove devices', ('the devices left get', 'a new sync key', 'stolen phone: nothing new'), 'check'),
    (560, '3  Change passwords', ('ranked: email, bank, cards…', 'a change-password link each', 'check them off as you go'), 'ok'),
]
for x, t, sub, k in steps:
    d.box(x, 20, 240, 130, t, sub=sub, kind=k, fs=14, subfs=12)
d.arrow([(262, 85), (286, 85)])
d.arrow([(532, 85), (556, 85)])
d.box(20, 178, 780, 52, sub=('It stops access from now on. A copy already taken still opens with the old passphrase,', 'so changing the passwords at the sites is the step that protects you.'), kind='warn', subfs=12)
add('panic-button.md', 'It works in three steps.', d,
    'Cut off, remove devices, then change passwords in order. Only the last step undoes a leak.')

# browser-extension.md: the path of a fill
d = D('browser-path', 300, "The page asks the Keylo extension. The extension asks keylo, the helper the browser starts for Keylo's extension only. keylo passes the request to the Keylo app over a local channel, after checking it's the Keylo app installed beside it. The app checks the link token and that the login belongs to the page, and asks you to unlock if needed. The username and password go back the same way, into the page only.")
d.zone(10, 10, 300, 170, 'Your browser')
d.box(30, 44, 120, 64, 'Sign-in page', sub=('github.com',), kind='node', fs=13, subfs=11.5)
d.box(170, 44, 124, 64, 'Keylo', sub=('extension',), kind='node', fs=13, subfs=11.5)
d.box(350, 44, 150, 64, 'keylo', sub=('the helper the', 'browser starts'), kind='node', fs=13, subfs=11.5)
d.box(560, 30, 240, 92, 'Keylo app', sub=('your vault, your prompts,', 'Activity'), kind='keylo', fs=14, subfs=12)
d.arrow([(152, 66), (166, 66)])
d.arrow([(296, 66), (346, 66)], at=(331, 40), label='Fill')
d.arrow([(502, 66), (556, 66)], at=(529, 38), label='local')
d.arrow([(556, 92), (502, 92)], col='faint')
d.arrow([(346, 92), (296, 92)], col='faint')
d.arrow([(166, 92), (152, 92)], col='faint')
d.text(30, 136, 'Values come back for one fill,', fs=12, col=C['muted'])
d.text(30, 154, 'go into the page, and aren\u2019t kept.', fs=12, col=C['muted'])
d.box(350, 196, 450, 92, 'The app checks, every time', sub=('the request is from keylo beside it, for Keylo\u2019s extension', 'this browser is linked (its token)', 'the login belongs to this page\u2019s site; unlock if needed'), kind='check', fs=13, subfs=12)
d.arrow([(680, 124), (680, 192)], col='faint')
d.box(10, 196, 300, 92, 'Linking, once per browser', sub=('the extension and Keylo show', 'the same code; you approve it', 'in Keylo with your identity check'), kind='plain', fs=13, subfs=12, tcol=C['body'])
add('browser-extension.md', 'username and password back to fill the form.', d,
    'The page never talks to Keylo. The Keylo app decides what goes out, one fill at a time.')

# browser-extension.md: a new email alias
d = D('email-alias-path', 200, "On a sign-up page, the Keylo extension asks the Keylo app for a new email alias. The app holds the alias service's API key and asks you first. It sends the key and the site's name to the alias service, which makes the address. Only the new address comes back to the extension, which fills it into the email field.")
d.zone(10, 10, 300, 120, 'Your browser')
d.box(30, 44, 120, 64, 'Sign-up page', sub=('example.com',), kind='node', fs=13, subfs=11.5)
d.box(170, 44, 124, 64, 'Keylo', sub=('extension',), kind='node', fs=13, subfs=11.5)
d.box(350, 30, 200, 92, 'Keylo app', sub=('holds the API key,', 'asks you first'), kind='keylo', fs=14, subfs=12)
d.box(610, 30, 190, 92, 'Alias service', sub=('Addy.io, SimpleLogin,', 'Fastmail, Relay, Duck'), kind='node', fs=13, subfs=11.5)
d.arrow([(152, 66), (166, 66)])
d.arrow([(296, 66), (346, 66)])
d.arrow([(552, 66), (606, 66)], at=(579, 56), label='key, site')
d.arrow([(606, 92), (552, 92)], col='faint', at=(579, 112), label='address')
d.arrow([(346, 92), (296, 92)], col='faint')
d.arrow([(166, 92), (152, 92)], col='faint')
d.text(30, 160, 'Only the new address comes back to the page.', fs=12, col=C['muted'])
d.text(30, 178, 'The API key never leaves the Keylo app.', fs=12, col=C['muted'])
add('browser-extension.md', '- [DuckDuckGo Email Protection](https://duckduckgo.com/email/)', d,
    'The extension asks; the Keylo app makes the alias with the key and sends back only the address.')

# ssh-agent.md: the path of a signature
d = D('ssh-agent-path', 300, "ssh or git asks the agent in the Keylo app for its keys and gets the public keys you offer. It then asks for a signature. Keylo names the program from the connection, asks you with Windows Hello or Touch ID the first time, signs inside Keylo, logs the use, and sends back only the signature. The server checks the signature. The private key never leaves the vault.")
d.box(20, 44, 150, 64, 'ssh or git', sub=('a terminal, VS Code', 'or WSL'), kind='node', fs=13, subfs=11.5)
d.zone(220, 10, 590, 190, 'Keylo app')
d.box(240, 44, 160, 64, 'SSH agent', sub=('lists the keys', 'you offer'), kind='keylo', fs=13, subfs=11.5)
d.box(428, 44, 190, 64, 'Which program?', sub=('approved for this key?', 'if not: Hello or Touch ID'), kind='check', fs=13, subfs=11.5)
d.box(646, 44, 150, 64, 'Signs', sub=('with the key in', 'your vault'), kind='keylo', fs=13, subfs=11.5)
d.box(428, 132, 190, 52, 'Activity', sub=('program, key, time',), kind='check', fs=13, subfs=11.5)
d.arrow([(172, 64), (236, 64)], at=(204, 40), label='asks')
d.arrow([(402, 76), (424, 76)])
d.arrow([(620, 76), (642, 76)])
d.arrow([(720, 110), (720, 158), (622, 158)], col='faint')
d.arrow([(236, 92), (172, 92)], col='faint', at=(204, 128), lines=['the', 'signature'])
d.box(20, 216, 150, 60, 'The server', sub=('checks the signature',), kind='node', fs=13, subfs=11.5)
d.arrow([(95, 110), (95, 212)])
d.text(240, 236, 'The private key never leaves the vault, not even to ssh.', fs=12.5, col=C['muted'])
d.text(240, 258, 'Another key or another program asks again; locking Keylo ends every approval.', fs=12.5, col=C['muted'])
add('ssh-agent.md', 'even to `ssh`.', d, 'Only the signature leaves Keylo.')

# desktop-app.md: deleting a folder but keeping what's inside
d = D('folder-keep', 250, "Deleting the folder Work/AWS and keeping what's inside. Before: Work holds AWS, which holds prod-key and the subfolder Staging with staging-key. After: prod-key is directly in Work, and Staging, with staging-key still in it, is now Work/Staging.")
d.text(20, 28, 'Before', fs=13, col=C['ink'], bold=True)
d.box(20, 44, 300, 40, sub=('Work / AWS / prod-key',), kind='plain', mono=True, align='start', subfs=12.5, tcol=C['body'])
d.box(20, 96, 300, 40, sub=('Work / AWS / Staging / staging-key',), kind='plain', mono=True, align='start', subfs=12.5, tcol=C['body'])
d.box(350, 60, 140, 60, 'Delete AWS', sub=("keep what's inside",), kind='check', fs=13, subfs=11.5)
d.arrow([(322, 64), (346, 80)], col='faint')
d.arrow([(322, 116), (346, 100)], col='faint')
d.text(520, 28, 'After: up one level', fs=13, col=C['ink'], bold=True)
d.box(520, 44, 280, 40, sub=('Work / prod-key',), kind='ok', mono=True, align='start', subfs=12.5)
d.box(520, 96, 280, 40, sub=('Work / Staging / staging-key',), kind='ok', mono=True, align='start', subfs=12.5)
d.arrow([(492, 80), (516, 64)])
d.arrow([(492, 100), (516, 116)])
d.box(20, 168, 780, 60, sub=('Subfolders keep their own look and rules, and access keys and pins follow the secrets.', 'Undo puts it all back. "Delete everything in it" deletes the secrets too, and asks for your identity check.'), kind='warn', subfs=12)
add('desktop-app.md', 'asks for your identity check first.', d,
    "Keep what's inside moves everything up one level, keeping the folders below it as they were.")

# desktop-app.md: changing a password from the password check
d = D('change-password', 230, "Changing a password in three steps. 1, new password: Keylo makes a random one and saves it to the login; the old one goes to its earlier passwords. 2, change it on the site: open the site's page and enter the old password, then the new one. 3, did it work? Yes: done. No: Keylo puts the old one back and keeps the new one in the earlier passwords. At every step both passwords are in the login.")
steps = [
    (20, '1  New password', ('Keylo makes a random one', 'and saves it to the login;', 'the old one: earlier passwords'), 'keylo'),
    (290, '2  Change it on the site', ("open the site's page,", 'enter the old password,', 'then the new one'), 'node'),
    (560, '3  Did it work?', ('yes: done', 'no: Keylo puts the old one back,', 'the new one: earlier passwords'), 'check'),
]
for x, t, sub, k in steps:
    d.box(x, 20, 240, 120, t, sub=sub, kind=k, fs=14, subfs=12)
d.arrow([(262, 80), (286, 80)])
d.arrow([(532, 80), (556, 80)])
d.box(20, 162, 780, 48, sub=('At every step, both passwords are in the login: one as its password, the other in its earlier passwords.',), kind='ok', subfs=12)
add('desktop-app.md', 'earlier passwords in case the site took it after all.', d,
    "Keylo can't change the password on the site, but it never loses either one.")

# reference/backup-format.md: the file's layout
d = D('backup-layout', 236, "A backup file from start to end: KEYLOBK1, 8 bytes; the version, 1 byte, 2; the Argon2id cost, 12 bytes; a random salt, 16 bytes; a random nonce, 12 bytes; then the content, encrypted with AES-256-GCM; and a 16-byte tag. The first 49 bytes are the header: readable, but any change to it is caught. The password, salt and cost make the key with Argon2id. The content is compressed JSON.")
x = 20
for w, t, s, k in ((110, 'KEYLOBK1', '8 bytes', 'node'), (82, 'version', '1 byte', 'node'), (88, 'cost', '12 bytes', 'node'), (88, 'salt', '16 bytes', 'node'), (88, 'nonce', '12 bytes', 'node'), (224, 'encrypted content', 'any length', 'keylo'), (84, 'tag', '16 bytes', 'keylo')):
    d.box(x, 50, w, 56, t, sub=(s,), kind=k, fs=13, subfs=11.5)
    x += w + 2
d.text(20, 34, 'Header, 49 bytes: readable, but any change is caught', fs=12)
d.text(486, 34, 'AES-256-GCM', fs=12)
d.box(20, 158, 440, 56, 'Password + salt + cost', sub=('Argon2id makes the 32-byte key',), kind='check', fs=13, subfs=11.5)
d.box(486, 158, 310, 56, 'Compressed JSON', sub=('every secret, folder, type and icon',), kind='ok', fs=13, subfs=11.5)
d.arrow([(462, 186), (482, 186)])
d.arrow([(598, 108), (598, 154)], label='decrypts to', at=(640, 136))
add('reference/backup-format.md', 'All numbers are little-endian.', d,
    'The header is readable so the key can be made again. Names, notes and values are all inside the encrypted part.')

# ---- insert ----
import os
done = []
for file, anchor, dg, cap in DIAGRAMS:
    p = os.path.join(DOCS, file)
    s = open(p, encoding='utf-8').read()
    s = re.sub(r'\n\n<figure class="diagram" data-diagram="' + dg.name + r'">.*?</figure>', '', s, flags=re.S)
    if s.count(anchor) != 1:
        sys.exit(f'anchor not unique/missing in {file}: {anchor!r} ({s.count(anchor)})')
    i = s.index(anchor) + len(anchor)
    j = s.index('\n', i)
    # insert after the paragraph/list item that contains the anchor
    while j + 1 < len(s) and s[j + 1] not in '\n':
        nxt = s.index('\n', j + 1) if '\n' in s[j + 1:] else len(s)
        line = s[j + 1:nxt]
        if line.startswith(('  ', '| ')) or (line and not line.startswith(('- ', '#', '<', '`', '|', ':::')) and not re.match(r'\d+\. ', line)):
            j = nxt
        else:
            break
    fig = f'\n\n<figure class="diagram" data-diagram="{dg.name}">\n{dg.svg()}\n<figcaption>{esc(cap)}</figcaption>\n</figure>'
    s = s[:j] + fig + s[j:]
    open(p, 'w', encoding='utf-8', newline='').write(s)
    done.append(f'{file}: {dg.name}')
print('\n'.join(done))
print('WARNINGS:' if warnings else 'no overflow warnings')
print('\n'.join(warnings))
