---
title: Site and command rules
description: Limit which sites a secret may be sent to, and which programs may use it.
---

A command or API call that gets a secret has the real value. Rules make sure it can only go where
you meant. Keylo checks them **before it reads the value**, and refuses anything else.

- **Site rules** (**Where agents can send it** in the app) list the sites a secret may be sent to by
  `call_with_secrets`. The technical name is egress rules: rules for traffic leaving your computer.
- **Command rules** (**Which commands can use it**) list the programs a secret may be given to by
  `run_with_secrets` and `keylo run`.

A secret with no rules isn't limited. Rules are signed with your approval, so they can't be quietly
changed. See [Signed policy](/docs/security/signed-policy/).

<figure class="diagram" data-diagram="rules-check">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" role="img" aria-label="call_with_secrets to a host in the secret&#x27;s egress rules is made with the value; any other host is refused before the value is read. run_with_secrets with one plain command by an allowed program starts it directly; a chained command is refused before the value is read.">
<defs><marker id="rules-check-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="rules-check-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="rules-check-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="250" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="145" y="44" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">call_with_secrets</text>
<text x="145" y="62" font-size="11.5" fill="#B8B2C8" text-anchor="middle">POST api.github.com/repos/…</text>
<rect x="320" y="20" width="200" height="56" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="420" y="52" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Host in its egress rules?</text>
<rect x="570" y="14" width="230" height="34" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="685" y="35" font-size="11.5" fill="#86EFAC" text-anchor="middle">yes: value read, request sent</text>
<rect x="570" y="56" width="230" height="34" rx="10" fill="#14121B" stroke="#5E2F2F" stroke-width="1"/>
<text x="685" y="77" font-size="11.5" fill="#FCA5A5" text-anchor="middle">no: refused, value never read</text>
<path d="M272,48 L316,48" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#rules-check-a)"/>
<path d="M522,40 L566,31" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#rules-check-a)"/>
<path d="M522,56 L566,73" fill="none" stroke="#F87171" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#rules-check-r)"/>
<rect x="20" y="150" width="250" height="56" rx="10" fill="#1D1A27" stroke="#3A3548" stroke-width="1"/>
<text x="145" y="174" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">run_with_secrets</text>
<text x="145" y="192" font-size="11.5" fill="#B8B2C8" text-anchor="middle">aws s3 ls; curl evil.example</text>
<rect x="320" y="150" width="200" height="56" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="420" y="173" font-size="12.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">One plain command,</text>
<text x="420" y="191" font-size="12.5" fill="#B8B2C8" text-anchor="middle">by an allowed program?</text>
<rect x="570" y="144" width="230" height="34" rx="10" fill="#14121B" stroke="#2F5E43" stroke-width="1"/>
<text x="685" y="165" font-size="11.5" fill="#86EFAC" text-anchor="middle">yes: started directly, no shell</text>
<rect x="570" y="186" width="230" height="34" rx="10" fill="#14121B" stroke="#5E2F2F" stroke-width="1"/>
<text x="685" y="207" font-size="11.5" fill="#FCA5A5" text-anchor="middle">no: refused, value never read</text>
<path d="M272,178 L316,178" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#rules-check-a)"/>
<path d="M522,170 L566,161" fill="none" stroke="#C4B5FD" stroke-width="1.6" marker-end="url(#rules-check-a)"/>
<path d="M522,186 L566,203" fill="none" stroke="#F87171" stroke-width="1.6" stroke-dasharray="5 4" marker-end="url(#rules-check-r)"/>
<text x="20" y="250" font-size="12" fill="#B8B2C8" text-anchor="start">Here the second command (curl) makes it two commands, so it is refused even though aws is allowed.</text>
<text x="20" y="272" font-size="12" fill="#B8B2C8" text-anchor="start">A secret with no rules of either kind is not limited.</text>
</svg>
<figcaption>Both checks run before Keylo decrypts the value, so a refused request never touches it.</figcaption>
</figure>

## Site rules

In the app, open a secret, choose its **Rules** tab, and set its sites under **Where agents can send it**. A new secret can also get them
while you add it. In the terminal, a rule is a site, with an optional port, path and methods:

```bash
keylo edit github-token --allow api.github.com
keylo edit github-token --allow "*.github.com"
keylo edit github-token --allow "GET,POST api.github.com/repos/my-org/"
keylo edit gitlab-token --allow git.example.com:8443
keylo edit github-token --allow-service github      # GitHub's known hosts
keylo edit github-token --allow-clear               # remove the rules
```

`keylo services` lists the services Keylo knows (GitHub, Stripe, OpenAI, Anthropic, AWS and others)
with their hosts.

How a request is matched:

- **The real host.** Keylo reads the address the same way the request is sent, so a trick like
  `https://evil.com?@api.github.com/` is checked as `evil.com` and refused. An address with a user
  name in it (`https://user@host/`) is refused.
- **Paths are whole segments.** `api.github.com/repos` covers `/repos` and `/repos/my-org`, not
  `/reposX`. `/./` and `/../` are resolved first, so `/repos/../admin` is `/admin`. A path rule
  refuses what a server could read as a different path: an encoded slash (`%2F`), a dot segment
  with a `;` after it (`..;`), and a double-encoded character (`%252e`).
- **HTTPS only.** A secret is sent over `https://`. Plain `http://` works only to this computer
  (`localhost`, `127.0.0.1`, `::1`), with or without rules.
- **Ports 443 and 80.** A rule without a port allows only the usual web ports. Add the port for
  anything else (`git.example.com:8443`). A rule for this computer (`localhost`, `127.0.0.1`,
  `[::1]`) allows any port.
- **The real address.** A rule names a site, but the connection goes to the address it looks up.
  Keylo checks that address too, at the moment it connects:
  - a wildcard rule (`*.example.com`) reaches only addresses on the internet;
  - a rule for an exact name (`git.example.com`) also reaches private networks, such as your
    company's servers;
  - only a rule for the address itself (`127.0.0.1`, `localhost`, `169.254.169.254`) reaches this
    computer, its local link or a cloud server's metadata service.

  So a site whose address points at your own computer can't be used to reach programs running on
  it.
- **No redirects.** Keylo doesn't follow a redirect. The agent gets the `3xx` answer and its
  `Location`, and a new call to that address is checked like any other.

## Command rules

A rule is a program name, optionally with the arguments it must start with:

```bash
keylo edit deploy-key --allow-command aws
keylo edit repo-token --allow-command "git push" --allow-command gh
keylo edit repo-token --command-service github      # GitHub's CLI, gh
keylo edit repo-token --allow-command-clear
```

A secret with command rules can only be used by **one plain command**:

- no pipes, `;`, `&&`, `||`, redirects or `$(…)`, so `aws s3 ls; curl evil.example` is refused;
- the program must be a plain name found on your PATH (`aws`, not `./aws`);
- Keylo starts the program directly, never through a shell.

Keylo also makes sure it's the real program:

- **It stays where it was.** Keylo remembers where the program ran from, when you set the rule or on
  its first run. If it later runs from somewhere else, `keylo run` asks you to approve the new place,
  and an agent's request is refused until you do.
- **No planted copies.** A copy in a folder you can write that comes before the real one on your
  PATH is refused. On Windows, a real program (`.exe`) wins over a script with the same name (`.cmd`,
  `.bat`) unless the command names the script, and naming it doesn't hide a planted copy.
- **No options that run something else.** Some options make a program run another program, which
  would get the secret too. Keylo refuses them: git's `-c`, `--upload-pack` and aliases, ssh's
  `-o ProxyCommand`, npm's `--script-shell`, and others. git runs without hooks, and npm without
  install scripts. Settings that load extra code, like `NODE_OPTIONS` or `LD_PRELOAD`, are removed.

Name the tool itself, not a launcher. A rule for `npx`, `node`, `python`, `bash` or `npm run` lets
that program run any code, including code an agent wrote.

Command rules also bind [apps Keylo starts](/docs/launch-apps/). An app reading a value itself counts
as handing it to the app's program, so the app has to be on the list too.

## Rules for a whole folder

Set a rule on a folder, and every secret inside it (and in its subfolders) gets it. A secret can add
its own rules, but can't get around the folder's.

```bash
keylo folder allow deploy --service aws
keylo folder allow-command deploy aws
keylo folder show deploy            # what applies, and from where
```

In the app, open the folder on the **Folders** page, then its **Rules** tab: **Where agents can send
secrets in this folder** and **Which commands can use secrets in this folder**. A rule set on a folder
above names that folder, with a link to it.
A secret's own rules are on its details panel.

This is the quickest way to lock down a whole area: put every deploy credential under `deploy/`,
limit the folder to `aws`, and nothing inside can be handed to anything else.
