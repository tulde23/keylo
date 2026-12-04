---
title: Egress and command rules
description: Limit which sites a secret may be sent to, and which programs may use it.
---

A command or API call that gets a secret has the real value. Rules make sure it can only go where
you meant. Keylo checks them **before it reads the value**, and refuses anything else.

- **Egress rules** (also called **API control**) list the sites a secret may be sent to by
  `call_with_secrets`. "Egress" means traffic leaving your computer.
- **Command rules** (**Command control**) list the programs a secret may be given to by
  `run_with_secrets` and `keylo run`.

A secret with no rules isn't limited. Rules are signed with your approval, so they can't be quietly
changed. See [Signed policy](/docs/security/signed-policy/).

## Egress rules

A rule is a site, with an optional path and methods:

```bash
keylo edit github-token --allow api.github.com
keylo edit github-token --allow "*.github.com"
keylo edit github-token --allow "GET,POST api.github.com/repos/my-org/"
keylo edit github-token --allow-service github      # GitHub's known hosts
keylo edit github-token --allow-clear               # remove the rules
```

`keylo services` lists the services Keylo knows (GitHub, Stripe, OpenAI, Anthropic, AWS and others)
with their hosts.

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

## Rules for a whole folder

Set a rule on a folder, and every secret inside it (and in its subfolders) gets it. A secret can add
its own rules, but can't get around the folder's.

```bash
keylo folder allow deploy --service aws
keylo folder allow-command deploy aws
keylo folder show deploy            # what applies, and from where
```

In the app, open **Manage folders**, then the folder's **API control** and **Command control** tabs.
A secret's own rules are on its details panel.

This is the quickest way to lock down a whole area: put every deploy credential under `deploy/`,
limit the folder to `aws`, and nothing inside can be handed to anything else.
