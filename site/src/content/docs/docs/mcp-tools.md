---
title: MCP tools
description: The tools Keylo's MCP server gives AI agents, and what each one does.
---

`keylo mcp` is an [MCP](https://modelcontextprotocol.io) server. AI apps start it and talk to it over
standard input and output. It identifies the agent by the access key in `KEYLO_ACCESS_KEY`.

None of these tools returns a secret's value.

## Finding secrets

| Tool | What it does |
|---|---|
| `search_secrets` | Finds secrets by name, folder, website, username, notes or non-secret fields, best match first, with Keylo's [forgiving search](/docs/concepts/#search) (`type:database`, `cat:prod`, `tag:1password` narrow it). Each result has its type, its tags, its fields (which are secret, which is the main one), whether the key covers it (`run` or `needs approval`), and any environments. |
| `list_categories` | Folders, how many secrets each holds, how many the key covers, and the folder's description. |
| `list_types` | Every secret type and its fields. |

## Using secrets

| Tool | What it does |
|---|---|
| `run_with_secrets` | Runs a command with secrets as environment variables (`env`) or temporary files (`files`). Returns the exit code and output, with values replaced by `[keylo:name]`. |
| `call_with_secrets` | Makes a web request with a secret added (`auth`: bearer, basic, a header or a query parameter, or `{{PLACEHOLDER}}` tokens). Returns the status, headers and body, with the secret removed. |
| `request_access` | Asks you to add secrets to the agent's key for good, with a reason. A login's one-time code is asked for by name (`github:totp`), and each use still asks you. See [Agents and codes](/docs/one-time-codes/#agents-and-codes). |
| `report_untrusted_input` | The agent says it read content someone else could have written (a web page, an email, a file). Afterwards Keylo asks you before changes, new sites or commands, and new secrets in this session. See [After untrusted input](/docs/security/agent-access/#after-untrusted-input-keylo-asks). |

### `run_with_secrets` options

- `command`: the command line. Refer to variables in the shell's own way: `$env:VAR` (PowerShell),
  `%VAR%` (cmd) or `$VAR` (bash, zsh, sh).
- `env` and `files`: variable name → secret, for example `{"DATABASE_URL": "prod-db:connection_string"}`.
  `name:field` names one of the secret's fields. A [custom field](/docs/concepts/#custom-fields)
  works the same way, by its name (`bank:Member number`), when the type has no field by that name.
  `search_secrets` lists a secret's custom fields with its other fields, marked `"custom": true`,
  and never their values.
  Use `files` for anything shaped like a file (a PEM or SSH key, a service-account JSON, a
  kubeconfig): the variable gets the path of a private temporary file instead of the value. Passed
  in `env`, such a secret still works, and the result adds a note suggesting `files`.
- `shell`: on Windows `powershell` (the default), `cmd` or `bash` (Git Bash); on macOS `zsh` (the
  default), `bash` or `sh`; on Linux `bash` (the default), `zsh` or `sh`.
- `working_directory`, `timeout_seconds` (120 by default, at most 600), and `reason`, which the
  approval window shows you.

Output over 30,000 characters is shortened in the middle. Values are redacted as they are and in
common encodings (base64, hex, percent-encoded, JSON-escaped). See
[what redaction catches](/docs/security/agent-access/#what-redaction-catches).

### `call_with_secrets` options

- `url`, `method` (`GET` by default), `headers`, `query` and `body`.
- `auth`, for example `{"scheme": "bearer", "secret": "github-token"}`. For services Keylo knows,
  such as Anthropic's `x-api-key` header, it picks the right scheme.
- `secrets`, which declares `{{PLACEHOLDER}}` tokens used in the URL, headers, query or body.
- `timeout_seconds` (60 by default, at most 300) and `reason`.

The address must be `https://` (plain `http://` only to this computer), with no user name in it.
Keylo doesn't follow redirects: you get the `3xx` answer and its `Location`, and can call that address
yourself, where it's checked like any other.

If the agent's key asks before changes, any method but `GET` or `HEAD` opens a window showing you the
whole request, and goes ahead only if you allow it. A read-only key refuses those requests. See
[Access keys](/docs/access-keys/).

## AWS

| Tool | What it does |
|---|---|
| `list_aws_profiles` | Keylo's AWS environments, the profiles in `~/.aws` (never keys), the regions, and whether the `aws` CLI is installed. |
| `list_aws_secrets` | Secret names, ARNs, descriptions and tags in AWS Secrets Manager (never values), and which are already linked in Keylo. |

## Keylo itself

| Tool | What it does |
|---|---|
| `check_for_updates` | Whether a newer Keylo is out. Agents can't install updates. |
| `read_diagnostics` | Keylo's recent errors and warnings, to troubleshoot a failing call. Never contains values. |
