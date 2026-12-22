---
name: precheck
description: Run Keylo's pre-PR checks (scripts/precheck.sh) and fix what they find. Use before opening a pull request, before pushing to one, when the user says "precheck", or when a PR's security or tests job failed.
---

# Pre-PR checks

1. Run `bash scripts/precheck.sh` from the repo root (`--security` for the scans only). It prints
   `FAILED: <name>` for each check that fails and exits non-zero.
2. Fix each failure in the same branch:
   - **secrets (gitleaks):** a real key or password must come out of the change; if it was ever
     committed, tell the user it must be rotated. A false positive in test data gets a narrow
     `.gitleaks.toml` allowlist (a path AND a pattern matching only that text), never a wider rule.
   - **osv / dependencies:** upgrade the crate or package. If it's only in a lockfile and never built
     (`cargo tree -i <crate>@<version> --target all -e all` prints nothing), add an
     `osv-scanner.toml` (or `deny.toml`) entry whose reason says so.
   - **workflows (zizmor):** fix the workflow; a reviewed exception needs a
     `# zizmor: ignore[...]` comment saying why.
   - **tests, type check, docs:** fix the code or the docs.
3. Re-run until it prints `All checks passed.`
4. After pushing, run `gh pr checks <number>` and report each failing job to the user. Don't call
   the PR ready while any check is red.

Since this repo is public, don't put details of an unfixed vulnerability in commit messages, PR
text or allowlist descriptions.
