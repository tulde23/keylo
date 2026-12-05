# Keylo: rules for Claude

## Docs ship with the change

The user docs live on keylo.dev, built from `site/` (Astro + Starlight, Markdown in
`site/src/content/docs/docs/`). Any PR that changes what a person sees or does updates the matching
docs page **in the same PR**. That includes a feature, a setting, a CLI command or flag, a message,
supported platforms, or a default.

Before opening a PR:

1. Search `site/src/content/docs/` for the feature's words and its old behavior (platform lists,
   flag names, button labels), and fix every page that's now wrong.
2. Add a page when a feature has no home, and add it to the sidebar in `site/astro.config.mjs`.
3. The CLI reference (`docs/reference/cli.md`) is generated from `crates/keylo-cli/src/help.rs`:
   update `help.rs`, and the page follows on the next site build.
4. Build and check links, using Node 22.23.4 or later (`npx -y -p node@24 -c "npm run build"` if the
   local Node is older), then `npm run check:links`.
5. In the PR description, list the docs pages you changed, or say why none needed to change.

Write public copy in plain, modern US English: short sentences, no jargon. Go technical only on the
architecture and security pages.
