# How Keylo protects your secrets

Keylo's safety comes from a few independent layers. The security score (`keylo audit`) reads how each is set on **this** machine and explains the tradeoff — it's advice, not a verdict. Most of Keylo's choices are deliberate, so a lower score means a wider attack surface, not a mistake.

The layers, roughly outermost to innermost:

- **At‑rest sealing** — what it takes to open the vault from a cold disk. On {{os}} that's **{{store}}**. See *At‑rest protection*.
- **The presence gate** — {{verifier}}, shown before a secret is revealed, copied, or run. A presence check proves someone is at the keyboard; it is **not** encryption. See *The presence gate*.
- **Agent access** — how tools and AI agents (Claude Code, the MCP server) may use secrets, and how tightly that's scoped. See *Agent access*.
- **Exposure beyond this machine** — sync, headless publishing, and environment settings that put copies of secrets (or the means to unlock them) somewhere else. See *Where secrets travel*.

No single layer is "the" protection. A strong passphrase with the presence gate off still lets any program running as you read a value without a prompt; a short session with no at‑rest passphrase still falls to a stolen, logged‑in disk. The score looks at the combination.

For the concrete ways secrets get lost — and which layer stops each — see *Attack vectors*.
