// Tests for telling which side is too old, the app or the extension. Run: node browser/test/protocol.test.js
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../extension/keylo.js"), "utf8");
const { outdated, PROTOCOL } = vm.runInNewContext(`${source}; keylo`, {});

// The same numbers as the app's, in crates/keylo-core/src/browser.rs.
const rust = fs.readFileSync(path.join(__dirname, "../../crates/keylo-core/src/browser.rs"), "utf8");
assert.equal(Number(/pub const PROTOCOL: u32 = (\d+);/.exec(rust)[1]), PROTOCOL, "the extension and the app ship the same PROTOCOL");

assert.equal(outdated({ ok: true, protocol: PROTOCOL, minProtocol: 1 }), null, "the same version: nothing to update");
assert.equal(outdated({ ok: true }), null, "an older app that doesn't say: nothing to update");
assert.equal(outdated(null), null, "no reply: nothing to say");
assert.equal(outdated({ protocol: PROTOCOL + 1, minProtocol: PROTOCOL + 1 }), "extension", "the app no longer understands this extension");
assert.equal(outdated({ protocol: 0, minProtocol: 0 }), "app", "the app is older than this extension works with");
assert.equal(outdated({ protocol: PROTOCOL + 1, minProtocol: 1 }), null, "a newer app that still understands this extension");

console.log("protocol: 7 checks passed");
