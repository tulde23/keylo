// Tests for which frame the toolbar button fills. Run: node browser/test/frames.test.js
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../extension/keylo.js"), "utf8");
const { pickFrame } = vm.runInNewContext(`${source}; keylo`, {});

const top = { frameId: 0, clicked: 0, area: 100 };
const small = { frameId: 3, clicked: 0, area: 50 };
const big = { frameId: 7, clicked: 0, area: 900 };

assert.equal(pickFrame([]), null, "no form anywhere: the page itself");
assert.equal(pickFrame([big]), big, "the only form is in a frame (App Store Connect)");
assert.equal(pickFrame([big, top]), top, "the page's own form comes before a frame's");
assert.equal(pickFrame([small, big]), big, "the biggest form, when only frames have one");
const clicked = { ...small, clicked: 20 };
assert.equal(pickFrame([top, big, clicked, { ...big, clicked: 10 }]), clicked, "where you last clicked wins");

console.log("frames: 5 checks passed");
