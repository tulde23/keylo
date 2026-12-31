// Tests for the extension's field classifier. Run: node browser/test/fields.test.js
"use strict";

const assert = require("node:assert/strict");
const f = require("../extension/fields.js");

const cases = [
  // Marked by the site.
  [{ autocomplete: "new-password" }, "new"],
  [{ autocomplete: "section-x new-password" }, "new"],
  [{ autocomplete: "current-password", strong: "Create account" }, "current"],
  // The field's own name.
  [{ own: "confirm_password" }, "new"],
  [{ own: "newPassword" }, "new"],
  [{ own: "old-password" }, "current"],
  // Two fields: new + confirm. Three: change password.
  [{ passwordCount: 2, index: 1 }, "new"],
  [{ passwordCount: 3, index: 0 }, "current"],
  [{ passwordCount: 3, index: 2 }, "new"],
  // Words in the form.
  [{ strong: "Create your account" }, "new"],
  [{ strong: "Sign up" }, "new"],
  [{ strong: "Register" }, "new"],
  [{ strong: "Join now" }, "new"],
  [{ strong: "Sign in", weak: "Forgot your password? Create an account" }, "current"],
  [{ strong: "Log in" }, "current"],
  [{ strong: "", weak: "Already have an account? Sign in" }, "current"],
  // Both or neither: not sure, so the popover offers both.
  [{ strong: "Continue" }, "unsure"],
  [{ strong: "Sign up", weak: "" , own: "" , passwordCount: 1 }, "new"],
  [{ strong: "Sign in or sign up" }, "unsure"],
  [{}, "unsure"],
];

for (const [d, want] of cases) {
  assert.equal(f.classify(d), want, JSON.stringify(d));
}

// pattern is a whole-value check, like the browser's.
assert.equal(f.patternOk("[a-z0-9]{8,}", "abc12345"), true);
assert.equal(f.patternOk("[a-z0-9]{8,}", "abc12345!"), false);
assert.equal(f.patternOk("", "anything"), true);
assert.equal(f.patternOk("(", "anything"), true, "a pattern the browser can't read isn't enforced");

assert.equal(f.strength(120), "Very strong");
assert.equal(f.strength(80), "Strong");
assert.equal(f.strength(55), "Fair");
assert.equal(f.strength(20), "Weak");
assert.equal(f.color("Northwind"), f.color("Northwind"));

// The strength bar fills with the strength.
assert.equal(f.strengthLevel("Very strong"), 1);
assert.equal(f.strengthLevel("Weak"), 0.25);

// Paths read as a name and a folder; the path itself never shows on its own.
assert.deepEqual(f.nameParts("Work/github.com"), { leaf: "github.com", folder: "Work" });
assert.deepEqual(f.nameParts("Passkeys/sub/site.example"), { leaf: "site.example", folder: "Passkeys/sub" });
assert.deepEqual(f.nameParts("localhost"), { leaf: "localhost", folder: "" });
assert.deepEqual(f.nameParts(""), { leaf: "", folder: "" });

// An email field, for a new email alias.
const emails = [
  [{ type: "email" }, true],
  [{ type: "text", autocomplete: "email" }, true],
  [{ type: "text", autocomplete: "section-signup email" }, true],
  [{ type: "text", own: "user_email Email address" }, true],
  [{ type: "text", own: "Confirm e-mail" }, true],
  [{ type: "text", own: "username" }, false],
  [{ type: "text", autocomplete: "username", own: "Username or email" }, false],
  [{ type: "tel", own: "phone" }, false],
  [{}, false],
];
for (const [d, want] of emails) assert.equal(f.isEmail(d), want, JSON.stringify(d));

console.log(`fields: ${cases.length + emails.length + 15} checks passed`);
