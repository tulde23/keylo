// Tests for the page side of Keylo's passkeys (passkey-page.js), in a pretend page.
// Run: node browser/test/passkey-page.test.js
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../extension/passkey-page.js"), "utf8");
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");

/** A page with passkey-page.js loaded; `bridge(msg, reply)` plays Keylo's side. */
function page(bridge) {
  const listeners = [];
  const nativeCalls = [];
  class PublicKeyCredential {}
  class AuthenticatorAttestationResponse {}
  class AuthenticatorAssertionResponse {}
  const credentials = {
    create: (o) => { nativeCalls.push(["create", o]); return Promise.resolve("native-create"); },
    get: (o) => {
      nativeCalls.push(["get", o]);
      if (o.mediation !== "conditional") return Promise.resolve("native-get");
      return new Promise((resolve, reject) => o.signal.addEventListener("abort", () => reject(new Error("native aborted"))));
    },
  };
  const window = {
    PublicKeyCredential, AuthenticatorAttestationResponse, AuthenticatorAssertionResponse,
    addEventListener: (t, f) => { if (t === "message") listeners.push(f); },
    postMessage: (data) => setTimeout(() => {
      for (const f of listeners) f({ source: window, data });
      const reply = (m) => window.postMessage({ "keylo-passkey": "reply", ...m });
      if (data["keylo-passkey"] === "request" || data["keylo-passkey"] === "cancel") bridge(data, reply, window);
    }, 0),
  };
  window.top = window;
  const context = vm.createContext({
    window, navigator: { credentials, webdriver: false }, PublicKeyCredential, DOMException, btoa, atob,
    setTimeout, Uint8Array, ArrayBuffer, JSON, Object, Promise, String, Date, AbortController,
  });
  vm.runInContext(source, context);
  return { credentials, nativeCalls, PublicKeyCredential, AuthenticatorAttestationResponse };
}

const created = {
  id: "Y3JlZA", rawId: "Y3JlZA", type: "public-key", authenticatorAttachment: "platform",
  response: { clientDataJSON: b64u(Buffer.from('{"type":"webauthn.create"}')), attestationObject: b64u([1, 2, 3]), authenticatorData: b64u([4, 5]), publicKey: b64u([6]), publicKeyAlgorithm: -7, transports: ["internal", "hybrid"] },
  clientExtensionResults: { credProps: { rk: true } },
};

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("a create request reaches Keylo as WebAuthn JSON, and its answer is a PublicKeyCredential", async () => {
  let seen = null;
  const p = page((msg, reply, w) => {
    if (msg["keylo-passkey"] !== "request") return;
    w.postMessage({ "keylo-passkey": "ack", id: msg.id });
    seen = msg;
    reply({ id: msg.id, credential: JSON.stringify(created) });
  });
  const cred = await p.credentials.create({ publicKey: { challenge: new Uint8Array([1, 2, 3]).buffer, user: { id: new Uint8Array([9]), name: "me@x.com" }, rp: { id: "localhost" } } });
  const options = JSON.parse(seen.options);
  assert.equal(seen.kind, "create");
  assert.equal(options.challenge, "AQID");
  assert.equal(options.user.id, "CQ");
  assert.equal(options.user.name, "me@x.com");
  assert.ok(cred instanceof p.PublicKeyCredential);
  assert.ok(cred.response instanceof p.AuthenticatorAttestationResponse);
  assert.equal(cred.id, "Y3JlZA");
  assert.deepEqual([...new Uint8Array(cred.response.attestationObject)], [1, 2, 3]);
  assert.equal(JSON.stringify(cred.response.getTransports()), JSON.stringify(["internal", "hybrid"]));
  assert.equal(cred.response.getPublicKeyAlgorithm(), -7);
  assert.equal(new TextDecoder().decode(cred.response.clientDataJSON), '{"type":"webauthn.create"}');
  assert.equal(JSON.stringify(cred.getClientExtensionResults()), JSON.stringify({ credProps: { rk: true } }));
  assert.equal(p.nativeCalls.length, 0);
});

test("'Use another option' hands the same request to the browser", async () => {
  const p = page((msg, reply, w) => {
    if (msg["keylo-passkey"] !== "request") return;
    w.postMessage({ "keylo-passkey": "ack", id: msg.id });
    reply({ id: msg.id, fallback: true });
  });
  const options = { publicKey: { challenge: new Uint8Array([1]) } };
  assert.equal(await p.credentials.get(options), "native-get");
  assert.equal(p.nativeCalls[0][1], options);
});

test("with no Keylo bridge, the browser's own window opens", async () => {
  const p = page(() => {});
  assert.equal(await p.credentials.create({ publicKey: { challenge: new Uint8Array([1]) } }), "native-create");
});

test("Keylo's error becomes the DOMException the site expects", async () => {
  const p = page((msg, reply, w) => {
    if (msg["keylo-passkey"] !== "request") return;
    w.postMessage({ "keylo-passkey": "ack", id: msg.id });
    reply({ id: msg.id, error: { name: "InvalidStateError", message: "Keylo already has one." } });
  });
  await assert.rejects(p.credentials.create({ publicKey: { challenge: new Uint8Array([1]) } }), (e) => e.name === "InvalidStateError");
});

test("a site that cancels gets AbortError, and Keylo hears about it", async () => {
  let cancelled = false;
  const p = page((msg, reply, w) => {
    if (msg["keylo-passkey"] === "cancel") cancelled = true;
    else w.postMessage({ "keylo-passkey": "ack", id: msg.id });
  });
  const ac = new AbortController();
  const pending = p.credentials.get({ publicKey: { challenge: new Uint8Array([1]) }, signal: ac.signal });
  setTimeout(() => ac.abort(), 20);
  await assert.rejects(pending, (e) => e.name === "AbortError");
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(cancelled);
});

test("field suggestions: a Keylo passkey picked in the popover wins, and the browser's request ends", async () => {
  let request = null;
  const p = page((msg, reply, w) => {
    if (msg["keylo-passkey"] !== "request") return;
    w.postMessage({ "keylo-passkey": "ack", id: msg.id });
    request = msg;
    setTimeout(() => reply({ id: msg.id, credential: { ...created, response: { clientDataJSON: "e30", authenticatorData: "AQ", signature: "Ag", userHandle: "Aw" } } }), 30);
  });
  const cred = await p.credentials.get({ mediation: "conditional", publicKey: { challenge: new Uint8Array([1]) } });
  assert.equal(request.conditional, true);
  assert.deepEqual([...new Uint8Array(cred.response.signature)], [2]);
  assert.equal(p.nativeCalls[0][1].signal.aborted, true, "the browser's own suggestions were stopped");
});

(async () => {
  for (const [name, fn] of tests) {
    try {
      await fn();
    } catch (e) {
      console.error(`FAIL ${name}\n`, e);
      process.exit(1);
    }
  }
  console.log(`passkey-page: ${tests.length} checks passed`);
})();
