// Keylo's passkeys on web pages. This part runs in the page's own world, because that's where
// navigator.credentials lives, before the page's own scripts: in the page, and in frames from the
// page's own origin. A frame from anywhere else is left to the browser (WebAuthn answers differ there). It holds nothing: it
// hands the site's request to Keylo's bridge (passkey-bridge.js, in the extension's world) and turns
// the answer back into what the site expects.
//
// - A site asking to make or use a passkey gets Keylo's window ("Save in Keylo", or your passkeys
//   for the site). "Use another option" hands the same request to the browser's own window, as if
//   Keylo weren't there. So does anything Keylo can't do: no Keylo, not linked, no Keylo passkey for
//   the site, or a request Keylo doesn't understand.
// - Passkey suggestions in a field (mediation "conditional"): the browser's own suggestions stay,
//   and your Keylo passkeys show in the Keylo mark's popover; whichever you pick wins.
// - Keylo makes the client data from the browser's own address for the tab, never the page's word,
//   so a page can only get passkeys for its own site.
(() => {
  "use strict";
  const C = navigator.credentials;
  let sameOrigin = window.top === window;
  try { sameOrigin = sameOrigin || window.top.location.origin === location.origin; } catch { /* another origin */ }
  if (!sameOrigin || !C || !window.PublicKeyCredential || C.__keylo) return;
  const nativeCreate = C.create.bind(C);
  const nativeGet = C.get.bind(C);
  const TAG = "keylo-passkey";
  let next = 1;
  const waiting = new Map(); // id → {resolve, acked}

  const b64u = (bytes) => {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fromB64u = (s) => {
    const t = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(t + "=".repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0)).buffer;
  };
  const asBytes = (v) => (v instanceof ArrayBuffer ? new Uint8Array(v) : ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : null);
  /** The site's options as WebAuthn JSON: binary values in base64url. */
  function toJSON(v, depth = 0) {
    if (depth > 8) return null;
    const b = asBytes(v);
    if (b) return b64u(b);
    if (Array.isArray(v)) return v.map((x) => toJSON(x, depth + 1));
    if (v && typeof v === "object") {
      const o = {};
      for (const k of Object.keys(v)) if (typeof v[k] !== "function") o[k] = toJSON(v[k], depth + 1);
      return o;
    }
    return v;
  }
  const aborted = (signal) => (signal && signal.reason) || new DOMException("The operation was aborted.", "AbortError");

  window.addEventListener("message", (e) => {
    const d = e.data;
    if (e.source !== window || !d || typeof d.id !== "string" || !waiting.has(d.id)) return;
    if (d[TAG] === "ack") waiting.get(d.id).acked = true;
    else if (d[TAG] === "reply") {
      const w = waiting.get(d.id);
      waiting.delete(d.id);
      w.resolve(d);
    }
  });

  /** Hands a request to Keylo. Resolves with its answer: {credential}, {fallback}, {error}, {aborted}. */
  function ask(kind, publicKey, signal, conditional) {
    const id = `${Date.now().toString(36)}-${next++}`;
    const promise = new Promise((resolve) => {
      let options;
      try {
        options = JSON.stringify(toJSON(publicKey));
      } catch {
        return resolve({ fallback: true });
      }
      const w = { resolve, acked: false };
      waiting.set(id, w);
      window.postMessage({ [TAG]: "request", id, kind, options, conditional: !!conditional }, "*");
      // No bridge (the extension was turned off or updated): the browser's own window.
      setTimeout(() => {
        if (waiting.get(id) === w && !w.acked) {
          waiting.delete(id);
          resolve({ fallback: true });
        }
      }, 1500);
      if (signal) {
        signal.addEventListener("abort", () => {
          if (!waiting.has(id)) return;
          waiting.delete(id);
          window.postMessage({ [TAG]: "cancel", id }, "*");
          resolve({ aborted: true });
        }, { once: true });
      }
    });
    return { id, promise };
  }
  const cancel = (id) => {
    if (waiting.delete(id)) window.postMessage({ [TAG]: "cancel", id }, "*");
  };

  /** Keylo's answer (WebAuthn JSON) as the PublicKeyCredential the site expects. */
  function credential(json, kind) {
    const j = typeof json === "string" ? JSON.parse(json) : json;
    const r = j.response || {};
    const def = (o, k, v) => Object.defineProperty(o, k, { value: v, enumerable: true });
    const Response = kind === "create" ? window.AuthenticatorAttestationResponse : window.AuthenticatorAssertionResponse;
    const response = Object.create(Response ? Response.prototype : Object.prototype);
    def(response, "clientDataJSON", fromB64u(r.clientDataJSON));
    if (kind === "create") {
      def(response, "attestationObject", fromB64u(r.attestationObject));
      def(response, "getTransports", () => [...(r.transports || [])]);
      def(response, "getAuthenticatorData", () => fromB64u(r.authenticatorData));
      def(response, "getPublicKey", () => fromB64u(r.publicKey));
      def(response, "getPublicKeyAlgorithm", () => r.publicKeyAlgorithm);
    } else {
      def(response, "authenticatorData", fromB64u(r.authenticatorData));
      def(response, "signature", fromB64u(r.signature));
      def(response, "userHandle", r.userHandle ? fromB64u(r.userHandle) : null);
    }
    def(response, "toJSON", () => ({ ...r }));
    const cred = Object.create(PublicKeyCredential.prototype);
    def(cred, "id", j.id);
    def(cred, "rawId", fromB64u(j.rawId));
    def(cred, "type", "public-key");
    def(cred, "authenticatorAttachment", j.authenticatorAttachment || "platform");
    def(cred, "response", response);
    def(cred, "getClientExtensionResults", () => ({ ...(j.clientExtensionResults || {}) }));
    def(cred, "toJSON", () => ({ ...j }));
    return cred;
  }

  async function modal(kind, options) {
    const { promise } = ask(kind, options.publicKey, options.signal, false);
    const r = await promise;
    if (r.aborted) throw aborted(options.signal);
    if (r.fallback) return kind === "create" ? nativeCreate(options) : nativeGet(options);
    if (r.error) throw new DOMException(r.error.message || "Keylo couldn't do that.", r.error.name || "NotAllowedError");
    return credential(r.credential, kind);
  }

  /** Suggestions in a field: the browser's and Keylo's at once; the first you pick wins. */
  function conditional(options) {
    const pageSignal = options.signal;
    const ours = new AbortController();
    if (pageSignal) pageSignal.addEventListener("abort", () => ours.abort(pageSignal.reason), { once: true });
    return new Promise((resolve, reject) => {
      let done = false;
      const finish = (fn, v) => {
        if (done) return;
        done = true;
        fn(v);
      };
      const keyloSide = ask("get", options.publicKey, pageSignal, true);
      keyloSide.promise.then((r) => {
        if (r.aborted) return finish(reject, aborted(pageSignal));
        if (r.credential) {
          finish(resolve, credential(r.credential, "get"));
          ours.abort(new DOMException("Signed in with Keylo.", "AbortError"));
        }
        // Anything else: Keylo has no passkey to offer here; the browser's suggestions stay.
      });
      nativeGet({ ...options, signal: ours.signal }).then(
        (c) => { cancel(keyloSide.id); finish(resolve, c); },
        (e) => { if (!done) { cancel(keyloSide.id); finish(reject, e); } },
      );
    });
  }

  const create = function create(options) {
    if (!options || !options.publicKey || navigator.webdriver) return nativeCreate(options);
    if (options.signal && options.signal.aborted) return Promise.reject(aborted(options.signal));
    return modal("create", options);
  };
  const get = function get(options) {
    if (!options || !options.publicKey || navigator.webdriver) return nativeGet(options);
    if (options.signal && options.signal.aborted) return Promise.reject(aborted(options.signal));
    return options.mediation === "conditional" ? conditional(options) : modal("get", options);
  };
  Object.defineProperty(C, "create", { value: create, configurable: true, writable: true });
  Object.defineProperty(C, "get", { value: get, configurable: true, writable: true });
  Object.defineProperty(C, "__keylo", { value: true });
})();
