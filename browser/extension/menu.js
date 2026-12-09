// The popover under the Keylo mark in a field: an extension page in a frame the page can't reach.
// The field told it (in its address) what it's for and the field's password rules.
"use strict";

(() => {
  const q = new URLSearchParams(location.search);
  const mode = ["login", "suggest", "both", "passkey", "save"].includes(q.get("mode")) ? q.get("mode") : "login";
  const num = (k) => Math.max(0, parseInt(q.get(k) || "0", 10) || 0);
  keyloView.start({ ctx: "menu", mode, field: { minLength: num("min"), maxLength: num("max"), rules: q.get("rules") || "", pattern: q.get("pattern") || "" } });
})();
