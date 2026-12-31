// What a password field is for, from a plain description of it (no page access here): a new
// password (sign-up, change password), the current one (sign-in), or not sure. Plus the small
// checks around a suggested password. Loaded before inline.js; also run by browser/test with node.
"use strict";

const keyloFields = (() => {
  // Words that mean "make a new password" or "use the one you have", in buttons, headings and labels.
  const SIGN_UP = /\b(create|open|new)\s+(an\s+|your\s+|a\s+)?account\b|\bsign\s*-?\s*up\b|\bregist(er|ration)\b|\bjoin\b|\bget started\b|\bconfirm\s+(your\s+|new\s+)?password\b|\bnew\s+password\b|\b(choose|create|set)\s+(a\s+|your\s+)?password\b|\b(repeat|re-?enter|retype)\s+(your\s+)?password\b|\breset\s+(your\s+)?password\b/i;
  const SIGN_IN = /\bsign\s*-?\s*in\b|\blog\s*-?\s*in\b|\blogin\b|\bunlock\b|\bcurrent\s+password\b|\bwelcome back\b/i;
  // A field's own name, id, label or placeholder.
  const OWN_NEW = /new|confirm|repeat|retype|re-?enter|again|verify|create|choose|sign-?up|register|password2|passwd2|pass2/i;
  const OWN_CURRENT = /current|old|existing/i;

  /**
   * d: {autocomplete, own, passwordCount, index, strong, weak}
   * - own: the field's name, id, placeholder, label and aria-label, joined
   * - passwordCount: password fields in its form (or page part); index: its place among them
   * - strong: the form's submit buttons and headings; weak: other text near it
   * Returns "new", "current" or "unsure".
   */
  function classify(d) {
    const ac = String(d.autocomplete || "").toLowerCase().split(/\s+/);
    if (ac.includes("new-password")) return "new";
    if (ac.includes("current-password")) return "current";
    const own = String(d.own || "");
    if (OWN_CURRENT.test(own)) return "current";
    if (OWN_NEW.test(own)) return "new";
    const count = d.passwordCount || 1;
    // Three: change password (current, new, confirm). Two: new and confirm.
    if (count >= 3) return d.index === 0 ? "current" : "new";
    if (count === 2) return "new";
    for (const words of [d.strong, d.weak]) {
      const up = SIGN_UP.test(words || "");
      const inn = SIGN_IN.test(words || "");
      if (up && !inn) return "new";
      if (inn && !up) return "current";
    }
    return "unsure";
  }

  /**
   * Whether a text field is for an email address, from a plain description of it:
   * d: {type, autocomplete, own} (own: its name, id, placeholder, label and aria-label, joined).
   * Used to fill a new email alias into a sign-up form.
   */
  function isEmail(d) {
    if (String(d.type || "").toLowerCase() === "email") return true;
    const ac = String(d.autocomplete || "").toLowerCase().split(/\s+/);
    if (ac.includes("email")) return true;
    if (ac.some((t) => ["username", "tel", "name", "given-name", "family-name", "one-time-code"].includes(t))) return false;
    return /e-?mail/i.test(String(d.own || ""));
  }

  /** Whether a value passes a field's `pattern` (as the browser checks it: the whole value). */
  function patternOk(pattern, value) {
    if (!pattern) return true;
    for (const flags of ["v", "u"]) {
      try {
        return new RegExp(`^(?:${pattern})$`, flags).test(value);
      } catch {
        // Try the older flag; a pattern the browser can't read isn't checked by it either.
      }
    }
    return true;
  }

  /** "Very strong", "Strong", "Fair" or "Weak", from the password's strength in bits. */
  function strength(bits) {
    if (bits >= 100) return "Very strong";
    if (bits >= 72) return "Strong";
    if (bits >= 50) return "Fair";
    return "Weak";
  }

  /** How full the strength bar is, from 0 to 1, for the label strength() gives. */
  function strengthLevel(label) {
    return { "Very strong": 1, Strong: 0.75, Fair: 0.5 }[label] || 0.25;
  }

  /**
   * A saved item's path ("Work/github.com") as people read it: its own name ("github.com") and the
   * folder it's in ("Work", or "" at the top). Keylo's pages show the name, and the folder only where
   * it tells two apart.
   */
  function nameParts(path) {
    const parts = String(path || "").split("/").filter(Boolean);
    return { leaf: parts.pop() || "", folder: parts.join("/") };
  }

  /** A login's avatar color, the same for the same title. */
  function color(text) {
    const colors = ["#15803d", "#0e7490", "#6d28d9", "#b45309", "#be185d", "#1d4ed8", "#4d7c0f", "#9333ea"];
    let h = 0;
    for (const c of String(text || "")) h = (h * 31 + c.codePointAt(0)) >>> 0;
    return colors[h % colors.length];
  }

  return { classify, isEmail, patternOk, strength, strengthLevel, nameParts, color, SIGN_UP, SIGN_IN };
})();

if (typeof module !== "undefined") module.exports = keyloFields;
