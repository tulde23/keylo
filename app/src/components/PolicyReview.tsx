import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { AlertTriangle, Check, KeyRound, Pencil, ShieldAlert, ShieldCheck, Undo2, X } from "lucide-react";
import { api, type PolicyReview as Review, type PolicyStatus, type SecretPolicyReview } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";
import Loading from "./Loading";

const POLL = 30_000;

// ---------------------------------------------------------------------------- line diff

type Op = { kind: "same" | "del" | "add"; text: string };
/** One side-by-side row: the in-effect line (left) beside the changed one (right). */
type Row = { kind: "same" | "change" | "gap"; left?: string; right?: string; leftNo?: number; rightNo?: number; skipped?: number };

function lines(text: string | null): string[] {
  if (!text) return [];
  const all = text.replace(/\r\n?/g, "\n").split("\n");
  if (all.length > 0 && all[all.length - 1] === "") all.pop();
  return all;
}

/** A line diff by longest common subsequence (after trimming the common head and tail). */
export function lineDiff(a: string[], b: string[]): Op[] {
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const x = a.slice(head, a.length - tail);
  const y = b.slice(head, b.length - tail);
  const ops: Op[] = a.slice(0, head).map((text) => ({ kind: "same", text }));
  if (x.length * y.length > 4_000_000) {
    // Too big to compare line by line: show it as replaced.
    x.forEach((text) => ops.push({ kind: "del", text }));
    y.forEach((text) => ops.push({ kind: "add", text }));
  } else {
    const n = x.length, m = y.length;
    const lcs = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        lcs[i][j] = x[i] === y[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
      }
    }
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (x[i] === y[j]) { ops.push({ kind: "same", text: x[i] }); i++; j++; }
      else if (lcs[i + 1][j] >= lcs[i][j + 1]) ops.push({ kind: "del", text: x[i++] });
      else ops.push({ kind: "add", text: y[j++] });
    }
    while (i < n) ops.push({ kind: "del", text: x[i++] });
    while (j < m) ops.push({ kind: "add", text: y[j++] });
  }
  a.slice(a.length - tail).forEach((text) => ops.push({ kind: "same", text }));
  return ops;
}

/** Side-by-side rows: removed and added runs paired up, long unchanged runs folded to context. */
function rows(ops: Op[], context = 3): Row[] {
  const out: Row[] = [];
  let l = 1, r = 1, k = 0;
  while (k < ops.length) {
    if (ops[k].kind === "same") {
      let end = k;
      while (end < ops.length && ops[end].kind === "same") end++;
      const run = ops.slice(k, end);
      const first = k === 0, last = end === ops.length;
      const keepHead = first ? 0 : context, keepTail = last ? 0 : context;
      const same = (op: Op): Row => ({ kind: "same", left: op.text, right: op.text, leftNo: l++, rightNo: r++ });
      if (run.length > keepHead + keepTail + 1) {
        run.slice(0, keepHead).forEach((op) => out.push(same(op)));
        const skipped = run.length - keepHead - keepTail;
        out.push({ kind: "gap", skipped });
        l += skipped; r += skipped;
        run.slice(run.length - keepTail).forEach((op) => out.push(same(op)));
      } else {
        run.forEach((op) => out.push(same(op)));
      }
      k = end;
    } else {
      const dels: string[] = [], adds: string[] = [];
      while (k < ops.length && ops[k].kind !== "same") (ops[k].kind === "del" ? dels : adds).push(ops[k++].text);
      for (let n = 0; n < Math.max(dels.length, adds.length); n++) {
        out.push({
          kind: "change",
          left: dels[n], right: adds[n],
          leftNo: n < dels.length ? l++ : undefined,
          rightNo: n < adds.length ? r++ : undefined,
        });
      }
    }
  }
  return out;
}

function Diff({ good, onDisk }: { good: string | null; onDisk: string | null }) {
  const table = useMemo(() => rows(lineDiff(lines(good), lines(onDisk))), [good, onDisk]);
  const changed = table.some((row) => row.kind === "change");
  return (
    <div className="policy-diff" role="table">
      <div className="policy-diff-head" role="row">
        <span role="columnheader">In effect</span>
        <span role="columnheader">Changed outside Keylo</span>
      </div>
      {!changed && <div className="policy-diff-gap">The contents are the same; only the signature no longer matches.</div>}
      {table.map((row, i) =>
        row.kind === "gap" ? (
          <div key={i} className="policy-diff-gap">… {row.skipped} unchanged line{row.skipped === 1 ? "" : "s"}</div>
        ) : (
          <div key={i} className="policy-diff-row" role="row">
            <span className="policy-diff-no">{row.leftNo ?? ""}</span>
            <code className={row.kind === "change" && row.left !== undefined ? "del" : row.left === undefined ? "empty" : ""}>{row.left ?? ""}</code>
            <span className="policy-diff-no">{row.rightNo ?? ""}</span>
            <code className={row.kind === "change" && row.right !== undefined ? "add" : row.right === undefined ? "empty" : ""}>{row.right ?? ""}</code>
          </div>
        ),
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------- review dialog

/** Opens the review dialog, optionally at one secret or document: `{ detail: { secret?: string; document?: string } }`. */
export const POLICY_REVIEW = "keylo:policy-review";
export function openPolicyReview(target?: { secret?: string; document?: string }) {
  window.dispatchEvent(new CustomEvent(POLICY_REVIEW, { detail: target ?? {} }));
}

const PROTECT_DISMISSED = "keylo.policy.protectDismissed";

/** A review item key: "doc:<file>" or "secret:<name>". */
type Key = string;
const docKey = (name: string): Key => `doc:${name}`;
const secretKey = (name: string): Key => `secret:${name}`;

function items(status: PolicyStatus): Key[] {
  return [...status.tampered.map(docKey), ...status.tamperedSecrets.map(secretKey)];
}

function Rules({ title, rules }: { title: string; rules: string[] }) {
  return (
    <div className="policy-rules-group">
      <span className="conflict-label">{title}</span>
      {rules.length === 0
        ? <span className="muted">None (unrestricted)</span>
        : <div className="egress-sites">{rules.map((r) => <span className="egress-site" key={r}><code>{r}</code></span>)}</div>}
    </div>
  );
}

/**
 * Review what was changed outside Keylo: a policy document's copy in effect beside the outside change
 * (discard it, the safe choice, or accept it), or a secret's stored rules (accept them, or edit them).
 * Each needs the user's approval.
 */
export default function PolicyReview({ status, initial, run, onChanged, onOpenSecret, onClose }: {
  status: PolicyStatus;
  initial?: Key;
  run: Run;
  onChanged: (s: PolicyStatus) => void;
  onOpenSecret: (name: string) => void;
  onClose: () => void;
}) {
  const toast = useToast();
  const all = items(status);
  const [selected, setSelected] = useState<Key>(initial && all.includes(initial) ? initial : all[0] ?? "");
  const [review, setReview] = useState<Review | null>(null);
  const [secretReview, setSecretReview] = useState<SecretPolicyReview | null>(null);
  const [busy, setBusy] = useState(false);
  const isSecret = selected.startsWith("secret:");
  const name = selected.slice(selected.indexOf(":") + 1);

  // Keep a valid selection as items are resolved.
  useEffect(() => {
    if (!all.includes(selected)) setSelected(all[0] ?? "");
  }, [all.join("\n"), selected]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    setReview(null);
    setSecretReview(null);
    if (!selected) return;
    let live = true;
    if (isSecret) run(() => api.policySecretReview(name)).then((r) => { if (live && r) setSecretReview(r); });
    else run(() => api.policyReview(name)).then((r) => { if (live && r) setReview(r); });
    return () => { live = false; };
  }, [selected, run]); // eslint-disable-line react-hooks/exhaustive-deps

  if (all.length === 0) return null;
  const doc = status.documents.find((d) => d.name === name);
  const noGood = !isSecret && (doc?.status === "untrusted" || (review !== null && review.good === null));

  const finish = (s: PolicyStatus | undefined, done: string) => {
    if (!s) return;
    toast(done);
    onChanged(s);
    if (items(s).length === 0) onClose();
  };
  const act = async (accept: boolean) => {
    setBusy(true);
    const s = await run(() => (isSecret ? api.policySecretAccept(name) : accept ? api.policyAccept(name) : api.policyDiscard(name)));
    setBusy(false);
    finish(s, isSecret ? `Accepted the rules for '${name}'.` : accept ? `Accepted the change to ${name}.` : `Discarded the change to ${name}.`);
  };

  const warning = <span className="warning policy-accept-warning"><AlertTriangle size={14} /> Only accept if you made this change yourself.</span>;
  const footer = isSecret ? (
    <div className="policy-actions">
      {warning}
      <button className="button" disabled={busy} onClick={() => act(true)}><Check size={14} /> Accept rules</button>
      <button className="button primary" disabled={busy} onClick={() => { onOpenSecret(name); onClose(); }}><Pencil size={14} /> Edit rules</button>
    </div>
  ) : (
    <div className="policy-actions">
      {warning}
      <button className="button" disabled={busy || !selected} onClick={() => act(true)}><Check size={14} /> Accept change</button>
      <button className="button primary" disabled={busy || !selected} onClick={() => act(false)}><Undo2 size={14} /> Discard change</button>
    </div>
  );

  return (
    <Modal icon={ShieldAlert} title="Review settings changed outside Keylo" onClose={onClose} wide footer={footer}>
      <p>
        Keylo signs its settings. These were changed by something other than Keylo, so Keylo is ignoring the
        change until you review it.
      </p>
      {all.length > 1 ? (
        <div className="policy-docs" role="tablist">
          {all.map((k) => (
            <button key={k} role="tab" aria-selected={k === selected} className={`policy-doc${k === selected ? " active" : ""}`} onClick={() => setSelected(k)}>
              {k.startsWith("secret:") ? <KeyRound size={12} /> : null}{k.slice(k.indexOf(":") + 1)}
            </button>
          ))}
        </div>
      ) : (
        <h3 className="policy-doc-title">{isSecret ? `Rules for '${name}'` : name}</h3>
      )}
      {isSecret ? (
        secretReview === null ? <Loading inline /> : (
          <div className="conflict-cols">
            <div className="conflict-side">
              <span className="conflict-label">In effect</span>
              <span className="policy-denied"><ShieldAlert size={14} /> Denied: this secret can't be used until you review.</span>
            </div>
            <div className="conflict-side">
              <span className="conflict-label">Changed outside Keylo</span>
              <Rules title="Where agents can send it" rules={secretReview.egress} />
              <Rules title="Which commands can use it" rules={secretReview.commands} />
            </div>
          </div>
        )
      ) : (
        <>
          {noGood && (
            <p className="policy-nogood">
              <ShieldAlert size={16} /> No approved version is left, so Keylo is using its safest defaults (no access keys,
              folders deny everything). Discarding removes the changed file.
            </p>
          )}
          {review === null ? (
            <Loading inline />
          ) : review.onDisk === null ? (
            <p className="muted">The file was deleted outside Keylo. Discarding puts the version in effect back.</p>
          ) : (
            <Diff good={review.good} onDisk={review.onDisk} />
          )}
        </>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------------------- banner

/**
 * "Keylo's settings were changed outside Keylo": checks on focus, when Keylo's files change, and every
 * 30 seconds (a cheap read, no prompt), and opens the review. Before protection was ever turned on, it
 * offers to turn it on instead (once; dismissible).
 */
export function PolicyBanner({ run, onOpenSecret }: { run: Run; onOpenSecret: (name: string) => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<PolicyStatus | null>(null);
  const [open, setOpen] = useState<Key | null>(null);
  const [dismissed, setDismissed] = useState(() => { try { return localStorage.getItem(PROTECT_DISMISSED) === "1"; } catch { return false; } });
  const [protecting, setProtecting] = useState(false);

  const check = useCallback(() => {
    api.policyStatus().then(setStatus).catch(() => { /* try again on the next poll */ });
  }, []);

  useEffect(() => {
    check();
    const every = window.setInterval(check, POLL);
    const focus = getCurrentWindow().onFocusChanged(({ payload: focused }) => { if (focused) check(); });
    const files = listen("keylo://data-changed", check);
    const show = (e: Event) => {
      const d = (e as CustomEvent<{ secret?: string; document?: string }>).detail ?? {};
      setOpen(d.secret ? secretKey(d.secret) : d.document ? docKey(d.document) : "");
      check();
    };
    window.addEventListener(POLICY_REVIEW, show);
    return () => { window.clearInterval(every); focus.then((f) => f()); files.then((f) => f()); window.removeEventListener(POLICY_REVIEW, show); };
  }, [check]);

  if (!status) return null;
  const changed = [...status.tampered, ...status.tamperedSecrets.map((s) => `'${s}'`)];

  if (changed.length === 0) {
    const never = status.documents.length > 0 && status.documents.every((d) => d.status === "unprotected");
    if (!never || dismissed) return null;
    const dismiss = () => { try { localStorage.setItem(PROTECT_DISMISSED, "1"); } catch { /* shows again next start */ } setDismissed(true); };
    const protect = async () => {
      setProtecting(true);
      const s = await run(api.policyProtect);
      setProtecting(false);
      if (s) { setStatus(s); toast("Keylo's settings are protected."); }
    };
    return (
      <div className="policy-protect">
        <ShieldCheck size={18} />
        <span>
          <b>Protect Keylo's settings:</b> Keylo will sign your folder rules, access keys and sandbox profiles so changes
          made outside Keylo are ignored. You'll approve this once with Windows Hello.
        </span>
        <button className="button primary small" disabled={protecting} onClick={protect}>Protect</button>
        <button className="icon-button" onClick={dismiss} aria-label="Dismiss"><X size={16} /></button>
      </div>
    );
  }

  return (
    <>
      {open === null && (
        <button className="conflict-banner policy-banner" onClick={() => setOpen("")}>
          <AlertTriangle size={16} />
          <span>
            Keylo's settings were changed outside Keylo: {changed.join(", ")}. The last approved version is in effect.
          </span>
          <span className="conflict-banner-cta">Review</span>
        </button>
      )}
      {open !== null && (
        <PolicyReview status={status} initial={open || undefined} run={run} onChanged={setStatus} onOpenSecret={onOpenSecret}
          onClose={() => { setOpen(null); check(); }} />
      )}
    </>
  );
}
