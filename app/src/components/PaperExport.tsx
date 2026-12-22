import { useEffect, useMemo, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Loader2, Printer, Search } from "lucide-react";
import { api, type PaperCandidate, type PaperSheet } from "../api";
import type { Run } from "../App";
import { Modal } from "./ui";

/**
 * Paper export: pick the secrets that matter most (pinned and important accounts start ticked), and
 * print them to keep in a safe. The page goes to the system print dialog, so Keylo writes no file;
 * "Save as PDF" there is the person's choice. The values leave the page when the dialog closes.
 */
export function PaperExportDialog({ run, onClose }: { run: Run; onClose: () => void }) {
  const [list, setList] = useState<PaperCandidate[] | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [sheet, setSheet] = useState<PaperSheet | null>(null);

  useEffect(() => {
    run(() => api.paperCandidates()).then((l) => {
      if (!l) return onClose();
      setList(l);
      setPicked(new Set(l.filter((c) => c.suggested).map((c) => c.name)));
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!list) return [];
    return q ? list.filter((c) => c.name.toLowerCase().includes(q) || (c.website ?? "").toLowerCase().includes(q)) : list;
  }, [list, query]);

  const toggle = (name: string) => setPicked((p) => {
    const next = new Set(p);
    if (next.has(name)) next.delete(name); else next.add(name);
    return next;
  });

  const print = async () => {
    setBusy(true);
    // In the list's order, so the sheet matches what was ticked.
    const names = (list ?? []).filter((c) => picked.has(c.name)).map((c) => c.name);
    const s = await run(() => api.paperSheet(names));
    setBusy(false);
    if (s) setSheet(s);
  };

  if (sheet) {
    return (
      <>
        <PrintSheet title="Keylo paper copy">
          <PaperPages sheet={sheet} />
        </PrintSheet>
        <Modal icon={Printer} title="Print" onClose={onClose}
          footer={<>
            <button className="button" onClick={() => api.printPage().catch(() => {})}><Printer size={15} aria-hidden /> Print again</button>
            <button className="button primary" onClick={onClose}>Done</button>
          </>}>
          <p>Finish in the print dialog. {sheet.entries.length === 1 ? "1 secret is" : `${sheet.entries.length} secrets are`} on the page.</p>
          {sheet.skipped.length > 0 && <>
            <p>Left out:</p>
            <ul className="import-results">{sheet.skipped.map((s) => <li key={s.name}><strong>{s.name}</strong>: {s.reason}</li>)}</ul>
          </>}
          <p className="notice small-text">
            Keep the paper somewhere safe, like a locked safe. Anyone who reads it can sign in as you. If you chose
            <strong> Save as PDF</strong>, that file isn't encrypted: print it, then delete it.
          </p>
        </Modal>
      </>
    );
  }

  const count = picked.size;
  return (
    <Modal icon={Printer} title="Print a paper copy" onClose={onClose} wide
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={busy || count === 0} onClick={print}>
          <Printer size={15} aria-hidden /> {busy ? "Preparing…" : count === 1 ? "Print 1 secret…" : `Print ${count} secrets…`}
        </button>
      </>}>
      <div className="form">
        <p className="muted">
          A printed copy of the passwords you can't lose, for a safe or a fire box. Your pinned secrets and important
          accounts (email, bank and others) are ticked. Tick anything else you want on the page.
        </p>
        <div className="pick-search">
          <Search size={15} aria-hidden />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Find a secret" aria-label="Find a secret" />
        </div>
        <ul className="pick-list scroll">
          {list === null && <li className="muted small-text pick-empty"><Loader2 size={14} className="spin" /> Loading…</li>}
          {list !== null && shown.length === 0 && <li className="muted small-text pick-empty">No secrets match.</li>}
          {shown.map((c) => {
            const on = picked.has(c.name);
            return (
              <li key={c.name}>
                <label className={`pick-row${on ? " on" : ""}`}>
                  <input type="checkbox" checked={on} onChange={() => toggle(c.name)} />
                  <span className="pick-name">{c.name}</span>
                  {c.pinned && <span className="chip">Pinned</span>}
                  {c.important && <span className="chip">Important</span>}
                  <small className="muted">{c.typeLabel}</small>
                </label>
              </li>
            );
          })}
        </ul>
        <p className="notice small-text">
          Each login prints its website, username, password and one-time code setup key, plus its notes (where
          recovery codes usually are). Keylo saves no file: you print from your computer's print dialog. Linked secrets
          (1Password, AWS) are left out.
        </p>
      </div>
    </Modal>
  );
}

/** The printed pages: one block per secret. */
function PaperPages({ sheet }: { sheet: PaperSheet }) {
  return (
    <>
      <header className="print-head">
        <h1>Keylo paper copy</h1>
        <p>Printed {new Date().toLocaleDateString([], { dateStyle: "long" })}</p>
        <p>
          Keep this somewhere safe. Anyone who reads it can sign in as you. When you change one of these passwords,
          print a new copy and shred this one.
        </p>
      </header>
      {sheet.entries.map((e) => (
        <section key={e.name} className="print-entry">
          <h2>{e.name} <span>{e.typeLabel}</span></h2>
          <dl>
            {e.fields.map((f, i) => (
              <div key={i}>
                <dt>{f.label}</dt>
                <dd className={f.secret ? "print-secret" : undefined}>{f.value}</dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
    </>
  );
}

/**
 * Content that only shows on paper: it's on the page while mounted and hidden on screen, and the
 * print styles hide everything else. Opens the print dialog once it's on the page.
 */
export function PrintSheet({ title, children }: { title: string; children: ReactNode }) {
  useEffect(() => {
    const before = document.title;
    document.title = title; // the print dialog's file name for Save as PDF
    // After the sheet is laid out.
    const t = window.setTimeout(() => api.printPage().catch(() => window.print()), 50);
    return () => { window.clearTimeout(t); document.title = before; };
  }, [title]);
  return createPortal(<div className="print-sheet">{children}</div>, document.body);
}

/**
 * The master passphrase on paper, to keep with the computer's papers. `passphrase` is what was just
 * typed or generated; it leaves the page when this unmounts.
 */
export function PassphraseSheet({ passphrase }: { passphrase: string }) {
  return (
    <PrintSheet title="Keylo master passphrase">
      <header className="print-head">
        <h1>Keylo master passphrase</h1>
        <p>Set {new Date().toLocaleDateString([], { dateStyle: "long" })}</p>
      </header>
      <section className="print-entry">
        <dl>
          <div><dt>Passphrase</dt><dd className="print-secret print-big">{passphrase}</dd></div>
          <div><dt>Unlocks</dt><dd>The Keylo vault on this computer, and any Keylo backup you lock with it</dd></div>
        </dl>
      </section>
      <p className="print-note">
        Keylo can't recover this passphrase. Without it, the vault can't be opened. Keep this page somewhere safe,
        like a locked safe, and away from the computer. If you change the passphrase, print a new page and shred this one.
      </p>
    </PrintSheet>
  );
}

/** A "Print it" button that prints `passphrase` and takes it off the page afterwards. */
export function PrintPassphraseButton({ passphrase, label = "Print it", className = "button" }: { passphrase: string; label?: string; className?: string }) {
  const [printing, setPrinting] = useState(false);
  useEffect(() => {
    if (!printing) return;
    // The dialog takes the page as it was when it opened; clear it once focus comes back.
    const done = () => setPrinting(false);
    const t = window.setTimeout(() => window.addEventListener("focus", done, { once: true }), 500);
    return () => { window.clearTimeout(t); window.removeEventListener("focus", done); };
  }, [printing]);
  return (
    <>
      <button type="button" className={className} disabled={!passphrase || printing} onClick={() => setPrinting(true)}>
        <Printer size={15} aria-hidden /> {label}
      </button>
      {printing && <PassphraseSheet passphrase={passphrase} />}
    </>
  );
}
