/**
 * Printing: a paper copy of chosen secrets, or a backup's password, through the system print dialog
 * (AirPrint on iPhone and iPad, Android's print service). Keylo writes no file; "Save as PDF" in that
 * dialog is the person's choice. The same layout as the desktop's printout.
 */
import * as Print from 'expo-print';
import type { PaperSheet } from 'keylo-rn';

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const today = () => new Date().toLocaleDateString([], { year: 'numeric', month: 'long', day: 'numeric' });

const STYLE = `
  @page { margin: 16mm; }
  body { font: 11pt/1.4 -apple-system, system-ui, Roboto, sans-serif; color: #000; background: #fff; margin: 0; }
  .head { border-bottom: 2px solid #000; padding-bottom: 8pt; margin-bottom: 12pt; }
  h1 { font-size: 18pt; margin: 0 0 4pt; }
  .head p { margin: 2pt 0; }
  .entry { break-inside: avoid; page-break-inside: avoid; border: 1px solid #000; border-radius: 4pt; padding: 8pt 10pt; margin: 0 0 10pt; }
  h2 { font-size: 13pt; margin: 0 0 6pt; }
  h2 span { font-size: 9pt; font-weight: 400; margin-left: 6pt; }
  table { border-collapse: collapse; width: 100%; }
  th { text-align: left; vertical-align: top; padding: 1pt 12pt 1pt 0; white-space: nowrap; width: 1%; }
  td { padding: 1pt 0; white-space: pre-wrap; word-break: break-word; }
  .secret { font-family: Menlo, "Roboto Mono", "Courier New", monospace; font-size: 11.5pt; letter-spacing: 0.04em; }
  .big { font-size: 16pt; }
`;

const page = (title: string, body: string) =>
  `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(title)}</title><style>${STYLE}</style></head><body>${body}</body></html>`;

const row = (label: string, value: string, secret: boolean, big = false) =>
  `<tr><th>${esc(label)}</th><td class="${secret ? 'secret' : ''}${big ? ' big' : ''}">${esc(value)}</td></tr>`;

/** The chosen secrets, one block each. */
export function paperHtml(sheet: PaperSheet): string {
  const head = `<div class="head"><h1>Keylo paper copy</h1><p>Printed ${esc(today())}</p>
    <p>Keep this somewhere safe. Anyone who reads it can sign in as you. When you change one of these passwords, print a new copy and shred this one.</p></div>`;
  const entries = sheet.entries
    .map((e) => `<div class="entry"><h2>${esc(e.name)} <span>${esc(e.typeLabel)}</span></h2><table>${e.fields.map((f) => row(f.label, f.value, f.secret)).join('')}</table></div>`)
    .join('');
  return page('Keylo paper copy', head + entries);
}

/** A backup's password on its own page, to keep apart from the backup file. */
export function backupPasswordHtml(password: string, fileName: string): string {
  return page('Keylo backup password', `<div class="head"><h1>Keylo backup password</h1><p>Made ${esc(today())}</p></div>
    <div class="entry"><table>${row('Password', password, true, true)}${row('Opens', `The Keylo backup ${fileName}, on a phone, tablet or computer`, false)}</table></div>
    <p>Keylo can't recover this password. Without it, the backup can't be opened. Keep this page somewhere safe, like a locked safe, and not with the backup file.</p>`);
}

/** Opens the print dialog. Resolves once it closes; canceling isn't an error. */
export async function printHtml(html: string): Promise<void> {
  try {
    await Print.printAsync({ html });
  } catch (e) {
    // iOS rejects when the person cancels; nothing to report.
    if (/cancel|did not complete/i.test(String(e))) return;
    throw e;
  }
}
