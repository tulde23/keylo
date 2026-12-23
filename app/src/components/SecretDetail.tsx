import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Bot, Check, ChevronDown, Palette, Copy, Download, Expand, ExternalLink, Eye, EyeOff, FileText, FileUp, FolderInput, Globe, History, KeyRound, Link2, ListChecks, Lock, Monitor, MoreHorizontal, Pencil, Pin, PinOff, Plus, RotateCcw, Send, ShieldAlert, Sparkles, Terminal, Trash2, X, Zap, Activity, UserRound, Users, Upload } from "lucide-react";
import { api, dateLabel, formatBytes, POLICY_DENY_ALL, type AccessKey, type AppInfo, type CategorySummary, type AccountKindInfo, type CustomFieldValue, type EarlierValue, type PushPreview, type Secret, type SecretType, type VaultProvider } from "../api";
import CommandBuilder, { type CommandPreset } from "./CommandBuilder";
import { mergeBursts, toEntry, type Entry } from "./ActivityView";
import type { Run } from "../App";
import { ColorPicker, IconPicker, Modal, SecretIcon, TabPanel, Tabs, useToast, shortcut } from "./ui";
import { MenuButton, type MenuItem } from "./ContextMenu";
import { sitesOf } from "../iconImages";
import { leaf } from "../categoryTree";
import EgressSuggest from "./EgressSuggest";
import InfoTip from "./InfoTip";
import { openPolicyReview } from "./PolicyReview";
import { PhotoView, photoRows } from "./PhotoCard";
import { TagEditor } from "./TagEditor";
import { SshKeyBox } from "./SshKeyParts";
import Loading from "./Loading";

/** File kinds the window can show (photos, PDFs). Keylo checks the bytes and name again before it
 *  sends any (see keylo_core::binary::preview_mime): keys and certificates are never shown. */
const PREVIEWABLE = new Set(["PNG image", "JPEG image", "GIF image", "WebP image", "PDF"]);
const KEY_FILE = /\.(pem|key|crt|cer|der|csr|p7[bc]|p8|pk8|p12|pfx|jks|jceks|keystore|bks|ppk|pub|asc|gpg|pgp|kdbx|ovpn|kube|kubeconfig)$/i;
const KEY_TYPES = new Set(["ssh_key", "api_key", "certificate", "crypto_wallet"]);

function canPreview(s: Secret, kind: string | null): boolean {
  const name = leaf(s.name);
  return !!kind && PREVIEWABLE.has(kind) && !KEY_FILE.test(name) && !/^id_/i.test(name) && !KEY_TYPES.has(s.type ?? "");
}

/** A photo or PDF, shown inline once asked for; its object URL is dropped when it closes. */
function FilePreview({ preview, onClose }: { preview: { mime: string; url: string }; onClose: () => void }) {
  const [large, setLarge] = useState(false);
  const pdf = preview.mime === "application/pdf";
  const body = pdf
    ? <iframe className="file-preview-pdf" src={preview.url} title="PDF preview" />
    : <img className="file-preview-img" src={preview.url} alt="Preview" onClick={() => setLarge(true)} />;
  return (
    <div className="file-preview">
      <div className="file-preview-bar">
        <span className="file-preview-label"><Eye size={14} /> Showing</span>
        <button className="icon-button" onClick={() => setLarge(true)} title="View larger" aria-label="View larger"><Expand size={15} /></button>
        <button className="icon-button" onClick={onClose} title="Hide" aria-label="Hide preview"><EyeOff size={15} /></button>
      </div>
      {body}
      {large && (
        <div className="file-lightbox" onMouseDown={(e) => e.target === e.currentTarget && setLarge(false)}>
          <button className="file-lightbox-close icon-button" onClick={() => setLarge(false)} aria-label="Close"><X size={20} /></button>
          {pdf ? <iframe className="file-lightbox-pdf" src={preview.url} title="PDF" /> : <img src={preview.url} alt="Preview" />}
        </div>
      )}
    </div>
  );
}

interface Row {
  id: string;
  label: string;
  secret: boolean;
  multiline: boolean;
  url: boolean;
  /** A one-time code field: shows the current code with a countdown. */
  otp: boolean;
  /** A photo field: shown as a card once revealed. */
  image?: boolean;
  /** Known without unlocking (non-secret fields of Keylo's own secrets). */
  value: string | null;
}

function rowsFor(secret: Secret, type: SecretType | undefined): Row[] {
  // A link's fields live in its vault: every value is read from there when shown.
  if (secret.link) {
    return secret.link.fields.map((f) => ({
      id: f.id, label: f.label, secret: f.secret, multiline: f.id === "notes", url: f.id.startsWith("website") || f.id.includes("url"), otp: false, value: null,
    }));
  }
  if (!type) {
    const rows: Row[] = [];
    if (secret.username) rows.push({ id: "username", label: "Username", secret: false, multiline: false, url: false, otp: false, value: secret.username });
    rows.push({ id: "value", label: "Value", secret: true, multiline: true, url: false, otp: false, value: null });
    return rows;
  }
  return type.fields
    .map((f) => ({
      id: f.id,
      label: f.label,
      secret: f.secret,
      multiline: f.kind === "SecretText" || (f.kind === "Url" && (secret.fields[f.id] ?? "").includes("\n")),
      url: f.kind === "Url",
      otp: f.kind === "Totp",
      image: f.kind === "Image",
      value: f.secret ? null : f.kind === "Username" ? secret.username : secret.fields[f.id] ?? null,
    }))
    // One-time code and photo fields only when set (a visible marker says so; the value stays encrypted).
    .filter((r) => (r.otp || r.image ? !!secret.fields[r.id] : r.secret || r.value));
}

export default function SecretDetail(props: {
  secret: Secret | null;
  type: SecretType | undefined;
  category: CategorySummary | undefined;
  info: AppInfo;
  run: Run;
  onEdit: (values: Record<string, string>) => void;
  onChanged: (selectName?: string | null) => Promise<void>;
  /** "Move to folder…": opens the folder picker for this secret. */
  onMove: () => void;
  /** Keep a shown one-time code current (not when every use asks for the identity check). */
  autoRefreshCodes: boolean;
  /** How you use Keylo: the command line and agent rules show only when it includes them. */
  usage: string;
  /** Every tag in the vault, offered when adding one. */
  allTags?: string[];
  /** Shows the secrets with a tag. */
  onOpenTag?: (tag: string) => void;
  /** Opens an access key on the Agents page. */
  onOpenKey?: (keyId: string) => void;
  /** The tab to open on (Details when not given). */
  initialTab?: "details" | "use" | "rules" | "history";
  /** Opens Security → Activity searched for this secret (History's "See all"). */
  onActivityFor?: (q: string) => void;
}) {
  const { secret, type, run } = props;
  const toast = useToast();
  const link = secret?.link ?? null;
  const [revealed, setRevealed] = useState<Record<string, string> | null>(null);
  // Its custom fields: plain ones load with the secret; hidden ones' values come with Show.
  const [custom, setCustom] = useState<CustomFieldValue[]>([]);
  const [customShown, setCustomShown] = useState<CustomFieldValue[] | null>(null);
  const customKey = `${secret?.name ?? ""}|${secret?.updatedAt ?? ""}|${JSON.stringify(secret?.customFields ?? [])}`;
  useEffect(() => {
    setCustomShown(null);
    if (!secret || secret.linked || !secret.type) { setCustom([]); return; }
    let live = true;
    api.customFields(secret.name, false).then((f) => { if (live) setCustom(f); }).catch(() => { if (live) setCustom([]); });
    return () => { live = false; };
  }, [customKey]); // eslint-disable-line react-hooks/exhaustive-deps
  const [copied, setCopied] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [environment, setEnvironment] = useState<string | null>(link?.defaultEnvironment ?? null);
  const [reading, setReading] = useState(false);
  const [providers, setProviders] = useState<VaultProvider[]>([]);
  const [pushing, setPushing] = useState<VaultProvider | null>(null);
  const [styling, setStyling] = useState(false);
  // Details first, every time a secret opens (the panel is made anew for each secret), unless the
  // place that opened it asked for a tab.
  const [tab, setTab] = useState<"details" | "use" | "rules" | "history">(props.initialTab ?? "details");
  // "Passwords only" has no Use tab: back to Details if it was open.
  useEffect(() => { if (props.usage === "passwords" && tab === "use") setTab("details"); }, [props.usage, tab]);
  const tabsId = useId();
  // Rules changed outside Keylo read as a deny-all marker: never shown. "Edit rules" loads them as
  // stored, and saving them signs them again (with the user's approval).
  const [tamperedRules, setTamperedRules] = useState<{ egress: string[]; commands: string[] } | null>(null);
  // Focus moves to the secret's name when it opens, so the keyboard and screen readers follow.
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus({ preventScroll: true }); }, []);

  // A photo or PDF shown inline: its object URL goes when it's hidden or the panel closes.
  const [preview, setPreview] = useState<{ mime: string; url: string } | null>(null);
  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview.url); }, [preview]);

  // Vaults this secret can be pushed to (set up in Settings → Vault providers).
  useEffect(() => {
    if (!secret || secret.linked) return;
    api.vaultProviders().then((p) => setProviders(p.filter((x) => x.pushConfigured))).catch(() => {});
  }, [secret]);

  if (!secret) {
    return (
      <section className="detail-pane detail-empty">
        <div className="empty-state">
          <img src="/keylo.svg" alt="" width={72} height={72} />
          <h2>Select a secret</h2>
          <p className="muted">Values stay encrypted until you reveal or copy them.</p>
          <p className="muted">{shortcut("N")} new · {shortcut("F")} search · {shortcut("L")} lock</p>
        </div>
      </section>
    );
  }

  // A binary value (a keystore, a .p12) is never shown as text: its main row becomes a file panel.
  // An older binary secret not yet marked shows up when revealed (its value comes back absent).
  const mainId = link ? null : type ? type.fields.find((f) => f.main)?.id ?? null : "value";
  const binaryKind = link ? null : secret.binary ?? (revealed && !type && !("value" in revealed) ? "Binary" : null);
  const rows = rowsFor(secret, type).filter((r) => !(binaryKind && r.id === mainId));
  const previewable = !link && canPreview(secret, binaryKind);
  const photos = rows.filter((r) => r.image);
  const mainIsPhoto = type?.fields.find((f) => f.main)?.kind === "Image";
  const env = link?.perEnvironment ? environment : null;
  const reference = `${secret.name}${env && env !== link?.defaultEnvironment ? `@${env}` : ""}`;
  const mainLabel = link
    ? link.fields.find((f) => f.id === link.mainField)?.label.toLowerCase() ?? "value"
    : type?.fields.find((f) => f.main)?.label.toLowerCase() ?? "value";

  const copy = async (field?: string) => {
    setReading(!!link);
    const seconds = await run(() => api.copy(secret.name, field, env));
    setReading(false);
    if (seconds !== undefined) {
      setCopied(field ?? "main");
      setTimeout(() => setCopied(null), 1500);
      toast(`Copied. The clipboard clears in ${seconds}s.`);
    }
  };

  // Copy a plain-text label (the name or the category path) — no reveal, no value involved.
  const copyText = async (text: string, mark: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(mark);
      setTimeout(() => setCopied((c) => (c === mark ? null : c)), 1500);
      toast(`Copied "${text}".`);
    } catch {
      toast("Couldn't copy.", true);
    }
  };
  const copyName = () => copyText(secret.name, "name");

  const reveal = async () => {
    if (revealed) { setCustomShown(null); return setRevealed(null); }
    setReading(!!link);
    const values = await run(() => api.reveal(secret.name, false, env));
    setReading(false);
    if (values) setRevealed(values);
    // The same identity check covers its hidden custom fields.
    if (values && !link && custom.some((f) => f.hidden)) {
      const all = await run(() => api.customFields(secret.name, true));
      if (all) setCustomShown(all);
    }
    // It turned out to be binary (saved before that was recorded): it's marked now; pick that up.
    if (values && !link && !type && !secret.binary && !("value" in values)) await props.onChanged();
  };

  const showFile = async () => {
    if (preview) return setPreview(null);
    const p = await run(() => api.previewSecret(secret.name));
    if (!p) return;
    const bytes = Uint8Array.from(atob(p.data), (c) => c.charCodeAt(0));
    setPreview({ mime: p.mime, url: URL.createObjectURL(new Blob([bytes], { type: p.mime })) });
  };

  const saveToFile = async () => {
    const path = await run(() => api.exportSecretToFile(secret.name));
    if (path) toast(`Saved to ${path}.`);
  };

  const replaceFromFile = async () => {
    const saved = await run(() => api.replaceSecretFromFile(secret.name));
    if (saved) {
      setRevealed(null);
      toast(`Replaced the value of '${secret.name}'.`);
      await props.onChanged(saved.name);
    }
  };

  const edit = async () => {
    // A link's details only: its values stay in the vault.
    if (secret.linked) return props.onEdit({});
    const values = await run(() => api.reveal(secret.name, true));
    if (values) props.onEdit(values);
  };

  const togglePin = async () => {
    await run(() => api.setPinned(secret.name, !secret.pinned));
    await props.onChanged();
  };

  const editTampered = async () => {
    const r = await run(() => api.policySecretReview(secret.name));
    if (r) { setTamperedRules({ egress: r.egress, commands: r.commands }); setTab("rules"); }
  };

  const remove = async () => {
    setConfirmDelete(false);
    const done = await run(async () => { await api.remove(secret.name); return true; });
    if (done) {
      toast(`Deleted '${secret.name}'.`);
      await props.onChanged(null);
    }
  };

  // Rules: who can use it, where agents may send it, which commands may get it. Changing any of
  // them asks for the identity check, so they live on their own tab; Details is what you came for.
  const appOnlyFixed = !!secret.appOnly && secret.appOnly.kind !== "untrusted";
  const showBroker = props.usage === "all" && !link && !appOnlyFixed;
  const real = (rules: string[]) => rules.filter((r) => r !== POLICY_DENY_ALL);
  const inheritedEgress = real(props.category?.inheritedEgress ?? []);
  const inheritedCommands = real(props.category?.inheritedCommands ?? []);
  const own = tamperedRules ?? { egress: real(secret.egress ?? []), commands: real(secret.commands ?? []) };
  const union = (a: string[], b: string[]) => new Set([...a, ...b].map((r) => r.toLowerCase())).size;
  const limits = showBroker ? union(own.egress, inheritedEgress) + union(own.commands, inheritedCommands) : 0;
  const tampered = !!secret.policyTampered && !tamperedRules;
  const rulesBadge = tampered
    ? <span className="tab-badge warn" aria-hidden="true">!</span>
    : secret.appOnly
      ? <span className="tab-badge" aria-hidden="true">App only</span>
      : limits > 0 ? <span className="tab-badge" aria-hidden="true">{limits}</span> : null;
  const rulesName = tampered ? "Rules, changed outside Keylo" : secret.appOnly ? "Rules, Keylo app only" : limits > 0 ? `Rules, ${limits} limit${limits === 1 ? "" : "s"}` : undefined;
  const hasPassword = link ? link.fields.some((f) => f.id === "password") : !!type?.fields.some((f) => f.id === "password");
  // Earlier values live inside the encrypted value, so how many there are isn't known without the
  // identity check: offer the list only where one can exist (a value that changed, or a login).
  const mayHaveEarlier = !link && !!secret.type && (hasPassword || !secret.createdAt || (!!secret.secretChangedAt && secret.secretChangedAt !== secret.createdAt));

  const moreItems: MenuItem[] = [
    { label: "Move to folder…", icon: <FolderInput size={16} />, run: props.onMove },
    ...providers.map((p) => ({ label: `Push to ${p.name}…`, icon: <Send size={16} />, run: () => setPushing(p) })),
    "separator",
    { label: "Delete…", icon: <Trash2 size={16} />, danger: true, run: () => setConfirmDelete(true) },
  ];

  return (
    <section className="detail-pane detail-tabbed" aria-label={secret.name}>
      <div className="detail-top">
      <header className="detail-header">
        <button className="detail-icon-button" onClick={() => setStyling(true)}
          title="Change its icon and color" aria-label={`Change the icon and color of ${leaf(secret.name)}`}>
          <SecretIcon secret={secret} type={type} category={props.category} size={48} />
          <span className="detail-icon-badge" aria-hidden="true"><Palette size={12} /></span>
        </button>
        <div className="detail-title">
          {secret.category && <div className="detail-crumb muted" title={secret.category}>{secret.category}</div>}
          <div className="detail-name">
            <h1 ref={heading} tabIndex={-1}>{leaf(secret.name)}</h1>
            <button className="icon-button small" onClick={copyName} title={`Copy the full reference "${secret.name}"`}
              aria-label={`Copy the reference ${secret.name}`}>
              {copied === "name" ? <Check size={15} /> : <Copy size={15} />}
            </button>
          </div>
          <div className="chips">
            <span className="chip">{link ? `Linked · ${link.providerName}` : type?.name ?? "Secret"}</span>
            {link?.perEnvironment && <span className="chip chip-soft">per environment</span>}
          </div>
        </div>
      </header>

      <div className="toolbar">
        {binaryKind && previewable ? (
          <>
            <button className="button primary" onClick={showFile}>
              {preview ? <EyeOff size={16} /> : <Eye size={16} />} {preview ? "Hide" : binaryKind === "PDF" ? "View PDF" : "View photo"}
            </button>
            <button className="button" onClick={saveToFile} title="Write its exact bytes to a file (asks for the identity check)">
              <Download size={16} /> Save to file…
            </button>
          </>
        ) : binaryKind ? (
          <button className="button primary" onClick={saveToFile} title="Write its exact bytes to a file (asks for the identity check)">
            <Download size={16} /> Save to file…
          </button>
        ) : mainIsPhoto ? null : (
          <button className="button primary" onClick={() => copy()} disabled={reading}>
            {copied === "main" ? <Check size={16} /> : <Copy size={16} />} Copy {mainLabel}
          </button>
        )}
        {rows.some((r) => r.secret) && (
          <button className={mainIsPhoto ? "button primary" : "button"} onClick={reveal} disabled={reading}>
            {revealed ? <EyeOff size={16} /> : <Eye size={16} />} {revealed ? "Hide" : mainIsPhoto ? "Show photos" : "Show"}
          </button>
        )}
        <button className="button" onClick={edit}><Pencil size={16} /> Edit</button>
        <span className="toolbar-gap" />
        <button className="icon-button" onClick={togglePin} title={secret.pinned ? "Unpin" : "Pin to the top of Secrets"} aria-label={secret.pinned ? "Unpin" : "Pin"}>
          {secret.pinned ? <PinOff size={18} /> : <Pin size={18} />}
        </button>
        <MenuButton className="icon-button" label="More actions" title="More: move, push, delete" items={moreItems} align="right">
          <MoreHorizontal size={18} />
        </MenuButton>
      </div>

      {secret.policyTampered && !tamperedRules && (
        <div className="policy-secret-tampered" role="alert">
          <ShieldAlert size={16} />
          <div>
            <b>This secret's rules were changed outside Keylo.</b> Agents and commands can't use it until you review the change.
            <div className="policy-secret-actions">
              <button className="button small" onClick={() => openPolicyReview({ secret: secret.name })}>Review</button>
              <button className="button small ghost" onClick={editTampered}><Pencil size={14} /> Edit rules</button>
            </div>
          </div>
        </div>
      )}

      <Tabs id={tabsId} label="Secret" className="detail-tabs" value={tab} onChange={setTab}
        tabs={[
          { id: "details", label: "Details", icon: <FileText size={15} aria-hidden /> },
          // Use: how programs get it (the command examples). Not with "passwords only".
          ...(props.usage !== "passwords" ? [{ id: "use" as const, label: "Use", icon: <Terminal size={15} aria-hidden /> }] : []),
          { id: "rules", label: "Rules", icon: <ListChecks size={15} aria-hidden />, badge: rulesBadge, ariaLabel: rulesName },
          { id: "history", label: "History", icon: <History size={15} aria-hidden /> },
        ]} />
      </div>

      <TabPanel id={tabsId} value={tab} className="detail-body">
      {tab === "details" ? (
      <>
      {link && (
        <div className="link-box">
          <Link2 size={16} />
          <div>
            <div>
              Linked to <strong>{link.title}</strong> in {link.providerName}
              {link.where && !link.perEnvironment && <span className="muted"> · {link.where}</span>}
            </div>
            <div className="muted small-text">
              {link.perEnvironment
                ? "Read from the chosen environment's account each time it's used; nothing is copied into Keylo."
                : "Read from there each time it's used; nothing is copied into Keylo."}
            </div>
            {link.perEnvironment && (
              link.environments.length === 0 ? (
                <div className="warning small-text">No environments yet: add them in Settings → Vault providers.</div>
              ) : (
                <div className="env-picker" role="radiogroup" aria-label="Environment">
                  {link.environments.map((e) => (
                    <button key={e.name} role="radio" aria-checked={environment === e.name}
                      className={`chip-button${environment === e.name ? " active" : ""}`}
                      onClick={() => { setEnvironment(e.name); setRevealed(null); }}
                      title={[e.profile ?? "default credentials", e.region, e.alwaysAsk ? "agents always ask" : null].filter(Boolean).join(" · ")}>
                      {e.name}{e.name === link.defaultEnvironment && <span className="muted"> · default</span>}
                      {e.alwaysAsk && <span className="ask-dot" aria-label="always asks" />}
                    </button>
                  ))}
                </div>
              )
            )}
          </div>
        </div>
      )}
      {reading && <p className="muted small-text">Waiting for {link?.providerName ?? "the vault"}… approve it if it asks.</p>}

      <dl className="fields">
        {binaryKind && (
          <div className="field-row">
            <dt>{type?.fields.find((f) => f.main)?.label ?? "Value"}</dt>
            <dd className="binary-value">
              <span className="binary-summary">
                <span className="chip">Binary</span>
                <span>{formatBytes(secret.size)}</span>
                {binaryKind !== "Binary" && <span className="muted">· {binaryKind}</span>}
              </span>
              {preview && <FilePreview preview={preview} onClose={() => setPreview(null)} />}
              {binaryKind && !previewable && (
                <span className="muted small-text">{binaryKind === "Binary" ? "This file can't be shown here." : "Keys, certificates and archives are never shown on screen."} Save it to a file to use it.</span>
              )}
              <span className="binary-actions">
                <button className="button small" onClick={saveToFile} title="Write its exact bytes to a file (asks for the identity check)">
                  <Download size={14} /> Save to file…
                </button>
                <button className="button small" onClick={replaceFromFile} title="Replace the value with a file's bytes; everything else stays">
                  <FileUp size={14} /> Replace from file…
                </button>
              </span>
            </dd>
          </div>
        )}
        {rows.filter((r) => !r.image).map((r) => {
          if (r.otp) return <OtpRow key={r.id} name={secret.name} field={r.id} label={r.label} run={run}
            copied={copied === r.id} onCopy={() => copy(r.id)} autoRefresh={props.autoRefreshCodes} />;
          const value = r.secret || link ? revealed?.[r.id] ?? null : r.value;
          return (
            <div className="field-row" key={r.id}>
              <dt>{r.label}</dt>
              <dd>
                {value === null ? (
                  <span className="masked" aria-label="hidden">{r.secret ? "••••••••••••" : "—"}</span>
                ) : (
                  <span className={`field-value${r.multiline ? " multiline" : ""}${r.secret ? " mono" : ""}`}>{value}</span>
                )}
                <button className="icon-button small" onClick={() => copy(r.id)} disabled={reading} title={`Copy ${r.label.toLowerCase()}`} aria-label={`Copy ${r.label}`}>
                  {copied === r.id ? <Check size={15} /> : <Copy size={15} />}
                </button>
              </dd>
            </div>
          );
        })}
        {!link && custom.map((f) => {
          const value = f.hidden ? (revealed ? customShown?.find((c) => c.name === f.name)?.value ?? null : null) : f.value;
          const mark = `custom:${f.name}`;
          return (
            <div className="field-row" key={mark}>
              <dt title="A custom field">{f.name}</dt>
              <dd>
                {value === null ? (
                  <span className="masked" aria-label="hidden">••••••••••••</span>
                ) : (
                  <span className={`field-value${value.includes("\n") ? " multiline" : ""}${f.hidden ? " mono" : ""}`}>{value}</span>
                )}
                <button className="icon-button small" onClick={async () => {
                  const seconds = await run(() => api.copy(secret.name, f.name));
                  if (seconds !== undefined) {
                    setCopied(mark);
                    setTimeout(() => setCopied(null), 1500);
                    toast(`Copied. The clipboard clears in ${seconds}s.`);
                  }
                }} title={`Copy ${f.name}`} aria-label={`Copy ${f.name}`}>
                  {copied === mark ? <Check size={15} /> : <Copy size={15} />}
                </button>
              </dd>
            </div>
          );
        })}
        {link && revealed && Object.keys(revealed).filter((k) => !rows.some((r) => r.id === k)).map((k) => (
          // Fields added to the item since it was linked.
          <div className="field-row" key={k}>
            <dt>{k}</dt>
            <dd><span className="field-value mono">{revealed[k]}</span></dd>
          </div>
        ))}
        {secret.notes && (
          <div className="field-row">
            <dt>Notes</dt>
            <dd><span className="field-value multiline">{secret.notes}</span></dd>
          </div>
        )}
        <div className="field-row">
          <dt>Tags</dt>
          <dd>
            <TagEditor tags={secret.tags ?? []} suggestions={props.allTags ?? []} onOpenTag={props.onOpenTag}
              onSave={async (tags) => {
                const saved = await run(() => api.setTags(secret.name, tags));
                if (saved) await props.onChanged(saved.name);
                return !!saved;
              }} />
          </dd>
        </div>
      </dl>

      {photos.length > 0 && (
        <div className="photo-section">
          {photoRows(photos).map((row) => (
            <div className="photo-row" key={row.title}>
              <span className="photo-row-title">{row.title}</span>
              <div className="photo-row-cards">
                {row.items.map(({ field, label }) => (
                  <PhotoView key={field.id} label={label} value={revealed?.[field.id] ?? null} onReveal={reveal} />
                ))}
              </div>
            </div>
          ))}
        </div>
      )}


      <SecretDates secret={secret} type={type} />
      <p className="meta">
        {link ? `A link; values stay in ${link.providerName}.` : secret.fileBacked ? `Stored as a ${props.info.fileProtection}-encrypted file.` : `Stored in ${props.info.storeName}.`}
      </p>
      {hasPassword && <AccountKindBox key={`kind:${secret.name}`} name={secret.name} updatedAt={secret.updatedAt} run={run} />}
      </>
      ) : tab === "history" ? (
        <SecretHistory key={`history:${secret.name}`} name={secret.name} earlier={mayHaveEarlier} passwords={hasPassword}
          run={run} onActivityFor={props.onActivityFor} />
      ) : tab === "use" ? (
      <div className="use-box">
        <h3><Terminal size={15} /> Use it in a command</h3>
        {binaryKind ? (
          <p className="muted">
            A binary value can't be an environment variable. Keylo writes it to a private temporary file, sets the
            variable to that file's path, and deletes the file when the program after <code>--</code> exits.
          </p>
        ) : (
          <p className="muted">
            Keylo starts the program after <code>--</code> with the value in an environment variable. It never
            shows on screen. These work in PowerShell, Command Prompt, bash and zsh.
            {link?.perEnvironment && " Add @ENV to the name for another environment."}
          </p>
        )}
        <CommandBuilder reference={reference} binary={!!binaryKind} presets={binaryKind ? [] : presetsFor(secret)} defaultVariable={variableFor(secret)} run={run}
          hints={[leaf(secret.name), secret.name, secret.category ?? "", secret.type ?? ""]}
          fields={link
            ? link.fields.map((f) => ({ id: f.id, label: f.label, main: f.id === link.mainField }))
            : (type?.fields ?? []).filter((f) => f.kind !== "Image").map((f) => ({ id: f.id, label: f.label, main: f.main }))}
          rules={showBroker ? [...own.commands, ...inheritedCommands] : []}
          onOpenRules={showBroker ? () => setTab("rules") : undefined} />
        {binaryKind && <WriteToFile reference={reference} name={leaf(secret.name)} />}
        <p className="muted small-text">
          Don't put <code>$VAR</code> or <code>%VAR%</code> in
          the command: your shell fills those in before Keylo runs, while they're still empty.
        </p>
        {showBroker && (
          <p className="muted small-text">
            To limit which commands can use it, or where agents can send it, see{" "}
            <button type="button" className="linklike" onClick={() => setTab("rules")}>Rules</button>.
          </p>
        )}
      </div>
      ) : (
      <div className="rules-stack">
        {tampered ? (
          <p className="muted">Review the change above first. Until then, agents and commands can't use this secret.</p>
        ) : (
          <>
            <VisibilityBox secret={secret} run={run} onChanged={props.onChanged} />
            {showBroker && (
              <>
                {secret.type === "ssh_key"
                  // An SSH key's rules are the servers it may sign in to (Keylo's SSH agent).
                  ? <SshKeyBox secret={{ ...secret, egress: own.egress }} inherited={inheritedEgress} run={run} onChanged={props.onChanged} />
                  : <EgressBox secret={{ ...secret, egress: own.egress }} inherited={inheritedEgress} run={run} onChanged={props.onChanged} />}
                <CommandBox secret={{ ...secret, commands: own.commands }} inherited={inheritedCommands} run={run} onChanged={props.onChanged} />
              </>
            )}
            {props.usage === "all" && !link && <KeysBox secret={secret} onOpenKey={props.onOpenKey} />}
          </>
        )}
      </div>
      )}
      </TabPanel>

      {styling && (
        <StyleDialog secret={secret} type={type} category={props.category} run={run}
          onClose={() => setStyling(false)}
          onSaved={async () => { setStyling(false); await props.onChanged(); }} />
      )}
      {pushing && <PushDialog provider={pushing} name={secret.name} run={run} onClose={() => setPushing(null)} />}

      {confirmDelete && (
        <Modal icon={Trash2} danger
          title={`Delete '${secret.name}'?`}
          onClose={() => setConfirmDelete(false)}
          footer={
            <>
              {/* Focus starts on Cancel: Enter never deletes by accident. */}
              <button className="button" onClick={() => setConfirmDelete(false)} autoFocus>Cancel</button>
              <button className="button danger-fill" onClick={remove}>Delete</button>
            </>
          }
        >
          {link
            ? <p>Only the link is removed; {link.title} stays in {link.providerName}. Commands and agents using '{secret.name}' will stop working.</p>
            : <p>It's removed from {props.info.storeName}. Commands and agents using it will stop working. This can't be undone.</p>}
        </Modal>
      )}
    </section>
  );
}

/**
 * The access keys that can use this secret: every key covering all secrets, its folder (or a
 * parent), or it by name. Each opens on the Agents page. App-only secrets have none.
 */
function KeysBox({ secret, onOpenKey }: { secret: Secret; onOpenKey?: (keyId: string) => void }) {
  const [keys, setKeys] = useState<AccessKey[] | null>(null);
  useEffect(() => { api.keys().then(setKeys).catch(() => setKeys([])); }, []);
  if (!keys) return null;
  const lower = secret.name.toLowerCase();
  const folder = (secret.category ?? "").toLowerCase();
  const covers = (k: AccessKey) => k.scope === "all"
    || k.secrets.some((n) => n.toLowerCase() === lower)
    || (!!folder && k.categories.some((c) => { const f = c.toLowerCase(); return folder === f || folder.startsWith(`${f}/`); }));
  const list = secret.appOnly ? [] : keys.filter((k) => !k.app && !k.sandboxed && covers(k));
  return (
    <div className="visibility-box keys-box">
      <h3><KeyRound size={15} aria-hidden /> Access keys that can use it</h3>
      {secret.appOnly ? (
        <p className="muted small-text">None. Only the Keylo app can use it.</p>
      ) : list.length === 0 ? (
        <p className="muted small-text">None. An agent asks you before it uses this secret.</p>
      ) : (
        <ul className="keys-list">
          {list.map((k) => (
            <li key={k.id}>
              <button className="link-button" onClick={() => onOpenKey?.(k.id)} disabled={!onOpenKey}>{k.name}</button>
              <span className="muted small-text">
                {k.scope === "all" ? "every secret" : k.secrets.some((n) => n.toLowerCase() === lower) ? "this secret" : `folder ${k.categories.find((c) => folder === c.toLowerCase() || folder.startsWith(`${c.toLowerCase()}/`))}`}
                {k.expired ? " · expired" : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

const FROM: Record<string, string> = {
  type: "from its type",
  site: "from its website",
  name: "from its name or folder",
  default: "Keylo couldn't tell, so it's ranked last in a panic plan",
};

/**
 * The account kind the panic plan ranks this secret by, and its change-password page. Keylo works
 * the kind out; picking one here overrides it. Neither is a rule, so changing them asks nothing.
 */
function AccountKindBox({ name, updatedAt, run }: { name: string; updatedAt: string; run: Run }) {
  const toast = useToast();
  const [info, setInfo] = useState<AccountKindInfo | null>(null);
  const [kinds, setKinds] = useState<{ id: string; label: string }[]>([]);
  const [editing, setEditing] = useState(false);
  const [url, setUrl] = useState("");

  const load = () => api.accountKind(name).then(setInfo).catch(() => setInfo(null));
  useEffect(() => { load(); }, [name, updatedAt]);
  useEffect(() => { api.panicKinds().then(setKinds).catch(() => {}); }, []);
  if (!info) return null;

  const chosen = info.source === "chosen";
  const pick = (kind: string) => run(async () => {
    await api.panicSetKind(name, kind || null);
    await load();
  });
  const saveUrl = (value: string | null) => run(async () => {
    await api.accountSetChangeUrl(name, value);
    setEditing(false);
    await load();
    toast(value ? "Change-password page saved." : "Using the usual change-password page.");
  });
  const page = info.changeUrl ?? info.usualChangeUrl;

  return (
    <div className="visibility-box account-kind-box">
      <div className="visibility-top">
        <h3><UserRound size={15} aria-hidden /> Account <InfoTip topic="secret.accountKind" /></h3>
      </div>
      <dl className="acct-list">
        <dt>Kind</dt>
        <dd>
          <MenuButton className="button small acct-kind" label="Kind of account" title="What kind of account this is"
            items={[
              { label: `Let Keylo decide (${info.autoLabel})`, icon: chosen ? <span className="context-icon-gap" /> : <Check size={15} />, run: () => pick("") },
              "separator",
              ...kinds.map((k) => ({ label: k.label, icon: chosen && k.id === info.kind ? <Check size={15} /> : <span className="context-icon-gap" />, run: () => pick(k.id) })),
            ]}>
            {chosen ? info.kindLabel : info.autoLabel} <ChevronDown size={13} className="muted" aria-hidden />
          </MenuButton>
          <span className={`acct-note${info.source === "default" ? " warn-text" : ""}`}>
            {chosen ? "You picked this." : info.source === "default" ? `${FROM.default}.` : `Keylo worked this out ${FROM[info.source] ?? ""}.`}
          </span>
        </dd>

        <dt>Change password at</dt>
        <dd>
          {editing ? (
            <form className="inline-form" onSubmit={(e) => { e.preventDefault(); saveUrl(url.trim() || null); }}>
              <input autoFocus value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/account/password" />
              <button className="button small primary" type="submit">Save</button>
              <button className="button small" type="button" onClick={() => setEditing(false)}>Cancel</button>
            </form>
          ) : (
            <span className="acct-page">
              {page
                ? <button className="link-button acct-url" title={`Open ${page}`} onClick={() => run(() => api.panicOpenChange(name))}>
                    {page.replace(/^https?:\/\//, "")} <ExternalLink size={12} aria-hidden />
                  </button>
                : <span className="muted">None yet. Add its website, or enter the page.</span>}
              <button className="icon-button small" title={info.changeUrl ? "Change the page" : "Set your own page"} aria-label={info.changeUrl ? "Change the page" : "Set your own page"}
                onClick={() => { setUrl(info.changeUrl ?? ""); setEditing(true); }}><Pencil size={13} /></button>
              {info.changeUrl && (
                <button className="icon-button small" title="Use the usual page" aria-label="Use the usual page" onClick={() => saveUrl(null)}><RotateCcw size={13} /></button>
              )}
            </span>
          )}
          {info.changeUrl && !editing && <span className="acct-note">Your own page.</span>}
        </dd>
      </dl>
      <p className="muted small-text">In a panic, Keylo has you change email, bank and card passwords first.</p>
    </div>
  );
}

/**
 * Who can use it: only the Keylo app, or agents and the command line too (within the rules below).
 * A folder set to app only decides for every secret in it, so the choice is locked there.
 */
function VisibilityBox({ secret, run, onChanged }: { secret: Secret; run: Run; onChanged: (selectName?: string | null) => Promise<void> }) {
  const appOnly = !!secret.appOnly;
  const byFolder = secret.appOnly?.kind === "folder";
  const choose = async (app: boolean) => {
    if (app === appOnly || byFolder) return;
    const saved = await run(() => api.setVisibility(secret.name, app ? "app" : "agents"));
    if (saved) await onChanged(saved.name);
  };
  return (
    <div className={`visibility-box${appOnly ? " app-only" : ""}`}>
      <div className="visibility-top">
        <h3><Users size={15} aria-hidden /> Who can use it</h3>
        <div className="visibility-choice" role="radiogroup" aria-label="Who can use it">
          <button role="radio" aria-checked={appOnly} className={appOnly ? "active" : ""} disabled={byFolder} onClick={() => choose(true)}>
            <Monitor size={14} /> Keylo app only
          </button>
          <button role="radio" aria-checked={!appOnly} className={!appOnly ? "active" : ""} disabled={byFolder} onClick={() => choose(false)}>
            <Bot size={14} /> Agents and command line
          </button>
        </div>
      </div>
      <p className="muted small-text">
        {appOnly
          ? <>{secret.appOnly!.reason} Agents, the command line and headless vaults can't see or use it.{byFolder && " Change it on the folder."}</>
          : "Agents and the command line can find it and use it, within the rules below."}
      </p>
    </div>
  );
}

/**
 * "Where agents can send it" — the egress allowlist in plain language, edited in place. Adding or
 * removing a site saves immediately (keeping the value and everything else intact), so you never
 * have to open the editor to see or change it.
 */
function EgressBox({ secret, inherited, run, onChanged }: { secret: Secret; inherited: string[]; run: Run; onChanged: (selectName?: string | null) => Promise<void> }) {
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState("");
  const rules = secret.egress ?? [];
  // The folder's rules (and its ancestors') always apply here and can only be changed on the folder.
  const fromFolder = inherited.filter((r) => !rules.some((o) => o.toLowerCase() === r.toLowerCase()));
  const limited = rules.length > 0 || fromFolder.length > 0;

  const apply = async (next: string[]) => {
    const saved = await run(() => api.setEgress(secret.name, next));
    if (saved) await onChanged(secret.name);
    return !!saved;
  };
  const add = async () => {
    const v = draft.trim();
    if (!v) return;
    if (rules.includes(v)) { setDraft(""); setAdding(false); return; }
    if (await apply([...rules, v])) { toast(`This secret can now reach ${v}.`); setDraft(""); setAdding(false); }
  };
  const removeSite = async (r: string) => {
    if (await apply(rules.filter((x) => x !== r))) toast(`Removed ${r}.`);
  };

  return (
    <div className={`egress-box${limited ? " on" : ""}`}>
      <div className="egress-top">
        <span className="egress-glyph"><Globe size={16} /></span>
        <div className="egress-lead">
          <h3><Globe size={15} aria-hidden /> Where agents can send it</h3>
          <p className="muted">
            {!limited
              ? <><b className="state-open">Anywhere.</b> An agent using <code>call_with_secrets</code> can send this secret to any site. Limit it to the sites you trust and every other request is blocked before the value is read.</>
              : <><b className="state-limited">Only the sites below.</b> Every other request is blocked before the value is read.</>}
          </p>
        </div>
        <span className={`egress-state ${limited ? "limited" : "any"}`}>{limited ? "Limited" : "Anywhere"}</span>
      </div>
      <div className="egress-sites">
        {fromFolder.map((r) => (
          <span className="egress-site inherited" key={`i-${r}`} title={`Set on the ${secret.category ?? "parent"} folder — change it there`}>
            <Lock size={12} /><code>{r}</code><span className="egress-from">· from folder</span>
          </span>
        ))}
        {rules.map((r) => (
          <span className="egress-site" key={r}>
            <code>{r}</code>
            <button className="icon-button small" aria-label={`Remove ${r}`} title="Remove" onClick={() => removeSite(r)}><X size={14} /></button>
          </span>
        ))}
        {adding ? (
          <span className="egress-add">
            <input className="mono" autoFocus value={draft} spellCheck={false} autoComplete="off" placeholder="example.com"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } if (e.key === "Escape") { setDraft(""); setAdding(false); } }} />
            <button type="button" className="button small primary" onClick={add}>Add</button>
            <button type="button" className="button small" onClick={() => { setDraft(""); setAdding(false); }}>Cancel</button>
          </span>
        ) : (
          <button type="button" className="button small" onClick={() => setAdding(true)}>
            <Plus size={14} /> {limited ? "Add a site" : "Limit to a site"}
          </button>
        )}
      </div>
      <EgressSuggest
        hints={[leaf(secret.name), secret.name, secret.category ?? "", secret.type ?? ""]}
        existing={[...rules, ...fromFolder]}
        onAdd={(hosts) => apply([...rules, ...hosts.filter((h) => !rules.some((r) => r.toLowerCase() === h.toLowerCase()))])}
      />
      {adding && (
        <p className="muted small-text">
          Just the site, like <code>api.github.com</code>. Advanced: add a path or method, like <code>GET api.github.com/repos</code>.
        </p>
      )}
      {fromFolder.length > 0 && (
        <p className="muted small-text egress-foot">
          {fromFolder.length === 1 ? "1 site is" : `${fromFolder.length} sites are`} set on the <b>{secret.category}</b> folder and
          always apply — open that folder to change them. Here you can only add more.
        </p>
      )}
    </div>
  );
}

/**
 * "Which commands can use it" — the command allowlist (run_with_secrets) in plain language, edited in
 * place. A command-limited secret is only ever handed to an approved program, run on its own.
 */
function CommandBox({ secret, inherited, run, onChanged }: { secret: Secret; inherited: string[]; run: Run; onChanged: (selectName?: string | null) => Promise<void> }) {
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState("");
  const rules = secret.commands ?? [];
  // The folder's rules (and its ancestors') always apply here and can only be changed on the folder.
  const fromFolder = inherited.filter((r) => !rules.some((o) => o.toLowerCase() === r.toLowerCase()));
  const limited = rules.length > 0 || fromFolder.length > 0;

  const apply = async (next: string[]) => {
    const saved = await run(() => api.setCommands(secret.name, next));
    if (saved) await onChanged(secret.name);
    return !!saved;
  };
  const add = async () => {
    const v = draft.trim();
    if (!v) return;
    if (rules.includes(v)) { setDraft(""); setAdding(false); return; }
    if (await apply([...rules, v])) { toast(`This secret can now be used with ${v}.`); setDraft(""); setAdding(false); }
  };
  const removeCmd = async (r: string) => {
    if (await apply(rules.filter((x) => x !== r))) toast(`Removed ${r}.`);
  };

  return (
    <div className={`egress-box${limited ? " on" : ""}`}>
      <div className="egress-top">
        <span className="egress-glyph"><Terminal size={16} /></span>
        <div className="egress-lead">
          <h3><Terminal size={15} aria-hidden /> Which commands can use it</h3>
          <p className="muted">
            {!limited
              ? <><b className="state-open">Any command.</b> An agent using <code>run_with_secrets</code> can hand this secret to any program. Limit it to the commands you trust and every other command is blocked before the value is read.</>
              : <><b className="state-limited">Only the commands below</b>, each run on its own, directly rather than through a shell (no pipes or chaining). Every other command is blocked before the value is read.</>}
          </p>
        </div>
        <span className={`egress-state ${limited ? "limited" : "any"}`}>{limited ? "Limited" : "Any command"}</span>
      </div>
      <div className="egress-sites">
        {fromFolder.map((r) => (
          <span className="egress-site inherited" key={`i-${r}`} title={`Set on the ${secret.category ?? "parent"} folder — change it there`}>
            <Lock size={12} /><code>{r}</code><span className="egress-from">· from folder</span>
          </span>
        ))}
        {rules.map((r) => (
          <span className="egress-site" key={r}>
            <code>{r}</code>
            <button className="icon-button small" aria-label={`Remove ${r}`} title="Remove" onClick={() => removeCmd(r)}><X size={14} /></button>
          </span>
        ))}
        {adding ? (
          <span className="egress-add">
            <input className="mono" autoFocus value={draft} spellCheck={false} autoComplete="off" placeholder="aws"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } if (e.key === "Escape") { setDraft(""); setAdding(false); } }} />
            <button type="button" className="button small primary" onClick={add}>Add</button>
            <button type="button" className="button small" onClick={() => { setDraft(""); setAdding(false); }}>Cancel</button>
          </span>
        ) : (
          <button type="button" className="button small" onClick={() => setAdding(true)}>
            <Plus size={14} /> {limited ? "Add a command" : "Limit to a command"}
          </button>
        )}
      </div>
      <EgressSuggest
        hints={[leaf(secret.name), secret.name, secret.category ?? "", secret.type ?? ""]}
        existing={[...rules, ...fromFolder]}
        valuesOf={(s) => s.commands ?? []}
        programs
        onAdd={(cmds) => apply([...rules, ...cmds.filter((c) => !rules.some((r) => r.toLowerCase() === c.toLowerCase()))])}
      />
      {adding && (
        <p className="muted small-text">
          Just the program, like <code>aws</code>. Advanced: require leading arguments, like <code>git push</code>.
        </p>
      )}
      {fromFolder.length > 0 && (
        <p className="muted small-text egress-foot">
          {fromFolder.length === 1 ? "1 command is" : `${fromFolder.length} commands are`} set on the <b>{secret.category}</b> folder and
          always apply — open that folder to change them. Here you can only add more.
        </p>
      )}
    </div>
  );
}

/** Confirms a push: where it goes, and whether it creates an item or updates the one pushed before. */
/**
 * "Icon and color": a secret's own look, changed from its page without opening the editor. Shows it
 * as it will look; Default goes back to its folder's look, else its type's.
 */
function StyleDialog({ secret, type, category, run, onClose, onSaved }: {
  secret: Secret; type: SecretType | undefined; category: CategorySummary | undefined; run: Run;
  onClose: () => void; onSaved: () => Promise<void>;
}) {
  const [icon, setIcon] = useState<string | null>(secret.icon ?? null);
  const [color, setColor] = useState<string | null>(secret.color ?? null);
  const [busy, setBusy] = useState(false);
  const changed = icon !== (secret.icon ?? null) || color !== (secret.color ?? null);
  const sites = sitesOf(type ? type.fields.filter((f) => f.kind === "Url").map((f) => secret.fields[f.id]) : []);
  const save = async () => {
    setBusy(true);
    const saved = await run(() => api.setSecretStyle(secret.name, icon, color));
    setBusy(false);
    if (saved) await onSaved();
  };
  return (
    <Modal icon={Palette} title={`Icon and color for ${leaf(secret.name)}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" onClick={save} disabled={!changed || busy}>Save</button>
      </>}>
      <div className="style-preview">
        <SecretIcon secret={{ ...secret, icon, color }} type={type} category={category} size={48} />
        <span className="muted small-text">{icon || color ? "Its own" : "From its folder or type"}</span>
        {(icon || color) && (
          <button type="button" className="link-button" onClick={() => { setIcon(null); setColor(null); }}>Use the default</button>
        )}
      </div>
      <div className="form-row">
        <span className="form-label">Color</span>
        <ColorPicker value={color} onChange={setColor} />
      </div>
      <div className="form-row">
        <span className="form-label">Icon</span>
        <IconPicker value={icon} allowDefault sites={sites} onChange={setIcon} />
      </div>
    </Modal>
  );
}

/**
 * Its dates, a tile each: added, when its value last changed (with its age; a password over a year
 * old is red), last used and last updated. A date Keylo didn't keep yet (a secret from before this
 * version) says what's known: "before" the oldest date it has.
 */
function SecretDates({ secret, type }: { secret: Secret; type: SecretType | undefined }) {
  // A login's (or database's) password; an API key's secret is a value, not a password.
  const isPassword = type?.fields.some((f) => f.id === "password") ?? false;
  const oldest = [secret.secretChangedAt, secret.updatedAt].filter((d): d is string => !!d).sort()[0];
  const exact = (iso: string) => new Date(iso).toLocaleString();
  const now = Date.now();
  const DAY = 86_400_000;
  const days = (iso: string) => Math.max(0, Math.floor((now - new Date(iso).getTime()) / DAY));
  const ageText = (d: number) => (d === 0 ? "today" : d === 1 ? "1 day old" : d < 60 ? `${d} days old` : d < 730 ? `${Math.round(d / 30.4)} months old` : `${Math.round(d / 365)} years old`);

  const valueSince = secret.secretChangedAt ?? secret.createdAt ?? null;
  const age = valueSince ? days(valueSince) : null;
  const items: { key: string; icon: ReactNode; label: string; value: string; at: string | null; title?: string; sub?: string; old?: boolean }[] = [
    secret.createdAt
      ? { key: "added", icon: <Sparkles size={14} />, label: "Added", value: dateLabel(secret.createdAt), at: secret.createdAt, title: exact(secret.createdAt) }
      : { key: "added", icon: <Sparkles size={14} />, label: "Added", value: `before ${dateLabel(oldest)}`, at: null, title: "Added before Keylo kept this date" },
    {
      key: "changed", icon: <KeyRound size={14} />, label: isPassword ? "Password changed" : "Value changed",
      value: secret.secretChangedAt ? dateLabel(secret.secretChangedAt) : "not since added",
      at: secret.secretChangedAt ?? null, title: secret.secretChangedAt ? exact(secret.secretChangedAt) : "Keylo hasn't seen it change",
      sub: age !== null && age > 0 ? ageText(age) : undefined, old: isPassword && age !== null && age > 365,
    },
    secret.lastUsedAt
      ? { key: "used", icon: <Zap size={14} />, label: "Last used", value: dateLabel(secret.lastUsedAt), at: secret.lastUsedAt, title: exact(secret.lastUsedAt) }
      : { key: "used", icon: <Zap size={14} />, label: "Last used", value: "never", at: null, sub: "no use on record" },
    { key: "updated", icon: <Pencil size={14} />, label: "Updated", value: dateLabel(secret.updatedAt), at: secret.updatedAt, title: exact(secret.updatedAt) },
  ];

  return (
    <section className="life" aria-label="Dates">
      <dl className="life-tiles">
        {items.map((i) => (
          <div key={i.key} className={`life-tile k-${i.key}${i.old ? " old" : ""}`} title={i.title}>
            <span className="life-icon">{i.icon}</span>
            <div className="life-text">
              <dt>{i.label}</dt>
              <dd>{i.value}{i.sub && <span className="life-sub">{i.sub}</span>}</dd>
            </div>
          </div>
        ))}
      </dl>
    </section>
  );
}

function PushDialog({ provider, name, run, onClose }: { provider: VaultProvider; name: string; run: Run; onClose: () => void }) {
  const toast = useToast();
  const [preview, setPreview] = useState<PushPreview | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let current = true;
    run(() => api.pushPreview(provider.id, name)).then((p) => current && p && setPreview(p));
    return () => { current = false; };
  }, [provider, name, run]);

  const push = async () => {
    setBusy(true);
    const result = await run(() => api.pushSecret(provider.id, name));
    setBusy(false);
    if (!result) return;
    toast(result.succeeded ? `${result.message}.` : result.message, !result.succeeded);
    if (result.succeeded) onClose();
  };

  return (
    <Modal icon={Upload} title={`Push to ${provider.name}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!preview || busy} onClick={push}>
          {busy ? "Pushing…" : preview?.exists ? "Update" : "Push"}
        </button>
      </>}>
      {!preview ? (
        <p className="muted">Checking {provider.name}…</p>
      ) : (
        <>
          <p>Copies <strong>{name}</strong> to {preview.target}.</p>
          <p className={preview.exists ? "warning" : "muted"}>
            {preview.exists === true
              ? `Updates the “${name}” item Keylo pushed there before.`
              : preview.exists === false
                ? "Creates a new item, tagged as Keylo's."
                : "Creates the item, or updates the one Keylo pushed before."}
          </p>
          <p className="muted small-text">The copy there is separate: later changes in Keylo need another push.</p>
        </>
      )}
    </Modal>
  );
}

/**
 * A one-time code: hidden until shown, then the current code with a countdown, kept current while
 * shown (when the identity check allows it without asking each time).
 */
function OtpRow({ name, field, label, run, copied, onCopy, autoRefresh }: {
  name: string;
  field: string;
  label: string;
  run: Run;
  copied: boolean;
  onCopy: () => void;
  autoRefresh: boolean;
}) {
  const [code, setCode] = useState<{ code: string; until: number; period: number } | null>(null);
  const [now, setNow] = useState(Date.now());

  const load = async () => {
    const c = await run(() => api.otpCode(name, field));
    if (c) setCode({ code: c.code, until: Date.now() + c.secondsLeft * 1000, period: c.period });
  };

  useEffect(() => {
    if (!code) return;
    const tick = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(tick);
  }, [code]);

  const left = code ? Math.max(0, Math.ceil((code.until - now) / 1000)) : 0;
  useEffect(() => {
    if (code && left === 0) {
      if (autoRefresh) load();
      else setCode(null);
    }
  }, [left]); // eslint-disable-line react-hooks/exhaustive-deps

  const pretty = code ? (code.code.length === 6 ? `${code.code.slice(0, 3)} ${code.code.slice(3)}` : code.code) : "";
  return (
    <div className="field-row">
      <dt>{label}</dt>
      <dd>
        {code ? (
          <span className="field-value otp-value">
            <span className="mono otp-code">{pretty}</span>
            <span className={`otp-timer${left <= 5 ? " ending" : ""}`} title={`Changes in ${left}s`}
              style={{ ["--otp-left" as string]: `${(left / code.period) * 100}%` }}>{left}</span>
          </span>
        ) : (
          <button className="button small" onClick={load}>Show code</button>
        )}
        <button className="icon-button small" onClick={onCopy} title="Copy the current code" aria-label={`Copy ${label}`}>
          {copied ? <Check size={15} /> : <Copy size={15} />}
        </button>
      </dd>
    </div>
  );
}

/**
 * A shell-safe argument: quoted only when it has spaces (the same rule in every shell here).
 * Backslashes are doubled only before a quote or the closing quote, so a trailing one can't escape it.
 */
function arg(v: string) {
  return /[\s"]/.test(v) ? `"${v.replace(/(\\*)("|$)/g, (_, slashes: string, q: string) => slashes + slashes + (q ? '\\"' : ""))}"` : v;
}

/** Types whose value is a password someone types, not a token a tool reads. */
const PASSWORD_TYPES = new Set(["login", "password", "email_account", "database", "server", "wifi", "credit_card", "bank_account"]);

/**
 * The variable most tools expect for a well-known API key or token, else one made from its name. Only
 * by type: a website login named GitHub holds a password, which `gh` can't use as a token.
 */
function variableFor(secret: Secret) {
  const own = leaf(secret.name).toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_|_$/g, "") || "SECRET";
  if (secret.type && PASSWORD_TYPES.has(secret.type)) return own.endsWith("PASSWORD") ? own : `${own}_PASSWORD`;
  const n = secret.name.toLowerCase();
  if (/anthropic|claude/.test(n)) return "ANTHROPIC_API_KEY";
  if (/openai/.test(n)) return "OPENAI_API_KEY";
  if (/github|(^|[^a-z])gh[-_]/.test(n)) return "GH_TOKEN";
  return own;
}

/**
 * Commands to copy and run as they are: a check that the value arrives (`keylo run --check`, which
 * prints only its length), and for a database or a GitHub token, the real client, which reads its
 * password or token from the environment. None of them prints the value (and `keylo run` redacts
 * output anyway). No $ or ! in them, so PowerShell, cmd, bash and zsh all pass them through unchanged.
 */
/** A binary secret's other use: write it to a file (keylo get --out), not a `keylo run`. */
function WriteToFile({ reference, name }: { reference: string; name: string }) {
  const toast = useToast();
  const command = `keylo get ${arg(reference)} --out ${arg(name)}`;
  return (
    <div className="use-command">
      <div className="use-label">Or write it to a file</div>
      <div className="code-line">
        <code>{command}</code>
        <button className="icon-button small" aria-label="Copy: write it to a file"
          onClick={() => navigator.clipboard.writeText(command).then(() => toast("Command copied."))}>
          <Copy size={15} />
        </button>
      </div>
    </div>
  );
}

/**
 * One-click starting points for the Use tab's command builder: a database's own client, GitHub's
 * gh. Each fills the builder (program, arguments, field, variable), where it can still be changed.
 */
function presetsFor(secret: Secret): CommandPreset[] {
  const out: CommandPreset[] = [];
  const f = secret.fields ?? {};
  const host = f.host ? arg(f.host) : null;
  if (secret.type === "database" && host) {
    const port = f.port ? arg(f.port) : null;
    const user = f.username ? arg(f.username) : null;
    const db = f.database ? arg(f.database) : null;
    const parts = (...p: (string | false | null)[]) => p.filter(Boolean).join(" ");
    const pw = (label: string, program: string, variable: string, args: string) => out.push({ label, program, args, field: "password", variable });
    switch ((f.engine ?? "").toLowerCase()) {
      case "postgres": pw("Connect with psql", "psql", "PGPASSWORD", parts(`-h ${host}`, port && `-p ${port}`, user && `-U ${user}`, db && `-d ${db}`)); break;
      case "mysql": pw("Connect with mysql", "mysql", "MYSQL_PWD", parts(`-h ${host}`, port && `-P ${port}`, user && `-u ${user}`, db)); break;
      case "redis": pw("Connect with redis-cli", "redis-cli", "REDISCLI_AUTH", parts(`-h ${host}`, port && `-p ${port}`)); break;
      case "sqlserver": pw("Connect with sqlcmd", "sqlcmd", "SQLCMDPASSWORD", parts(`-S ${port ? `${host},${port}` : host}`, user && `-U ${user}`, db && `-d ${db}`)); break;
    }
  }
  if (variableFor(secret) === "GH_TOKEN") out.push({ label: "Check the token with GitHub's gh", program: "gh", args: "auth status" });
  return out;
}

/**
 * Earlier passwords (or values): kept when Doctor combined duplicates or an import updated this one.
 * Listed on request (it reads the value, so it asks for the identity check); never shown, only copied.
 */
/**
 * History: what this secret used to hold (earlier passwords, behind a click and the identity check)
 * and what happened to it: each use and change from the activity log, newest first, with who did
 * it. The full log, with filters, is in Security → Activity.
 */
function SecretHistory({ name, earlier, passwords, run, onActivityFor }: {
  name: string; earlier: boolean; passwords: boolean; run: Run; onActivityFor?: (q: string) => void;
}) {
  const SHOWN = 40;
  const [entries, setEntries] = useState<Entry[] | null>(null);
  useEffect(() => {
    let live = true;
    api.audit(2000).then((rows) => {
      if (!live) return;
      const mine = rows.filter((r) => r.secrets.includes(name) || r.moves.some(([a, b]) => a === name || b === name));
      setEntries(mergeBursts(mine.map(toEntry)));
    }).catch(() => live && setEntries([]));
    return () => { live = false; };
  }, [name]);
  return (
    <div className="history-stack">
      {earlier && (
        <div className="visibility-box">
          <h3><History size={15} aria-hidden /> Earlier {passwords ? "passwords" : "values"}</h3>
          <EarlierPasswords name={name} passwords={passwords} run={run} />
        </div>
      )}
      <div className="visibility-box">
        <div className="visibility-top">
          <h3><Activity size={15} aria-hidden /> Activity</h3>
          {onActivityFor && entries && entries.length > 0 && (
            <button type="button" className="linklike small-text" onClick={() => onActivityFor(name)}>See all in Activity</button>
          )}
        </div>
        {entries === null ? <Loading inline />
          : entries.length === 0 ? <p className="muted small-text">Nothing yet. Uses and changes show here.</p>
          : (
            <ul className="history-list">
              {entries.slice(0, SHOWN).map((e) => (
                <li key={e.i} className={e.row.operation.startsWith("refused") ? "refused" : undefined}>
                  <span className="history-what">
                    {e.verb}{e.times ? ` (${e.times} times)` : ""}
                    <span className="muted"> · {e.actor}{e.agent ? ` · ${e.agent}` : ""}{e.program && e.kind !== "you" ? ` · ${e.program}` : ""}</span>
                  </span>
                  <time className="muted" dateTime={e.row.time} title={new Date(e.row.time).toLocaleString()}>{dateLabel(e.row.time)}</time>
                </li>
              ))}
            </ul>
          )}
        {entries && entries.length > SHOWN && <p className="muted small-text">Showing the newest {SHOWN} of {entries.length}.</p>}
      </div>
    </div>
  );
}

function EarlierPasswords({ name, passwords, run }: { name: string; passwords: boolean; run: Run }) {
  const toast = useToast();
  const [list, setList] = useState<EarlierValue[] | null>(null);
  const what = passwords ? "passwords" : "values";
  const show = async () => {
    const r = await run(() => api.secretHistory(name));
    if (r) setList(r);
  };
  const copy = async (i: number) => {
    const seconds = await run(() => api.copyEarlierValue(name, i));
    if (seconds !== undefined) toast(`Copied. Clears in ${seconds}s.`);
  };
  if (list === null) {
    return <p className="small-text earlier"><button className="link-button" onClick={show}>Earlier {what}…</button></p>;
  }
  if (list.length === 0) return <p className="muted small-text earlier">No earlier {what} kept.</p>;
  return (
    <div className="small-text earlier">
      <strong>Earlier {what} ({list.length})</strong>
      <ul className="health-list">
        {list.map((e, i) => (
          <li key={i}>
            {e.field} · {new Date(e.saved).toLocaleDateString()}{e.from ? ` · from ${e.from}` : ""}{" "}
            <button className="link-button" onClick={() => copy(i)} aria-label={`Copy earlier ${e.field} ${i + 1}`}>Copy</button>
          </li>
        ))}
      </ul>
    </div>
  );
}
