import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, ArrowDown, ArrowUp, ChevronDown, Copy, Eye, EyeOff, FileUp, Globe, KeyRound, Plus, ShieldCheck, Wand2, X, Timer } from "lucide-react";
import ContextMenu, { type MenuItem } from "./ContextMenu";
import { api, formatBytes, message, type CustomFieldInput, type StagedFile, type CategorySummary, type Field, type MfaProvider, type MfaReady, type Secret, type SecretType } from "../api";
import type { Run } from "../App";
import CategoryDropdown from "./CategoryDropdown";
import EgressSuggest from "./EgressSuggest";
import TypeDropdown, { COMMON } from "./TypeDropdown";
import { ColorPicker, Drawer, IconPicker, IconView, Modal, SecretIcon, useToast } from "./ui";
import { leaf } from "../categoryTree";
import { hostOf, sitesOf } from "../iconImages";
import { PhotoInput, photoRows } from "./PhotoCard";
import Select from "./Select";

const PLAIN = "";

// Generate is for secrets you choose, like a password. Not for ones someone else issues: a card's
// number, security code and PIN, a bank account's numbers, an API key's secret, a token.
const ISSUED: Record<string, string[] | "all"> = { credit_card: "all", bank_account: "all", api_key: ["secret"], jwt: ["token", "refresh_token"] };
const canGenerate = (typeId: string, fieldId: string) => {
  const issued = ISSUED[typeId];
  return !(issued === "all" || issued?.includes(fieldId));
};




const PLAIN_FIELDS: Field[] = [
  { id: "username", label: "Username", kind: "Username", secret: false, main: false, options: null },
  { id: "value", label: "Value", kind: "SecretText", secret: true, main: true, options: null },
];

/**
 * A rough strength for a password as it's typed: length and the kinds of characters, with common
 * patterns pulled down. A guide while choosing one, not the vault's password check (Passwords and
 * Doctor do that against your other secrets and known leaks).
 */
function strengthOf(pw: string): { score: 0 | 1 | 2 | 3 | 4; label: string } {
  if (!pw) return { score: 0, label: "" };
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  let bits = pw.length * Math.log2([0, 26, 36, 62, 94][kinds] || 26);
  if (/^(.)\1+$/.test(pw) || /^(password|qwerty|letmein|admin|welcome|iloveyou|123456)/i.test(pw)) bits = Math.min(bits, 20);
  if (/(19|20)\d\d!?$/.test(pw) && pw.length < 14) bits -= 15;
  const score = bits < 36 ? 1 : bits < 60 ? 2 : bits < 90 ? 3 : 4;
  return { score, label: ["", "Weak", "Fair", "Strong", "Very strong"][score] };
}

/** The strength bar under a password field. */
function StrengthMeter({ value }: { value: string }) {
  const { score, label } = strengthOf(value);
  if (!score) return null;
  return (
    <div className={`ed-strength s${score}`} role="status" aria-live="polite">
      <span className="ed-strength-bar" aria-hidden="true">{[1, 2, 3, 4].map((i) => <span key={i} className={i <= score ? "on" : undefined} />)}</span>
      <span className="ed-strength-label">{label}</span>
    </div>
  );
}

/** A saved one-time code, live: the current code and the seconds it has left. */
function LiveCode({ name, field }: { name: string; field: string }) {
  const [code, setCode] = useState<{ code: string; secondsLeft: number; period: number } | null>(null);
  useEffect(() => {
    let live = true;
    const tick = () => api.otpCode(name, field).then((c) => { if (live) setCode(c); }).catch(() => { if (live) setCode(null); });
    tick();
    const t = setInterval(tick, 1000);
    return () => { live = false; clearInterval(t); };
  }, [name, field]);
  if (!code) return null;
  return (
    <div className="ed-otp" aria-label={`Current code ${code.code}, ${code.secondsLeft} seconds left`}>
      <span className="ed-otp-code mono">{code.code.replace(/(\d{3})(?=\d)/, "$1 ")}</span>
      <span className="ed-otp-ring" style={{ "--left": code.secondsLeft / code.period } as React.CSSProperties} aria-hidden="true" />
      <span className="muted small-text">{code.secondsLeft}s</span>
    </div>
  );
}

/** Adds or edits a secret. `values` are the revealed fields of the secret being edited. */
export default function SecretEditor(props: {
  secret: Secret | null;
  values: Record<string, string> | null;
  /** A new secret's starting folder: the one open on the left. */
  folder?: string;
  types: SecretType[];
  categories: CategorySummary[];
  categoryOf: (s: Secret) => CategorySummary | undefined;
  run: Run;
  onClose: () => void;
  onSaved: (saved: Secret) => void;
}) {
  const editing = props.secret;
  const [typeId, setTypeId] = useState<string>(editing?.type ?? (editing ? PLAIN : "api_key"));
  // A secret's identity is its full path; the name field edits the leaf, the category picker the rest.
  const [name, setName] = useState(leaf(editing?.name ?? ""));
  const [category, setCategory] = useState(editing?.category ?? props.folder ?? "");
  const [notes, setNotes] = useState(editing?.notes ?? "");
  const [icon, setIcon] = useState<string | null>(editing?.icon ?? null);
  const [color, setColor] = useState<string | null>(editing?.color ?? null);
  const [egress, setEgress] = useState<string[]>(editing?.egress ?? []);
  const [styling, setStyling] = useState(false);
  const [fields, setFields] = useState<Record<string, string>>(() => ({ ...(props.values ?? {}) }));
  const [shown, setShown] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  // MFA provisioning: providers that can set up a login's one-time code (AWS…).
  const [providers, setProviders] = useState<MfaProvider[]>([]);
  const [setup, setSetup] = useState<{ provider: MfaProvider; fieldId: string } | null>(null);
  const [mfaDone, setMfaDone] = useState<string | null>(null);
  // An empty one-time code shows only "Add a one-time code": a menu of known providers and Custom…,
  // which asks for the setup key in a small dialog.
  const [otpKey, setOtpKey] = useState<{ fieldId: string; draft: string } | null>(null);
  const [otpMenu, setOtpMenu] = useState<{ x: number; y: number; items: MenuItem[] } | null>(null);

  const linked = !!editing?.linked;
  // Custom fields: extra fields beyond its type's own. Loaded with their values when editing (the
  // edit already passed the identity check). `key` keeps each row's identity while it's renamed.
  type CustomRow = CustomFieldInput & { key: number };
  const nextKey = useRef(0);
  const [custom, setCustom] = useState<CustomRow[]>([]);
  const [customLoaded, setCustomLoaded] = useState<CustomFieldInput[] | null>(editing && !linked && editing.type ? null : []);
  const [customShown, setCustomShown] = useState<Record<number, boolean>>({});
  const [customFailed, setCustomFailed] = useState(false);
  useEffect(() => {
    if (!editing || linked || !editing.type) return;
    // Always read from the value (the names kept with its details are only for search), so saving
    // never clears fields the details didn't list.
    let live = true;
    api.customFields(editing.name, true).then((all) => {
      if (!live) return;
      const rows = all.map((f) => ({ name: f.name, value: f.value ?? "", hidden: f.hidden }));
      setCustomLoaded(rows);
      setCustom(rows.map((r) => ({ ...r, key: nextKey.current++ })));
    // Unreadable: leave them as they are (saving sends nothing about them, so nothing is cleared).
    }).catch((e) => { if (live) { setCustomFailed(true); toast(message(e), true); } });
    return () => { live = false; };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const setCustomRow = (key: number, change: Partial<CustomFieldInput>) => setCustom((rows) => rows.map((r) => (r.key === key ? { ...r, ...change } : r)));
  const moveCustom = (key: number, by: number) => setCustom((rows) => {
    const i = rows.findIndex((r) => r.key === key);
    const j = i + by;
    if (i < 0 || j < 0 || j >= rows.length) return rows;
    const next = rows.slice();
    [next[i], next[j]] = [next[j], next[i]];
    return next;
  });
  const customOut = (rows: CustomFieldInput[]) => rows.map(({ name, value, hidden }) => ({ name: name.trim(), value, hidden }));
  // A file chosen for the main value (From file… or dropped): saved as its exact bytes.
  const [file, setFile] = useState<StagedFile | null>(null);
  const [dropping, setDropping] = useState(false);
  const fileRef = useRef<StagedFile | null>(null);
  fileRef.current = file;
  // The app holds a chosen file's bytes until it's saved; let go of them when the editor closes.
  useEffect(() => () => { if (fileRef.current) api.discardStagedFile(fileRef.current.token).catch(() => {}); }, []);
  // The secret being edited holds a binary value (never sent here): it's kept as it is unless replaced.
  const storedBinary = !!editing && !linked
    && (editing.binary ? true : !editing.type && !!props.values && !("value" in props.values))
    ? editing.binary ?? "Binary" : null;
  const type = props.types.find((t) => t.id === typeId);
  const fieldsOf = (id: string): Field[] => props.types.find((t) => t.id === id)?.fields ?? PLAIN_FIELDS;
  const formFields = useMemo(
    // A link's values live in its vault: only its name and details are edited here.
    () => linked ? [] : type?.fields ?? PLAIN_FIELDS,
    [type, linked],
  );

  // Load MFA providers once, for a login with a one-time code field (a new one lists them as "Save first").
  const hasTotp = formFields.some((f) => f.kind === "Totp");
  useEffect(() => {
    if (hasTotp && providers.length === 0) api.mfaProviders().then(setProviders).catch(() => {});
  }, [editing, hasTotp]); // eslint-disable-line react-hooks/exhaustive-deps

  // Changing an existing secret's type: values move to the new type's fields with the same id, or
  // the same role (main value, username, website). What has no place there is listed before saving.
  const originalType = editing ? editing.type ?? PLAIN : null;
  const [dropped, setDropped] = useState<string[]>([]);
  const changeType = (id: string) => {
    if (!editing) return setTypeId(id);
    const from = fieldsOf(originalType ?? PLAIN);
    const to = fieldsOf(id);
    const original = props.values ?? {};
    const next: Record<string, string> = {};
    const used = new Set<string>();
    const move = (dest: Field | undefined, src: Field | undefined) => {
      if (!dest || !src || next[dest.id] || used.has(src.id) || !original[src.id]) return;
      next[dest.id] = original[src.id];
      used.add(src.id);
    };
    for (const d of to) move(d, from.find((f) => f.id === d.id));
    move(to.find((f) => f.main), from.find((f) => f.main));
    move(to.find((f) => f.kind === "Username"), from.find((f) => f.kind === "Username"));
    move(to.find((f) => f.kind === "Url"), from.find((f) => f.kind === "Url"));
    // Edits made in this panel to fields the new type also has stay.
    for (const d of to) if (fields[d.id] && fields[d.id] !== original[d.id]) next[d.id] = fields[d.id];
    setFields(next);
    setDropped(id === originalType ? [] : from.filter((f) => original[f.id] && !used.has(f.id)).map((f) => f.label));
    setTypeId(id);
  };
  const typeChanged = !!editing && typeId !== originalType;

  const set = (id: string, value: string) => setFields((f) => ({ ...f, [id]: value }));

  // Multi-line secrets (a private key, a certificate, a .p8) keep their line breaks: a one-line
  // <input> would flatten a paste into spaces. A single-line secret (Password) that is pasted or
  // stored with line breaks switches to the masked multi-line box and stays there.
  const [multi, setMulti] = useState<Record<string, boolean>>({});
  const [focusId, setFocusId] = useState<string | null>(null);
  const isMultiline = (f: Field, value: string) => f.kind === "SecretText" || (f.secret && f.kind !== "Totp" && (!!multi[f.id] || value.includes("\n")));
  const pasteMultiline = (f: Field, e: React.ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData("text/plain");
    if (!f.secret || f.kind === "Totp" || !/[\r\n]/.test(text)) return;
    e.preventDefault();
    const el = e.currentTarget;
    const cur = fields[f.id] ?? "";
    const start = el.selectionStart ?? cur.length;
    const end = el.selectionEnd ?? cur.length;
    set(f.id, cur.slice(0, start) + text.replace(/\r\n?/g, "\n") + cur.slice(end));
    setMulti((m) => ({ ...m, [f.id]: true }));
    setFocusId(f.id);
  };

  // Safety net for PEM that already lost its line breaks (pasted elsewhere first, or typed into a
  // one-line box): re-wrapped when that's unambiguous, otherwise flagged before it's saved. The
  // re-wrap lives in keylo-core (keylo_core::pem), which save_secret also applies.
  const [pemNotes, setPemNotes] = useState<Record<string, { state: "repaired" | "unrepairable"; value: string }>>({});
  useEffect(() => {
    for (const [id, text] of Object.entries(fields)) {
      if (!text.includes("-----BEGIN") || /[\r\n]/.test(text.trim())) continue;
      if (pemNotes[id]?.value === text) continue;
      api.checkPem(text).then((r) => {
        if (r.state === "repaired" && r.value) {
          const fixed = r.value;
          setFields((cur) => (cur[id] === text ? { ...cur, [id]: fixed } : cur));
          setMulti((m) => ({ ...m, [id]: true }));
          setPemNotes((n) => ({ ...n, [id]: { state: "repaired", value: fixed } }));
        } else if (r.state === "unrepairable") {
          setPemNotes((n) => ({ ...n, [id]: { state: "unrepairable", value: text } }));
        }
      }).catch(() => {});
    }
  }, [fields]); // eslint-disable-line react-hooks/exhaustive-deps
  const generate = async (id: string) => {
    const pw = await props.run(() => api.generatePassword(24, true));
    if (pw) {
      set(id, pw);
      setShown((s) => ({ ...s, [id]: true }));
    }
  };

  const mainField = formFields.find((f) => f.main);
  // Its full name as it will be saved, and how it will look (for the header and the footer).
  const fullName = name.trim() ? (name.includes("/") ? name.trim() : category ? `${category}/${name.trim()}` : name.trim()) : "";
  const preview = { ...(editing ?? ({} as Secret)), name: fullName || "new", category: category || null, icon, color, type: typeId || null } as Secret;
  const commonTypes = COMMON.map((id) => props.types.find((t) => t.id === id)).filter((t): t is SecretType => !!t);
  const initial = useMemo(() => JSON.stringify([props.values ?? {}, leaf(editing?.name ?? ""), editing?.category ?? "", editing?.notes ?? ""]), [props.values, editing]);
  const nonEmpty = (f: Record<string, string>) => Object.fromEntries(Object.entries(f).filter(([, v]) => v !== ""));
  const dirty = file !== null || (editing
    ? (JSON.stringify([nonEmpty(fields), name, category, notes]) !== JSON.stringify([nonEmpty(JSON.parse(initial)[0]), ...JSON.parse(initial).slice(1)])
       || icon !== (editing.icon ?? null) || color !== (editing.color ?? null) || typeChanged
       || JSON.stringify(egress.filter(Boolean)) !== JSON.stringify(editing.egress ?? [])
       || (customLoaded !== null && JSON.stringify(customOut(custom)) !== JSON.stringify(customOut(customLoaded))))
    : Object.values(fields).some((v) => v !== "") || name !== "" || category !== (props.folder ?? "") || notes !== "" || custom.length > 0);
  // A new secret, or one changing type, needs its main value; otherwise an empty secret field keeps the
  // stored one. A stored binary value is kept through a type change too.
  // A type without a password (a Web profile, an Identity) saves with plain fields alone: Keylo then
  // keeps a hidden hash of them as its encrypted value.
  const plainOnly = !!type && !formFields.some((f) => f.kind === "Password") && formFields.some((f) => !f.secret && (fields[f.id] ?? "") !== "");
  // Only a typed secret (not a plain value or a link) holds custom fields.
  const customAllowed = !linked && typeId !== PLAIN;
  // A plain secret can't hold custom fields, but it can become a type that does: a login when it
  // has a username (so the username keeps its place), otherwise a secure note. Not for a file's
  // bytes, which only a plain secret or a document holds.
  const plainTarget = (fields.username ?? props.values?.username ?? "").trim() ? "login" : "note";
  const canBecomeTyped = !linked && typeId === PLAIN && !storedBinary && !(file && file.text === null);
  const becomeTyped = () => {
    if (editing) {
      changeType(plainTarget);
    } else {
      const main = fieldsOf(plainTarget).find((f) => f.main);
      setFields((f) => {
        const next: Record<string, string> = { ...f };
        if (main && f.value) next[main.id] = f.value;
        delete next.value;
        return next;
      });
      setTypeId(plainTarget);
    }
    setCustom((rows) => [...rows, { name: "", value: "", hidden: false, key: nextKey.current++ }]);
  };
  const customNames = custom.map((r) => r.name.trim().toLowerCase());
  const customProblem = !customAllowed ? null
    : customNames.some((n) => n === "") ? "Give every custom field a name."
    : customNames.some((n, i) => customNames.indexOf(n) !== i) ? "Two custom fields have the same name."
    : custom.some((r) => /[:\r\n]/.test(r.name) || r.name.trim().startsWith("_")) ? "A custom field's name can't contain \":\" or start with \"_\"."
    : custom.some((r) => formFields.some((f) => f.id.toLowerCase() === r.name.trim().toLowerCase() || f.label.toLowerCase() === r.name.trim().toLowerCase()))
      ? `${type?.name ?? "This type"} already has a field with that name. Choose another name.`
    : null;
  const canSave = customProblem === null && (customAllowed ? customLoaded !== null || customFailed : true) && name.trim() !== "" && (!mainField || mainField.kind === "Image" || plainOnly || (fields[mainField.id] ?? "") !== "" || file !== null || (!!editing && (!typeChanged || !!storedBinary)));

  /** A file for the main value: a small text file fills the field as text; anything else is kept as bytes. */
  const useFile = (staged: StagedFile | null) => {
    if (!staged) return;
    if (file) api.discardStagedFile(file.token).catch(() => {});
    if (!name.trim()) setName(staged.suggestedName);
    const binary = staged.text === null;
    // A new secret from a binary file is plain unless it's a Document (a keystore isn't an API key).
    let target = type;
    if (!editing && binary && typeId !== "document" && typeId !== PLAIN) { setTypeId(PLAIN); target = undefined; }
    const main = (target?.fields ?? PLAIN_FIELDS).find((f) => f.main);
    if (target?.fields.some((f) => f.id === "file_name") && !fields.file_name) set("file_name", staged.fileName);
    if (!binary && main) {
      api.discardStagedFile(staged.token).catch(() => {});
      setFile(null);
      set(main.id, staged.text ?? "");
      setShown((s) => ({ ...s, [main.id]: true }));
    } else {
      setFile(staged);
      if (main) set(main.id, "");
    }
  };
  const pickFile = async () => useFile(await props.run(() => api.pickSecretFile()) ?? null);
  const dropFile = async (e: React.DragEvent) => {
    setDropping(false);
    const f = e.dataTransfer.files?.[0];
    if (!f) return; // dropped text goes into the field as usual
    e.preventDefault();
    useFile(await props.run(() => api.stageSecretBytes(f)) ?? null);
  };
  const removeFile = () => {
    if (file) api.discardStagedFile(file.token).catch(() => {});
    setFile(null);
  };

  const save = async () => {
    setBusy(true);
    const ids = new Set(formFields.map((f) => f.id));
    const urlIds = new Set(formFields.filter((f) => f.kind === "Url" && !f.secret).map((f) => f.id));
    const saved = await props.run(() =>
      api.save({
        originalName: editing?.name ?? null,
        name: name.trim(),
        typeId: typeId || null,
        // A chosen file is the main value: the field's text (if any) doesn't go with it.
        fields: Object.fromEntries(Object.entries(fields)
          .filter(([k]) => ids.has(k) && !(file && k === mainField?.id))
          .map(([k, v]) => [k, urlIds.has(k) ? withHttps(v) : v])),
        category: category.trim() || null,
        notes: notes.trim() || null,
        icon,
        color,
        egress: egress.map((r) => r.trim()).filter(Boolean),
        valueFile: file?.token ?? null,
        // The whole list when it can have them (an empty one clears them); none for a plain value.
        customFields: customAllowed && customLoaded !== null ? customOut(custom) : null,
      }),
    );
    setBusy(false);
    if (saved) {
      fileRef.current = null; // saved: the app has already let go of it
      props.onSaved(saved);
    }
  };

  return (
    <Drawer
      icon={KeyRound}
      title={editing ? `Edit ${editing.name}` : "New secret"}
      onClose={props.onClose}
      dirty={dirty && !busy}
      footer={
        <>
          {/* What saving does, in a line: where it goes (or that it's renamed). */}
          {fullName && (
            <span className="ed-saves small-text muted">
              {editing && fullName !== editing.name ? "Renames it to" : "Saves to"} <code>{fullName}</code>
            </span>
          )}
          <button className="button" onClick={props.onClose}>Cancel</button>
          <button className="button primary" onClick={save} disabled={!canSave || busy}>{editing ? "Save" : "Add secret"}</button>
        </>
      }
    >
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (canSave) save(); }}>
        {/* As it will look: icon, name and folder, updating as you type. */}
        <div className="ed-hero">
          <SecretIcon secret={preview} type={type} category={category ? props.categoryOf({ category } as Secret) : undefined} size={52} />
          <div className="ed-hero-text">
            <span className="ed-hero-crumb">{category || "No folder"}</span>
            <span className={`ed-hero-name${name.trim() ? "" : " muted"}`}>{name.trim() || (editing ? leaf(editing.name) : "Name it below")}</span>
            <span className="ed-hero-type">{linked ? "Link" : type?.name ?? "Plain value"}</span>
          </div>
        </div>

        <section className="ed-section">
        {!linked && !editing && (
          // A new secret: the common types as tiles, the rest in the menu beside them.
          <div className="form-row">
            <span id="ed-type-label">Type</span>
            <div className="ed-types" role="radiogroup" aria-labelledby="ed-type-label">
              {commonTypes.map((t) => (
                <button key={t.id} type="button" role="radio" aria-checked={typeId === t.id}
                  className={`ed-type${typeId === t.id ? " on" : ""}`} onClick={() => changeType(t.id)}>
                  <IconView icon={t.icon} size={18} style={t.color ? { color: t.color } : undefined} />
                  <span>{t.name}</span>
                </button>
              ))}
            </div>
            <div className="ed-type-more">
              <span className="muted small-text">{commonTypes.some((t) => t.id === typeId) ? "Something else?" : "Type:"}</span>
              <TypeDropdown types={props.types} value={typeId} onChange={changeType} />
            </div>
          </div>
        )}
        {!linked && editing && (
          <div className="form-row">
            <span>Type</span>
            <TypeDropdown types={props.types} value={typeId} onChange={changeType} />
          </div>
        )}
        {typeChanged && dropped.length > 0 && (
          <p className="warning small-text">
            {dropped.join(", ")} {dropped.length === 1 ? "has" : "have"} no place in {type?.name ?? "a plain value"} and won't be kept when you save.
          </p>
        )}

        {editing?.link && (
          <p className="notice">
            Linked to <strong>{editing.link.title}</strong> in {editing.link.providerName}. Its values stay there; only the name and
            details change here.
          </p>
        )}

        <label className="form-row">
          <span>Name</span>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="github-token" spellCheck={false} />
        </label>

        <div className="form-row">
          <span>Folder</span>
          <CategoryDropdown value={category} onChange={setCategory} categories={props.categories} />
        </div>
        </section>

        {formFields.length > 0 && (
        <section className="ed-section">

        {formFields.filter((f) => f.kind !== "Image").map((f) => {
          const value = fields[f.id] ?? "";
          const listId = f.options ? `opts-${f.id}` : undefined;
          if (f.main && (file || (storedBinary && value === ""))) {
            // A file's bytes: never shown as text. Kept as they are unless another file replaces them.
            return (
              <div className={`form-row${dropping ? " file-drop-active" : ""}`} key={f.id}
                onDragOver={(e) => { e.preventDefault(); setDropping(true); }} onDragLeave={() => setDropping(false)} onDrop={dropFile}>
                <span>{f.label}</span>
                <div className="binary-value">
                  <span className="binary-summary">
                    <span className="chip">{file ? (file.binary ? "Binary file" : "Text file") : "Binary"}</span>
                    {file ? <span className="mono">{file.fileName}</span> : <span>{formatBytes(editing?.size ?? 0)}</span>}
                    {file && <span>{formatBytes(file.size)}</span>}
                    {(file ? file.binary : storedBinary) && (file ? file.binary : storedBinary) !== "Binary" && (
                      <span className="muted">· {file ? file.binary : storedBinary}</span>
                    )}
                  </span>
                  <span className="binary-actions">
                    <button type="button" className="button small" onClick={pickFile}><FileUp size={14} /> {file || storedBinary ? "Replace from file…" : "From file…"}</button>
                    {file && <button type="button" className="button small" onClick={removeFile}>{storedBinary ? "Keep the current value" : "Remove"}</button>}
                  </span>
                </div>
                <small className="muted">
                  {file
                    ? "Stored exactly as it is, byte for byte, when you save."
                    : "Kept exactly as it is. Replace it from a file, or drop a file here."}
                </small>
              </div>
            );
          }
          if (f.kind === "Url" && !f.secret) {
            // Several addresses, one per line: a login used on more than one site or sign-in page.
            const rows = value === "" ? [""] : value.split("\n");
            const setRows = (next: string[]) => set(f.id, next.join("\n"));
            return (
              <div className="form-row" key={f.id}>
                <span>{f.label}{rows.length > 1 ? "s" : ""}</span>
                {rows.map((r, i) => (
                  <div className="input-group ed-url" key={i}>
                    {/* The globe lights up once it reads as a website (no icon is fetched while you type). */}
                    <Globe size={15} className={`ed-url-glyph${hostOf(r)?.includes(".") ? " ok" : ""}`} aria-hidden="true" />
                    <input type="text" value={r} onChange={(e) => setRows(rows.map((x, j) => (j === i ? e.target.value : x)))}
                      spellCheck={false} autoComplete="off" placeholder="https://"
                      aria-label={i === 0 ? f.label : `${f.label} ${i + 1}`} autoFocus={i > 0 && i === rows.length - 1 && r === ""} />
                    {rows.length > 1 && (
                      <button type="button" className="icon-button" onClick={() => setRows(rows.filter((_, j) => j !== i))}
                        aria-label={`Remove ${r.trim() || "this address"}`} title="Remove">
                        <X size={16} />
                      </button>
                    )}
                  </div>
                ))}
                <button type="button" className="button small add-row" onClick={() => setRows([...rows, ""])}
                  disabled={rows[rows.length - 1].trim() === ""}>
                  <Plus size={14} /> Add another {f.label.toLowerCase()}
                </button>
                {rows.length > 1 && <small className="muted">Phone AutoFill offers this login on each of them.</small>}
              </div>
            );
          }
          // A one-time code that isn't set up yet: just a button (and a provider's Set up), no empty box.
          if (f.kind === "Totp" && !value && !(editing && editing.fields[f.id]) && mfaDone !== f.id) {
            return (
              <div className="form-row" key={f.id}>
                <span>{f.label}</span>
                <div className="input-group otp-add">
                  <button type="button" className="button small" aria-haspopup={providers.length > 0 ? "menu" : "dialog"}
                    onClick={(e) => {
                      const custom = () => setOtpKey({ fieldId: f.id, draft: "" });
                      if (providers.length === 0) { custom(); return; }
                      const r = e.currentTarget.getBoundingClientRect();
                      setOtpMenu({ x: r.left, y: r.bottom + 4, items: [
                        ...providers.map((p): MenuItem => editing
                          ? { label: p.displayName, icon: <ShieldCheck size={15} />, run: () => setSetup({ provider: p, fieldId: f.id }) }
                          : { label: p.displayName, icon: <ShieldCheck size={15} />, hint: "Save first", disabled: true, run: () => {} }),
                        "separator",
                        { label: "Custom…", icon: <KeyRound size={15} />, run: custom },
                      ] });
                    }}>
                    <Plus size={14} /> Add a one-time code{providers.length > 0 && <ChevronDown size={13} />}
                  </button>
                </div>
                <small className="muted">For a site that asks for a code from an authenticator app.</small>
              </div>
            );
          }
          return (
            <label className={`form-row${f.main && f.kind === "SecretText" && dropping ? " file-drop-active" : ""}`} key={f.id}
              {...(f.main && f.kind === "SecretText" ? {
                onDragOver: (e: React.DragEvent) => { if (e.dataTransfer.types.includes("Files")) { e.preventDefault(); setDropping(true); } },
                onDragLeave: () => setDropping(false),
                onDrop: dropFile,
              } : {})}>
              <span>{f.label}</span>
              <div className="input-group">
                {isMultiline(f, value) ? (
                  // Hidden, it's masked like a password box (-webkit-text-security) but keeps its
                  // line breaks; copying it out is blocked until it's shown, as a password box does.
                  <textarea
                    value={value}
                    onChange={(e) => set(f.id, e.target.value)}
                    rows={4}
                    spellCheck={false}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    autoFocus={focusId === f.id}
                    placeholder={editing && f.secret && !value ? "unchanged" : ""}
                    className={`mono${f.secret && !shown[f.id] ? " masked" : ""}`}
                    {...(f.secret && !shown[f.id] ? { onCopy: (e: React.ClipboardEvent) => e.preventDefault(), onCut: (e: React.ClipboardEvent) => e.preventDefault() } : {})}
                  />
                ) : (
                  <input
                    type={f.secret && !shown[f.id] ? "password" : f.kind === "Number" ? "number" : "text"}
                    value={value}
                    onChange={(e) => set(f.id, e.target.value)}
                    list={listId}
                    onPaste={(e) => pasteMultiline(f, e)}
                    autoFocus={f.kind === "Totp" && focusId === f.id}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder={editing && f.secret && !value ? "unchanged" : f.kind === "Url" ? "https://" : f.kind === "Totp" ? "Setup key or otpauth:// link" : ""}
                    className={f.secret ? "mono" : ""}
                  />
                )}
                {f.secret && (
                  <>
                    <button type="button" className="icon-button" onClick={() => setShown((s) => ({ ...s, [f.id]: !s[f.id] }))}
                      aria-label={shown[f.id] ? "Hide" : "Show"}>
                      {shown[f.id] ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                    {f.kind === "Password" && canGenerate(typeId, f.id) && (
                      <button type="button" className="button small ed-generate" onClick={() => generate(f.id)} title="Make a strong random password">
                        <Wand2 size={14} /> Generate
                      </button>
                    )}
                  </>
                )}
                {f.kind === "Totp" && editing && providers.length > 0 && (
                  <Select compact className="mfa-provider-select" value="" ariaLabel="Set up this one-time code with a provider"
                    onChange={(v) => { const p = providers.find((x) => x.id === v); if (p) setSetup({ provider: p, fieldId: f.id }); }}
                    options={[{ value: "", label: "Set up…", disabled: true }, ...providers.map((p) => ({ value: p.id, label: `With ${p.displayName}` }))]} />
                )}
              </div>
              {f.kind === "Password" && <StrengthMeter value={value} />}
              {f.kind === "Totp" && editing && value !== "" && value === (props.values?.[f.id] ?? "") && <LiveCode name={editing.name} field={f.id} />}
              {pemNotes[f.id]?.value === value && value !== "" && (
                  pemNotes[f.id].state === "repaired" ? (
                    <small className="muted pem-note"><ShieldCheck size={13} /> Line breaks restored: this PEM block arrived on one line, so it was re-wrapped the way OpenSSL expects.</small>
                  ) : (
                    <small className="warning pem-note"><AlertTriangle size={13} /> This looks like a PEM key or certificate with its line breaks missing, and it couldn't be repaired safely. Tools such as OpenSSL will reject it: paste it again from the original file, or use From file….</small>
                  )
              )}
              {f.kind === "Totp" && (
                <small className="muted">
                  {mfaDone === f.id ? (
                    <span className="mfa-ok"><ShieldCheck size={13} /> One-time code set up — Save to keep the rest of your edits.</span>
                  ) : editing ? (
                    "Paste the setup key, or use Set up to provision one from a provider (e.g. AWS IAM)."
                  ) : (
                    "Save this login first, then reopen it to provision a one-time code from a provider."
                  )}
                </small>
              )}
              {f.main && f.kind === "SecretText" && (
                <small className="muted file-hint">
                  <button type="button" className="link-button" onClick={(e) => { e.preventDefault(); pickFile(); }}>
                    <FileUp size={12} /> From file…
                  </button>{" "}
                  or drop one here. A keystore, certificate or other binary file is stored exactly as it is.
                </small>
              )}
              {listId && <datalist id={listId}>{f.options!.map((o) => <option key={o} value={o} />)}</datalist>}
            </label>
          );
        })}

        {formFields.some((f) => f.kind === "Image") && (
          <div className="form-row">
            <span>Photos</span>
            {photoRows(formFields.filter((f) => f.kind === "Image")).map((row) => (
              <div className="photo-row" key={row.title}>
                <span className="photo-row-title">{row.title}</span>
                <div className="photo-row-cards">
                  {row.items.map(({ field, label }) => (
                    <PhotoInput key={field.id} label={label} value={fields[field.id] ?? ""} onChange={(v) => set(field.id, v)} />
                  ))}
                </div>
              </div>
            ))}
            <small className="muted">Photos are encrypted. Everything else here can be searched.</small>
          </div>
        )}
        </section>
        )}

        {canBecomeTyped && custom.length === 0 && (
        <section className="ed-section ed-custom" aria-label="Custom fields">
          <div className="ed-custom-head">
            <span className="ed-custom-title">Custom fields</span>
            <small className="muted">A plain secret holds one value. To add fields like a member number or a security answer, make it a {plainTarget === "login" ? "login" : "secure note"} first. Its value and username come along.</small>
          </div>
          <button type="button" className="button small add-row" onClick={becomeTyped}>
            <Plus size={14} /> Make it a {plainTarget === "login" ? "login" : "secure note"} and add a field
          </button>
        </section>
        )}

        {!linked && (customAllowed || custom.length > 0) && (
        <section className="ed-section ed-custom" aria-label="Custom fields">
          <div className="ed-custom-head">
            <span className="ed-custom-title">Custom fields</span>
            <small className="muted">Extra details this type has no place for, like a member number or a security answer. Hidden ones are masked like a password.</small>
          </div>
          {!customAllowed && (
            <p className="warning small-text"><AlertTriangle size={13} /> A plain value can't have custom fields. Choose a type to keep them.</p>
          )}
          {customLoaded === null && !customFailed && <p className="muted small-text">Loading custom fields…</p>}
          {customFailed && <p className="warning small-text"><AlertTriangle size={13} /> Couldn't read its custom fields. Saving leaves them as they are.</p>}
          {custom.map((r, i) => (
            <div className="ed-custom-row" key={r.key}>
              <input className="ed-custom-name" value={r.name} onChange={(e) => setCustomRow(r.key, { name: e.target.value })}
                placeholder="Name" maxLength={64} spellCheck={false} autoComplete="off" aria-label={`Custom field ${i + 1} name`}
                autoFocus={r.name === "" && r.value === "" && i === custom.length - 1} />
              <div className="input-group ed-custom-value">
                {r.value.includes("\n") ? (
                  <textarea value={r.value} rows={3} onChange={(e) => setCustomRow(r.key, { value: e.target.value })} spellCheck={false}
                    autoComplete="off" aria-label={`${r.name || "Custom field"} value`}
                    className={r.hidden ? `mono${customShown[r.key] ? "" : " masked"}` : ""}
                    {...(r.hidden && !customShown[r.key] ? { onCopy: (e: React.ClipboardEvent) => e.preventDefault(), onCut: (e: React.ClipboardEvent) => e.preventDefault() } : {})} />
                ) : (
                  <input type={r.hidden && !customShown[r.key] ? "password" : "text"} value={r.value}
                    onChange={(e) => setCustomRow(r.key, { value: e.target.value })} placeholder="Value"
                    spellCheck={false} autoComplete="off" aria-label={`${r.name || "Custom field"} value`} className={r.hidden ? "mono" : ""} />
                )}
                {r.hidden && (
                  <button type="button" className="icon-button" onClick={() => setCustomShown((s) => ({ ...s, [r.key]: !s[r.key] }))}
                    aria-label={customShown[r.key] ? "Hide" : "Show"}>
                    {customShown[r.key] ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                )}
              </div>
              <div className="ed-custom-actions">
                <label className="ed-custom-hidden" title="Masked like a password, and copied behind the identity check">
                  <input type="checkbox" role="switch" className="switch" checked={r.hidden}
                    onChange={(e) => setCustomRow(r.key, { hidden: e.target.checked })} aria-label={`Hide ${r.name || "this field"}`} />
                  <span className="small-text">Hidden</span>
                </label>
                <button type="button" className="icon-button small" onClick={() => moveCustom(r.key, -1)} disabled={i === 0}
                  aria-label={`Move ${r.name || "this field"} up`} title="Move up"><ArrowUp size={15} /></button>
                <button type="button" className="icon-button small" onClick={() => moveCustom(r.key, 1)} disabled={i === custom.length - 1}
                  aria-label={`Move ${r.name || "this field"} down`} title="Move down"><ArrowDown size={15} /></button>
                <button type="button" className="icon-button small" onClick={() => setCustom((rows) => rows.filter((x) => x.key !== r.key))}
                  aria-label={`Remove ${r.name || "this field"}`} title="Remove"><X size={15} /></button>
              </div>
            </div>
          ))}
          {customProblem && custom.length > 0 && <p className="warning small-text"><AlertTriangle size={13} /> {customProblem}</p>}
          {customAllowed && (
            <button type="button" className="button small add-row" disabled={customLoaded === null || custom.length >= 64}
              onClick={() => setCustom((rows) => [...rows, { name: "", value: "", hidden: false, key: nextKey.current++ }])}>
              <Plus size={14} /> Add field
            </button>
          )}
        </section>
        )}

        <section className="ed-section">
        {/* Icon and color: chosen here only for a new secret. An existing one is restyled from its
            view (click its icon), so Edit stays about what the secret holds. */}
        {!editing && (
          <div className="form-row">
            <span>Icon and color</span>
            <div className="style-preview">
              {/* As it will show: its own choice, else its category's, else its type's. */}
              <SecretIcon
                secret={{ ...(editing ?? ({} as Secret)), name, category: category || null, icon, color, type: typeId || null }}
                type={type}
                category={category ? props.categoryOf({ category } as Secret) : undefined}
                size={36}
              />
              <span className="muted small-text">{icon || color ? "Its own" : "From its folder or type"}</span>
              <button type="button" className="button small" onClick={() => setStyling(!styling)}>{styling ? "Done" : "Change"}</button>
            </div>
            {styling && (
              <div className="style-pickers">
                <IconPicker value={icon} allowDefault onChange={setIcon}
                  sites={sitesOf(formFields.filter((f) => f.kind === "Url").map((f) => fields[f.id]))} />
                <ColorPicker value={color} onChange={setColor} />
              </div>
            )}
          </div>
        )}

        <label className="form-row">
          <span>Notes</span>
          <textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={2} maxLength={255} />
        </label>

        {/* A new secret sets its sites here; a saved one changes them on its page, beside its other rules. */}
        {!editing && <div className="form-row">
          <span>Where agents can send it</span>
          <div className="egress-edit">
            {egress.length === 0 ? (
              <p className="muted small-text egress-hint">Anywhere. Add a site to limit where an agent's <code>call_with_secrets</code> can send this secret; every other request is blocked before the value is read.</p>
            ) : (
              <p className="muted small-text egress-hint">Only the sites below. Every other request is blocked before the value is read. Just the site, like <code>api.github.com</code> — or add a path or method, like <code>GET api.github.com/repos</code>.</p>
            )}
            {egress.map((rule, i) => (
              <div className="egress-rule" key={i}>
                <input className="mono" value={rule} spellCheck={false} autoComplete="off"
                  placeholder="example.com"
                  onChange={(e) => setEgress((r) => r.map((x, j) => (j === i ? e.target.value : x)))} />
                <button type="button" className="icon-button" aria-label="Remove site" title="Remove"
                  onClick={() => setEgress((r) => r.filter((_, j) => j !== i))}><X size={16} /></button>
              </div>
            ))}
            <button type="button" className="button small" onClick={() => setEgress((r) => [...r, ""])}>
              <Plus size={14} /> {egress.length === 0 ? "Limit to a site" : "Add a site"}
            </button>
            <EgressSuggest
              hints={[name, category, typeId]}
              existing={egress.map((r) => r.trim()).filter(Boolean)}
              onAdd={(hosts) => setEgress((r) => {
                const cur = r.map((x) => x.trim()).filter(Boolean);
                const add = hosts.filter((h) => !cur.some((x) => x.toLowerCase() === h.toLowerCase()));
                return [...cur, ...add];
              })}
            />
          </div>
        </div>}
        </section>
        <button type="submit" hidden />
      </form>
      {otpKey && (
        <Modal icon={Timer} title="Add a one-time code" onClose={() => setOtpKey(null)}
          footer={<>
            <button className="button" onClick={() => setOtpKey(null)}>Cancel</button>
            <button className="button primary" disabled={!otpKey.draft.trim()}
              onClick={() => { set(otpKey.fieldId, otpKey.draft.trim()); setOtpKey(null); }}>Add</button>
          </>}>
          <label className="form-row">
            <span>Setup key or <code>otpauth://</code> link</span>
            <input className="mono" autoFocus spellCheck={false} autoComplete="off" value={otpKey.draft}
              onChange={(e) => setOtpKey({ ...otpKey, draft: e.target.value })}
              onKeyDown={(e) => { if (e.key === "Enter" && otpKey.draft.trim()) { e.preventDefault(); set(otpKey.fieldId, otpKey.draft.trim()); setOtpKey(null); } }} />
          </label>
        </Modal>
      )}
      {otpMenu && <ContextMenu x={otpMenu.x} y={otpMenu.y} label="Add a one-time code" items={otpMenu.items} onClose={() => setOtpMenu(null)} />}
      {setup && editing && (
        <MfaSetupDialog
          provider={setup.provider}
          secretName={editing.name}
          onClose={() => setSetup(null)}
          onDone={(summary) => { setMfaDone(setup.fieldId); setSetup(null); toast(summary); }}
        />
      )}
    </Drawer>
  );
}

/** Provisions a login's one-time code through a provider (AWS…): collect its inputs, optionally check
 *  access (which can prompt a sign-in), then run setup. The setup key is created and stored by the
 *  backend and never shown here. */
function MfaSetupDialog({ provider, secretName, onClose, onDone }: {
  provider: MfaProvider;
  secretName: string;
  onClose: () => void;
  onDone: (summary: string) => void;
}) {
  const [input, setInput] = useState<Record<string, string>>(() =>
    Object.fromEntries(provider.inputs.map((f) => [f.id, f.default ?? ""])));
  const [ready, setReady] = useState<MfaReady | null>(null);
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const setOne = (id: string, v: string) => setInput((prev) => ({ ...prev, [id]: v }));

  const check = async () => {
    setChecking(true); setError(null);
    try { setReady(await api.mfaPreflight(provider.id, input)); } catch (e) { setError(message(e)); }
    setChecking(false);
  };
  const go = async () => {
    setBusy(true); setError(null);
    try { onDone(await api.mfaSetup(provider.id, secretName, input)); } catch (e) { setError(message(e)); setBusy(false); }
  };

  return (
    <Modal icon={Timer} title={`Set up one-time code · ${provider.displayName}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button" onClick={check} disabled={checking || busy}>{checking ? "Checking…" : "Check access"}</button>
        <button className="button primary" onClick={go} disabled={busy}>{busy ? "Setting up…" : "Set up"}</button>
      </>}>
      <p className="muted small-text">
        Keylo asks {provider.displayName} to create a virtual MFA device, stores its setup key on <strong>{secretName}</strong>,
        and activates it. The key is created and kept inside Keylo — it's never shown or written to disk in the clear.
      </p>
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (!busy) go(); }}>
        {provider.inputs.map((f) => (
          <label className="form-row" key={f.id}>
            <span>{f.label}{!f.required && <em className="muted"> · optional</em>}</span>
            {f.kind === "choice" && f.options ? (
              <Select value={input[f.id] ?? ""} onChange={(v) => setOne(f.id, v)} ariaLabel={f.label}
                options={[{ value: "", label: "Default" }, ...f.options.map((o) => ({ value: o, label: o }))]} />
            ) : (
              <input value={input[f.id] ?? ""} onChange={(e) => setOne(f.id, e.target.value)}
                placeholder={f.default ?? ""} spellCheck={false} autoComplete="off" />
            )}
            {f.help && <small className="muted">{f.help}</small>}
          </label>
        ))}
      </form>
      {ready?.ready && <p className="mfa-ok small-text"><ShieldCheck size={14} /> {ready.summary}</p>}
      {ready && !ready.ready && (
        <div className="notice small-text">
          <p>{ready.reason}</p>
          {ready.command && (
            <div className="code-line">
              <code>{ready.command}</code>
              <button type="button" className="icon-button small" aria-label="Copy command"
                onClick={() => ready.command && navigator.clipboard.writeText(ready.command)}>
                <Copy size={14} />
              </button>
            </div>
          )}
        </div>
      )}
      {error && <p className="update-notice-error">{error}</p>}
    </Modal>
  );
}

/** Hosts on your own network: a router, a printer, a local tool. */
const LOCAL_HOST = /^(localhost|\[.*\]|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)|\.(local|lan|home|internal|home\.arpa)$/i;

/** A website typed without its scheme ("netflix.com") gets https:// when saved, line by line. Addresses
 *  that have one (http://, https://, androidapp://, mailto:), addresses on your own network and text
 *  that isn't an address stay as typed. */
function withHttps(value: string): string {
  return value.split("\n").map((line) => {
    const a = line.trim();
    if (!a || /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(a)) return line; // empty, or already has a scheme ("host:8080" doesn't count)
    const m = /^(\[[0-9a-f:]+\]|[^\s/:@]+\.[^\s/:@]+|localhost)(:\d+)?(\/\S*)?$/i.exec(a);
    // Something on your own network (a router, a local tool) may only answer on http://: leave it as typed.
    return m && !LOCAL_HOST.test(m[1]) ? `https://${a}` : line;
  }).join("\n");
}
