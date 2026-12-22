import { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Lock, Monitor, Pencil, Plus, Search, Shapes, Trash2, Package } from "lucide-react";
import { api, type FieldInput, type FieldKind, type Secret, type SecretType, type Settings } from "../api";
import type { Run } from "../App";
import { ColorPicker, Drawer, IconPicker, IconTile, Modal, useToast } from "./ui";
import Select from "./Select";

const KINDS: { kind: FieldKind; label: string; help: string }[] = [
  { kind: "Text", label: "Text", help: "Shown without unlocking; searchable; agents with access can see it" },
  { kind: "Username", label: "Username", help: "The account or key id (one per type)" },
  { kind: "Url", label: "Web address", help: "Shown without unlocking" },
  { kind: "Number", label: "Number", help: "Shown without unlocking" },
  { kind: "Password", label: "Password", help: "Secret, one line" },
  { kind: "SecretText", label: "Secret text", help: "Secret, several lines (keys, certificates)" },
  { kind: "Totp", label: "One-time code", help: "A two-factor setup key; Keylo shows and copies its current code" },
  { kind: "Image", label: "Photo", help: "Secret; a photo card. Name a front and back \"Card (front)\" and \"Card (back)\" to put them side by side" },
];
const isSecret = (k: FieldKind) => k === "Password" || k === "SecretText" || k === "Totp" || k === "Image";

/** Settings → Secret types: the built-in types (icon and colour only) and your own. */
export default function TypesSection({ types, secrets, run, onTypes }: {
  types: SecretType[];
  secrets: Secret[];
  run: Run;
  onTypes: (types: SecretType[]) => void;
}) {
  const toast = useToast();
  const [editing, setEditing] = useState<SecretType | "new" | null>(null);
  const [deleting, setDeleting] = useState<SecretType | null>(null);
  const [query, setQuery] = useState("");
  const [show, setShow] = useState<"all" | "used" | "apponly">("all");
  const uses = (t: SecretType) => secrets.filter((s) => s.type === t.id).length;
  // Which types are Keylo app only by default (a secret can still choose for itself).
  const [settings, setSettings] = useState<Settings | null>(null);
  useEffect(() => { api.settings().then(setSettings).catch(() => {}); }, []);
  const appOnlyTypes = settings?.appOnlyTypes ?? [];
  const isAppOnly = (t: SecretType) => appOnlyTypes.some((id) => id.toLowerCase() === t.id.toLowerCase());
  const toggleAppOnly = async (t: SecretType) => {
    if (!settings) return;
    const next = isAppOnly(t) ? appOnlyTypes.filter((id) => id.toLowerCase() !== t.id.toLowerCase()) : [...appOnlyTypes, t.id];
    const saved = await run(() => api.saveSettings({ ...settings, appOnlyTypes: next }));
    if (saved) {
      setSettings(saved);
      toast(isAppOnly(t) ? `${t.name} secrets can be used by agents again, unless one says otherwise.` : `New and existing ${t.name} secrets are now Keylo app only, unless one says otherwise.`);
    }
  };

  const remove = async (t: SecretType) => {
    setDeleting(null);
    const updated = await run(() => api.deleteType(t.id));
    if (updated) {
      onTypes(updated);
      toast(`Deleted the type '${t.name}'.`);
    }
  };

  const own = types.filter((t) => !t.builtIn);
  const allBuiltIn = types.filter((t) => t.builtIn);
  const q = query.trim().toLowerCase();
  const builtIn = allBuiltIn.filter((t) =>
    (show === "all" || (show === "used" ? uses(t) > 0 : isAppOnly(t)))
    && (!q || t.name.toLowerCase().includes(q) || t.fields.some((f) => f.label.toLowerCase().includes(q))));
  const card = (t: SecretType) => (
    <TypeCard key={t.id} t={t} uses={uses(t)} appOnly={settings ? isAppOnly(t) : null}
      onToggleAppOnly={() => toggleAppOnly(t)} onEdit={() => setEditing(t)} onDelete={t.builtIn ? undefined : () => setDeleting(t)} />
  );

  return (
    <>
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="critical-title neutral"><Shapes size={18} aria-hidden /> Secret types</h2>
            <p className="muted">A type gives a secret its fields, like a card number and expiry date for a credit card.</p>
          </div>
          <button className="button primary" onClick={() => setEditing("new")}><Plus size={16} /> New type</button>
        </div>
        <ul className="fact-row">
          <li><Lock size={15} aria-hidden /> Secret fields are encrypted and need your identity check to show</li>
          <li><Search size={15} aria-hidden /> Other fields show without unlocking and can be searched</li>
          <li><Monitor size={15} aria-hidden /> App only keeps a type's secrets away from agents and the command line</li>
        </ul>
      </section>

      <section className="card">
        <h2><Shapes size={18} aria-hidden /> Your types</h2>
        <div className="type-cards">
          {own.map(card)}
          <button className="type-row add" onClick={() => setEditing("new")}>
            <span className="type-add-icon"><Plus size={18} aria-hidden /></span>
            <span className="type-row-main">
              <strong>{own.length ? "Add another type" : "Make your own type"}</strong>
              <small className="muted">Wi-Fi networks, licenses, anything with its own fields.</small>
            </span>
          </button>
        </div>
      </section>

      <section className="card">
        <h2><Package size={18} aria-hidden /> Built-in types</h2>
        <p className="muted small-text">Their fields are fixed. You can change the icon and color, and whether they're app only.</p>
        <div className="diag-toolbar">
          <label className="diag-search">
            <Search size={14} aria-hidden />
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter by name or field" aria-label="Filter built-in types" spellCheck={false} />
          </label>
          <div className="seg" role="radiogroup" aria-label="Show">
            {([["all", `All ${allBuiltIn.length}`], ["used", `In use ${allBuiltIn.filter((t) => uses(t) > 0).length}`], ["apponly", `App only ${allBuiltIn.filter(isAppOnly).length}`]] as const).map(([id, label]) => (
              <button key={id} type="button" role="radio" aria-checked={show === id} className={`seg-option${show === id ? " on" : ""}`} onClick={() => setShow(id)}>{label}</button>
            ))}
          </div>
        </div>
        {builtIn.length ? (
          <div className="type-cards">{builtIn.map(card)}</div>
        ) : (
          <div className="diag-empty">
            <Search size={24} aria-hidden />
            <strong>No built-in types match</strong>
            <button className="linklike" onClick={() => { setQuery(""); setShow("all"); }}>Clear the filter</button>
          </div>
        )}
      </section>

      {editing && (
        <TypeEditor
          type={editing === "new" ? null : editing}
          inUse={editing === "new" ? 0 : uses(editing)}
          run={run}
          onClose={() => setEditing(null)}
          onSaved={(updated, name) => {
            setEditing(null);
            onTypes(updated);
            toast(`Saved the type '${name}'.`);
          }}
        />
      )}

      {deleting && (
        <Modal icon={Trash2} danger
          title={`Delete the type '${deleting.name}'?`}
          onClose={() => setDeleting(null)}
          footer={uses(deleting) > 0 ? (
            <button className="button primary" onClick={() => setDeleting(null)}>OK</button>
          ) : (
            <>
              <button className="button" onClick={() => setDeleting(null)}>Cancel</button>
              <button className="button danger-fill" onClick={() => remove(deleting)}>Delete</button>
            </>
          )}
        >
          {uses(deleting) > 0
            ? <p>{uses(deleting) === 1 ? "1 secret uses it. Change its type, or delete it, first." : `${uses(deleting)} secrets use it. Change their type, or delete them, first.`}</p>
            : <p>No secrets use it. This can't be undone.</p>}
        </Modal>
      )}
    </>
  );
}

function TypeCard({ t, uses, appOnly, onToggleAppOnly, onEdit, onDelete }: {
  t: SecretType;
  uses: number;
  /** Null while settings load. */
  appOnly: boolean | null;
  onToggleAppOnly: () => void;
  onEdit: () => void;
  onDelete?: () => void;
}) {
  return (
    <article className={`type-row${appOnly ? " app-only" : ""}`}>
      <IconTile icon={t.icon} color={t.color} size={34} />
      <div className="type-row-main">
        <div className="type-row-title">
          <strong>{t.name}</strong>
          <span className="muted small-text">{uses === 0 ? "Not used yet" : `${uses} secret${uses === 1 ? "" : "s"}`}</span>
        </div>
        <div className="type-fields">
          {t.fields.map((f) => (
            <span key={f.id || f.label} className={`type-field${isSecret(f.kind) ? " secret" : ""}`} title={isSecret(f.kind) ? "Encrypted" : "Shown without unlocking"}>
              {isSecret(f.kind) && <Lock size={10} aria-hidden />} {f.label}
            </span>
          ))}
        </div>
      </div>
      {appOnly !== null && (
        <label className="type-row-apponly" title={appOnly ? "Agents and the command line can't see these" : "Agents can use these, within their keys"}>
          <span className={appOnly ? "on" : undefined}><Monitor size={13} aria-hidden /> App only</span>
          <input type="checkbox" role="switch" className="switch small" checked={appOnly} onChange={onToggleAppOnly}
            aria-label={`Keep ${t.name} secrets in the Keylo app only`} />
        </label>
      )}
      <span className="type-card-actions">
        <button className="icon-button small" onClick={onEdit} aria-label={`${t.builtIn ? "Style" : "Edit"} ${t.name}`} title={t.builtIn ? "Icon and color" : "Edit"}><Pencil size={14} /></button>
        {onDelete ? <button className="icon-button small danger" onClick={onDelete} aria-label={`Delete ${t.name}`} title="Delete"><Trash2 size={14} /></button> : <span className="type-row-gap" />}
      </span>
    </article>
  );
}

function TypeEditor({ type, inUse, run, onClose, onSaved }: {
  type: SecretType | null;
  inUse: number;
  run: Run;
  onClose: () => void;
  onSaved: (types: SecretType[], name: string) => void;
}) {
  const builtIn = !!type?.builtIn;
  const [name, setName] = useState(type?.name ?? "");
  const [icon, setIcon] = useState<string | null>(type?.icon ?? "Apps24");
  const [color, setColor] = useState<string | null>(type?.color ?? null);
  const [fields, setFields] = useState<FieldInput[]>(() =>
    type?.fields.map((f) => ({ id: f.id, label: f.label, kind: f.kind, options: f.options })) ?? [
      { id: "", label: "Username", kind: "Username", options: null },
      { id: "", label: "Secret", kind: "Password", options: null },
    ]);
  const [busy, setBusy] = useState(false);

  const initial = useMemo(() => JSON.stringify([type?.name ?? "", type?.icon ?? "Apps24", type?.color ?? null,
    type?.fields.map((f) => ({ id: f.id, label: f.label, kind: f.kind, options: f.options })) ?? null]), [type]);
  const dirty = JSON.stringify([name, icon, color, type ? fields : null]) !== initial || (!type && name !== "");

  // The same checks the backend makes, shown as you type.
  const problem = builtIn ? null
    : !name.trim() ? "Give the type a name."
    : fields.length === 0 ? "Add at least one field."
    : !fields.some((f) => isSecret(f.kind)) ? "Add at least one secret field (Password or Secret text)."
    : fields.filter((f) => f.kind === "Username").length > 1 ? "Only one field can be the Username."
    : fields.some((f) => !f.label.trim()) ? "Every field needs a label."
    : null;
  const mainIndex = fields.findIndex((f) => isSecret(f.kind));

  const update = (i: number, change: Partial<FieldInput>) =>
    setFields((list) => list.map((f, j) => (j === i ? { ...f, ...change } : f)));
  const move = (i: number, by: number) =>
    setFields((list) => {
      const next = [...list];
      [next[i], next[i + by]] = [next[i + by], next[i]];
      return next;
    });

  const save = async () => {
    setBusy(true);
    const updated = await run(() => api.saveType(type?.id ?? null, { name: name.trim(), icon, color, fields }));
    setBusy(false);
    if (updated) onSaved(updated, name.trim());
  };

  return (
    <Drawer
      icon={Shapes}
      title={type ? `${builtIn ? "Style" : "Edit"} ${type.name}` : "New secret type"}
      onClose={onClose}
      dirty={dirty && !busy}
      footer={<>
        {problem && <span className="drawer-problem">{problem}</span>}
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" onClick={save} disabled={!!problem || busy || !dirty}>{type ? "Save" : "Add type"}</button>
      </>}
    >
      <div className="form">
        {!builtIn && (
          <label className="form-row">
            <span>Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Wi-Fi network, Credit card…" />
          </label>
        )}

        <div className="form-row">
          <span>Icon</span>
          <IconPicker value={icon} onChange={(i) => setIcon(i ?? "Apps24")} />
        </div>

        <div className="form-row">
          <span>Colour</span>
          <ColorPicker value={color} onChange={setColor} />
        </div>

        <div className="form-row">
          <span>Fields</span>
          {builtIn ? (
            <p className="muted">Built-in types keep their fields: {type!.fields.map((f) => f.label).join(", ")}.</p>
          ) : (
            <>
              {inUse > 0 && (
                <p className="muted small-text">
                  {inUse} secret{inUse === 1 ? " uses" : "s use"} this type. Renaming a field keeps its data; removing one hides it.
                </p>
              )}
              <ol className="field-editor">
                {fields.map((f, i) => (
                  <li key={i} className="field-edit-row">
                    <div className="field-edit-main">
                      <input value={f.label} onChange={(e) => update(i, { label: e.target.value })} aria-label="Field label" placeholder="Label" />
                      <Select compact value={f.kind} onChange={(v) => update(i, { kind: v as FieldKind })} ariaLabel="Field kind"
                        title={KINDS.find((k) => k.kind === f.kind)?.help}
                        options={KINDS.map((k) => ({ value: k.kind, label: k.label, title: k.help }))} />
                      <button type="button" className="icon-button small" onClick={() => move(i, -1)} disabled={i === 0} aria-label="Move up"><ArrowUp size={15} /></button>
                      <button type="button" className="icon-button small" onClick={() => move(i, 1)} disabled={i === fields.length - 1} aria-label="Move down"><ArrowDown size={15} /></button>
                      <button type="button" className="icon-button small danger" onClick={() => setFields((l) => l.filter((_, j) => j !== i))} aria-label="Remove field"><Trash2 size={15} /></button>
                    </div>
                    <div className="field-edit-sub">
                      {isSecret(f.kind) ? (
                        <span className="muted small-text"><Lock size={12} /> Secret{i === mainIndex ? " · the main value (copied and used by default)" : ""}</span>
                      ) : f.kind === "Text" ? (
                        <input className="small-input" value={(f.options ?? []).join(", ")} placeholder="Suggestions, comma-separated (optional)"
                          onChange={(e) => update(i, { options: e.target.value ? e.target.value.split(",").map((o) => o.trimStart()) : null })} />
                      ) : (
                        <span className="muted small-text">{KINDS.find((k) => k.kind === f.kind)?.help}</span>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
              <button type="button" className="button small add-field"
                onClick={() => setFields((l) => [...l, { id: "", label: `Field ${l.length + 1}`, kind: "Text", options: null }])}>
                <Plus size={15} /> Add field
              </button>
            </>
          )}
        </div>
      </div>
    </Drawer>
  );
}
