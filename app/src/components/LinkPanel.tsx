import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { AlertTriangle, Check, ChevronDown, CircleStop, Link2, Lock, Minus, Search, Vault } from "lucide-react";
import { api, type CategorySummary, type AwsChoices, type InstalledApp, type LinkedItem, type LinkProposal, type LinkScope, type PasswordImport, type VaultProvider } from "../api";
import type { Run } from "../App";
import { Drawer, IconTile, useToast } from "./ui";
import { createPortal } from "react-dom";
import Select, { floatingStyle, useFloating } from "./Select";
import CategoryDropdown from "./CategoryDropdown";
import Loading from "./Loading";
import { AppIconTile, useProgramIcon } from "./AppIcon";

/**
 * Brings secrets in from another vault (1Password, Bitwarden, AWS, Azure, Google Cloud, HashiCorp
 * Vault, Doppler), two ways, chosen with the button you press once items are picked: Link keeps only
 * a reference and reads the values from there each time; Import copies the values into Keylo once,
 * through the same import as an export file (duplicates found, tagged with where they came from). Pick a vault (one that isn't set up is listed but can't
 * be picked; for AWS, a profile and region, or an environment; for Doppler, its settings or an
 * environment), search, choose items one at a time, a folder at a time or all, and link or import.
 */
export default function LinkPanel({ categories, run, onClose, onLinked }: {
  categories: CategorySummary[];
  run: Run;
  onClose: () => void;
  onLinked: (firstName: string) => void;
}) {
  const toast = useToast();
  const [providers, setProviders] = useState<VaultProvider[]>([]);
  // Nothing is picked or searched until you choose: asking a vault can make it prompt you.
  const [providerId, setProviderId] = useState("");
  const [aws, setAws] = useState<AwsChoices | null>(null);
  const [choice, setChoice] = useState(0);
  const [region, setRegion] = useState<string>("");
  // Other providers with environments (Doppler): "" searches with its settings, else this environment.
  const [environment, setEnvironment] = useState<string>("");
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<LinkedItem[] | null>(null);
  const [searching, setSearching] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [proposal, setProposal] = useState<LinkProposal | null>(null);
  const [describing, setDescribing] = useState(false);
  const [name, setName] = useState("");
  const [category, setCategory] = useState("");
  const [onlyField, setOnlyField] = useState("");
  // What the button pressed is doing: linking or importing.
  const [busy, setBusy] = useState<"link" | "import" | null>(null);
  const [progress, setProgress] = useState<{ done: number; total: number; current: string | null } | null>(null);
  const [stopping, setStopping] = useState(false);
  const [result, setResult] = useState<PasswordImport | null>(null);

  const provider = providers.find((p) => p.id === providerId);
  const isAws = providerId === "aws";
  const picked = aws?.choices[choice];
  const otherEnvironments = !isAws && provider?.hasEnvironments ? provider.environments : [];
  const notSetUp = providers.filter((p) => p.unavailable);

  useEffect(() => {
    run(() => api.vaultProviders()).then((p) => p && setProviders(p));
  }, [run]);
  // AWS's profiles are read only once AWS is picked.
  useEffect(() => {
    if (!isAws || aws) return;
    run(() => api.awsChoices()).then((a) => {
      if (!a) return;
      setAws(a);
      setChoice(a.initial);
      setRegion(a.initialRegion ?? "");
    });
  }, [isAws, aws, run]);

  // A provider's default environment is where linking starts.
  useEffect(() => setEnvironment(isAws ? "" : provider?.defaultEnvironment ?? ""), [providerId, provider, isAws]);

  const scope: LinkScope = useMemo(() => {
    if (!isAws) return { environment: otherEnvironments.length > 0 && environment ? environment : null, profile: null, region: null };
    if (!picked) return { environment: null, profile: null, region: null };
    if (picked.environment) return { environment: picked.environment, profile: null, region: null };
    return { environment: null, profile: picked.profile, region: region || null };
  }, [isAws, picked, region, environment, otherEnvironments.length]);

  // An environment that asks every time it's used can't be copied out in bulk.
  const asksEveryTime = !!scope.environment && !!provider?.environments.find((e) => e.name === scope.environment)?.alwaysAsk;

  const search = useCallback(async (text: string) => {
    setSearching(true);
    setProblem(null);
    setSelected(new Set());
    setProposal(null);
    try {
      setItems(await api.linkSearch(providerId, text, scope));
    } catch (e) {
      setItems(null);
      setProblem(typeof e === "string" ? e : String(e));
    } finally {
      setSearching(false);
    }
  }, [providerId, scope]);

  // Another vault, or another place in it: the old results don't apply. Searching waits for you
  // (Search or Enter), since each search can make the vault ask for approval.
  const scopeKey = isAws || otherEnvironments.length > 0 ? JSON.stringify(scope) : "";
  useEffect(() => { setItems(null); setSelected(new Set()); setProposal(null); setProblem(null); }, [providerId, scopeKey]);

  const severalLocations = useMemo(() => new Set((items ?? []).map((i) => i.location)).size > 1, [items]);
  const chosen = useMemo(() => (items ?? []).filter((i) => selected.has(i.itemId)), [items, selected]);

  // The results by their folder in the vault (a 1Password vault, an AWS region…), folders A to Z.
  const groups = useMemo(() => {
    const by = new Map<string, LinkedItem[]>();
    for (const i of items ?? []) {
      const key = i.vaultName || i.location || "No folder";
      by.set(key, [...(by.get(key) ?? []), i]);
    }
    return [...by.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [items]);

  // One item chosen, to link: its fields, a name from its title and a suggested folder.
  const describeKey = chosen.length === 1 ? chosen[0].itemId : "";
  useEffect(() => {
    if (!describeKey) return setProposal(null);
    let current = true;
    setDescribing(true);
    setProblem(null);
    api.linkDescribe(providerId, chosen[0], scope, severalLocations)
      .then((p) => {
        if (!current) return;
        setProposal(p);
        setName(p.name);
        setCategory((c) => (c === "" || c === proposal?.category ? p.category : c));
        setOnlyField("");
      })
      .catch((e) => current && setProblem(typeof e === "string" ? e : String(e)))
      .finally(() => current && setDescribing(false));
    return () => { current = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [describeKey]);

  const setMany = (ids: string[], on: boolean) => setSelected((s) => {
    const next = new Set(s);
    for (const id of ids) {
      if (on) next.add(id); else next.delete(id);
    }
    return next;
  });
  const allIds = useMemo(() => (items ?? []).map((i) => i.itemId), [items]);

  const link = async () => {
    setBusy("link");
    const outcome = await run(() => api.createLinks({
      providerId,
      scope,
      items: chosen,
      name: chosen.length === 1 ? name.trim() : null,
      onlyField: chosen.length === 1 && onlyField ? onlyField : null,
      category: category.trim() || null,
      severalLocations,
    }));
    setBusy(null);
    if (!outcome) return;
    if (outcome.created.length > 0) onLinked(outcome.created[0]);
    if (outcome.failed.length === 0) {
      toast(outcome.created.length === 1 ? `Linked '${outcome.created[0]}'.` : `Linked ${outcome.created.length} secrets.`);
      onClose();
    } else {
      setProblem(`Linked ${outcome.created.length} of ${chosen.length}. ${outcome.failed.join(" ")}`);
      setSelected(new Set());
    }
  };

  const importChosen = async () => {
    setBusy("import");
    setStopping(false);
    setProgress({ done: 0, total: chosen.length, current: null });
    const stop = listen<{ done: number; total: number; current: string | null }>("keylo://vault-import-progress", (e) => setProgress(e.payload));
    const outcome = await run(() => api.importFromVault({ providerId, scope, items: chosen, category: category.trim() || null }));
    (await stop)();
    setBusy(null);
    setProgress(null);
    if (outcome) setResult(outcome);
  };

  const singleLinkReady = chosen.length === 1 && !!proposal && proposal.fields.length > 0 && name.trim() !== "";
  const canLink = !busy && !describing && (chosen.length > 1 || singleLinkReady);
  const canImport = !busy && chosen.length > 0 && !asksEveryTime;
  const count = chosen.length > 1 ? ` ${chosen.length} items` : "";
  const waiting = searching || describing || busy === "link";

  // Importing: the panel becomes the progress, front and center, until the summary replaces it.
  if (progress) {
    const shown = Math.min(progress.done + 1, progress.total);
    return (
      <Drawer icon={Link2} title={`Importing from ${provider?.name ?? "the vault"}`} onClose={onClose} busy
        footer={<button className="button danger-fill" disabled={stopping} onClick={() => { setStopping(true); void api.stopVaultImport(); }}>
          <CircleStop size={15} aria-hidden /> {stopping ? "Stopping…" : "Stop"}
        </button>}>
        <div className="lp-importing" aria-live="polite">
          <Loading label={stopping ? "Stopping after this item…" : `Importing ${shown} of ${progress.total}`} />
          <progress max={progress.total} value={progress.done} aria-label="Import progress" />
          {progress.current && !stopping && <p className="lp-importing-item">Reading <strong>{progress.current}</strong></p>}
          <p className="muted small-text">
            Each item is read from {provider?.name ?? "the vault"} in turn. Stop keeps what's been imported so far.
          </p>
        </div>
      </Drawer>
    );
  }

  if (result) {
    const added = result.items.filter((i) => i.choice === "add" || i.choice === "both");
    const had = result.items.filter((i) => i.choice === "skip" || i.choice === "keep");
    const warned = added.filter((i) => i.warnings.length > 0);
    return (
      <Drawer icon={Link2} title="Imported from a vault" onClose={onClose} stayOpen
        footer={<button className="button primary" onClick={() => { if (added[0]) onLinked(added[0].name); onClose(); }}>Done</button>}>
        <p>
          Imported {result.imported === 1 ? "1 secret" : `${result.imported} secrets`} from {provider?.name ?? "the vault"}, tagged{" "}
          <span className="chip">{result.items[0]?.tags[0] ?? provider?.id}</span>.
        </p>
        {had.length > 0 && (
          <>
            <h3 className="lp-result-head"><Check size={15} aria-hidden /> You had these already, so they were left as they are</h3>
            <ul className="lp-result-list">
              {had.map((i) => <li key={i.id}><strong>{i.name}</strong> <span className="muted">{i.note}</span></li>)}
            </ul>
          </>
        )}
        {result.skipped.length > 0 && (
          <>
            <h3 className="lp-result-head"><AlertTriangle size={15} aria-hidden /> Not imported</h3>
            <ul className="lp-result-list">
              {result.skipped.map((s) => <li key={s.row}><strong>{s.title}</strong> <span className="muted">{s.reason}</span></li>)}
            </ul>
          </>
        )}
        {warned.length > 0 && (
          <>
            <h3 className="lp-result-head"><AlertTriangle size={15} aria-hidden /> Imported, with something left out</h3>
            <ul className="lp-result-list">
              {warned.map((i) => <li key={i.id}><strong>{i.name}</strong> <span className="muted">{i.warnings.join(" ")}</span></li>)}
            </ul>
          </>
        )}
      </Drawer>
    );
  }

  return (
    <Drawer
      icon={Link2}
      title="Link or import from a vault"
      onClose={onClose}
      stayOpen
      dirty={selected.size > 0 && !busy}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button" disabled={!canImport} onClick={importChosen}
          title={asksEveryTime ? "This environment asks every time it's used, so it can only be linked." : "Copy the values into Keylo once"}>
          {busy === "import" ? "Importing…" : `Import${count}`}
        </button>
        <button className="button primary" disabled={!canLink} onClick={link} title="Keep a reference; read the values from the vault each time">
          {busy === "link" ? "Linking…" : `Link${count}`}
        </button>
      </>}
    >
      <div className="form-row">
        <span>Vault</span>
        <VaultDropdown providers={providers} value={providerId} onChange={setProviderId} />
      </div>
      <p className="muted small-text lp-mode-note">
        <strong>Link</strong> keeps a reference and reads the values from the vault each time, so changes there apply at
        once. <strong>Import</strong> copies them into Keylo once.
      </p>
      {notSetUp.length > 0 && (
        <p className="muted small-text">
          Not set up: {notSetUp.map((p) => p.name).join(", ")}. Set them up in Settings, Vault providers.
        </p>
      )}

      {isAws && aws && (
        <>
          {!aws.cliInstalled && (
            <p className="warning small-text"><AlertTriangle size={14} /> The AWS CLI isn't installed; Keylo reads AWS through it. To install it: {aws.installHint}</p>
          )}
          <div className="form-grid two">
            <label className="form-row">
              <span>Profile or environment</span>
              <Select value={String(choice)} onChange={(v) => {
                const i = Number(v);
                setChoice(i);
                const c = aws.choices[i];
                if (c.region) setRegion(c.region);
              }} ariaLabel="AWS profile or environment"
                options={aws.choices.map((c, i) => ({ value: String(i), label: c.label }))} />
            </label>
            <label className="form-row">
              <span>Region</span>
              <Select value={picked?.environment ? picked.region ?? "" : region} disabled={!!picked?.environment}
                onChange={setRegion} ariaLabel="AWS region"
                options={[{ value: "", label: picked?.environment ? "The environment's" : "The profile's" }, ...aws.regions.map((r) => ({ value: r, label: r }))]} />
            </label>
          </div>
          {picked?.environment && (
            <p className="muted small-text">
              Linked from the {picked.environment} environment, a secret is per environment: it's used as NAME@ENV, and each
              environment reads the secret of the same name from its own account.
            </p>
          )}
        </>
      )}

      {otherEnvironments.length > 0 && provider && (
        <>
          <label className="form-row">
            <span>Environment</span>
            <Select value={environment} onChange={setEnvironment} ariaLabel={`${provider.name} environment`}
              options={[{ value: "", label: `${provider.name} settings` },
                ...otherEnvironments.map((e) => ({ value: e.name, label: `${e.name} environment`, hint: [e.profile, e.region].filter(Boolean).join(" · ") || undefined }))]} />
          </label>
          {environment && (
            <p className="muted small-text">
              Linked from the {environment} environment, a secret is per environment: it's used as NAME@ENV, and each
              environment reads the secret of the same name from its own {provider.environmentColumns[0]?.label.toLowerCase() ?? "place"}.
            </p>
          )}
        </>
      )}

      {provider && <form className="link-search" onSubmit={(e) => { e.preventDefault(); search(query); }}>
        <Search size={16} />
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={`Search ${provider.name}, or leave empty to list everything`}
          aria-label="Search the vault" spellCheck={false} />
        <button className="button small" type="submit" disabled={searching || (isAws && !aws)}>Search</button>
      </form>}

      {waiting && <Loading inline label={`Waiting for ${provider?.name ?? "the vault"}… approve it if it asks.`} />}
      {problem && <p className="bad small-text">{problem}</p>}

      {items && !searching && (
        items.length === 0 ? <p className="muted">Nothing matches.</p> : (
          <>
            <div className="lp-results-head">
              <CheckRow label={`All ${items.length === 1 ? "1 item" : `${items.length} items`}`} ids={allIds} selected={selected} onSet={setMany} />
              <span className="muted small-text">{selected.size > 0 ? `${selected.size} chosen` : "Choose items, a folder, or all"}</span>
            </div>
            <ul className="link-results" role="listbox" aria-multiselectable="true" aria-label="Items">
              {groups.map(([folder, list]) => (
                <li key={folder} className="lp-group" role="presentation">
                  {groups.length > 1 && (
                    <div className="lp-group-head">
                      <CheckRow label={folder} count={list.length} ids={list.map((i) => i.itemId)} selected={selected} onSet={setMany} />
                    </div>
                  )}
                  <ul role="presentation">
                    {list.map((i) => {
                      const on = selected.has(i.itemId);
                      return (
                        <li key={i.itemId} role="option" aria-selected={on} className={on ? "active" : undefined} onClick={() => setMany([i.itemId], !on)}>
                          <span className={`check-box${on ? " on" : ""}`}>{on && <Check size={12} />}</span>
                          <div>
                            <div>{i.title}</div>
                            <small className="muted">{[groups.length > 1 ? null : i.vaultName, i.location, i.category].filter(Boolean).join(" · ")}</small>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </li>
              ))}
            </ul>
          </>
        )
      )}

      {chosen.length === 1 && proposal && (
        <div className="form link-details">
          <label className="form-row">
            <span>Name in Keylo</span>
            <input value={name} onChange={(e) => setName(e.target.value)} spellCheck={false} maxLength={128} aria-label="Name in Keylo" />
          </label>
          <label className="form-row">
            <span>Fields</span>
            <Select value={onlyField} onChange={setOnlyField} ariaLabel="Fields to link"
              options={[{ value: "", label: "All fields" }, ...proposal.fields.map((f) => ({ value: f.id, label: `Only ${f.label}`, hint: f.secret ? undefined : "Not secret" }))]} />
            <small className="muted">
              {proposal.fields.length === 0 ? "This item has no fields." : proposal.fields.map((f) => f.label).join(", ")}
              {proposal.fields.some((f) => f.secret) && <> · <Lock size={11} /> secret ones are masked and redacted</>}
            </small>
          </label>
        </div>
      )}
      {chosen.length > 20 && (
        <p className="muted small-text">Importing reads each item from the vault in turn, so it can take a minute.</p>
      )}
      {chosen.length > 0 && (
        <div className="form-row">
          <span>Folder</span>
          <CategoryDropdown value={category} onChange={setCategory} categories={categories}
            noneLabel="From the vault" />
        </div>
      )}
    </Drawer>
  );
}

/** A checkbox for a set of items: on when all are chosen, a dash when some are. */
function CheckRow({ label, count, ids, selected, onSet }: {
  label: string; count?: number; ids: string[]; selected: Set<string>; onSet: (ids: string[], on: boolean) => void;
}) {
  const n = ids.filter((id) => selected.has(id)).length;
  const all = n > 0 && n === ids.length;
  return (
    <button type="button" className="lp-check-row" role="checkbox" aria-checked={all ? true : n > 0 ? "mixed" : false}
      onClick={() => onSet(ids, !all)}>
      <span className={`check-box${all || n > 0 ? " on" : ""}`}>{all ? <Check size={12} /> : n > 0 ? <Minus size={12} /> : null}</span>
      <strong>{label}</strong>
      {count !== undefined && <span className="muted small-text">{n > 0 ? `${n} of ${count}` : count}</span>}
    </button>
  );
}

/** How each vault's own app is named in the system's list of installed apps (its icon, when it has one). */
const VAULT_APP: Record<string, RegExp> = {
  "1password": /^1password(?!.*\bcli\b)/i,
  bitwarden: /^bitwarden(?!.*\bcli\b)/i,
  aws: /^aws\b|amazon web services/i,
  azure: /azure cli|microsoft azure/i,
  gcp: /google cloud/i,
  vault: /hashicorp vault|^vault$/i,
  doppler: /^doppler/i,
};

// The installed apps, read once a session (the list doesn't change while the panel is open).
let installedApps: Promise<InstalledApp[]> | null = null;

/** Each vault's own app on this computer, when there's one: undefined while the list is read. */
function useVaultApps(): Record<string, string> | undefined {
  const [apps, setApps] = useState<Record<string, string> | undefined>(undefined);
  useEffect(() => {
    installedApps ??= api.installedApps().catch(() => []);
    let live = true;
    installedApps.then((list) => {
      if (!live) return;
      const found: Record<string, string> = {};
      for (const [id, name] of Object.entries(VAULT_APP)) {
        const app = list.find((a) => name.test(a.name.trim()));
        if (app) found[id] = app.program;
      }
      setApps(found);
    });
    return () => { live = false; };
  }, []);
  return apps;
}

/** A vault's tile: its app's own icon when it has an app with one, else a stock tile in its color. */
function VaultTile({ provider, program, size }: { provider: VaultProvider; program: string | null; size: number }) {
  const icon = useProgramIcon(program);
  if (program && icon) return <AppIconTile name={provider.name} icon={icon} size={size} dim={!!provider.unavailable} />;
  const look = VAULT_LOOK[provider.id];
  return <IconTile icon={look?.icon ?? null} color={provider.unavailable ? "var(--muted)" : look?.color ?? null} size={size} fallback={Vault} />;
}

/** Each vault's stock tile: one of the secret icons, in a color of its own. */
const VAULT_LOOK: Record<string, { icon: string; color: string }> = {
  "1password": { icon: "Key", color: "#0572EC" },
  bitwarden: { icon: "Shield", color: "#175DDC" },
  aws: { icon: "Cloud", color: "#E88B00" },
  azure: { icon: "Cloud", color: "#0078D4" },
  gcp: { icon: "Cloud", color: "#34A853" },
  vault: { icon: "Lock", color: "#7B42BC" },
  doppler: { icon: "Database", color: "#3A6FF7" },
};

/**
 * Pick a vault: each with its tile and whether it's ready. One that isn't set up (its tool isn't
 * installed, or a setting is missing) is listed with why, and can't be picked. Arrow keys, Enter and
 * Esc work, as in the folder picker (whose look it shares).
 */
function VaultDropdown({ providers, value, onChange }: { providers: VaultProvider[]; value: string; onChange: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  const place = useFloating(root, panel, open, close, { minWidth: 260 });
  const apps = useVaultApps();
  const chosen = providers.find((p) => p.id === value);
  const ready = (i: number) => !!providers[i] && !providers[i].unavailable;

  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!root.current?.contains(t) && !panel.current?.contains(t)) setOpen(false);
    };
    window.addEventListener("mousedown", down);
    return () => window.removeEventListener("mousedown", down);
  }, [open]);

  const show = () => {
    const i = providers.findIndex((p) => p.id === value);
    setActive(i >= 0 ? i : Math.max(0, providers.findIndex((p) => !p.unavailable)));
    setOpen(true);
  };
  const choose = (i: number) => {
    if (!ready(i)) return;
    onChange(providers[i].id);
    setOpen(false);
  };
  // The next vault that can be picked, going `step` (1 or -1) from `i`.
  const next = (i: number, step: number) => {
    for (let j = i + step; j >= 0 && j < providers.length; j += step) if (ready(j)) return j;
    return i;
  };
  const key = (e: React.KeyboardEvent) => {
    const handled = () => { e.preventDefault(); e.stopPropagation(); };
    if (!open) {
      if (["ArrowDown", "ArrowUp", "Enter"].includes(e.key)) { handled(); show(); }
      return;
    }
    switch (e.key) {
      case "ArrowDown": handled(); setActive((a) => next(a, 1)); break;
      case "ArrowUp": handled(); setActive((a) => next(a, -1)); break;
      case "Enter": handled(); choose(active); break;
      case "Escape": handled(); setOpen(false); break;
      case "Tab": setOpen(false); break;
    }
  };
  const tile = (p: VaultProvider, size: number) => <VaultTile provider={p} program={apps?.[p.id] ?? null} size={size} />;

  return (
    <div className="type-dropdown vault-dropdown" ref={root} onKeyDown={key}>
      <button type="button" className="type-dropdown-button" aria-haspopup="listbox" aria-expanded={open}
        aria-label={`Vault: ${chosen?.name ?? "none chosen"}`} onClick={() => (open ? setOpen(false) : show())}>
        {chosen ? tile(chosen, 18) : <span className="dropdown-none-icon"><Vault size={14} /></span>}
        <span className={`dropdown-cat-label${chosen ? "" : " muted"}`}>{chosen?.name ?? "Choose a vault"}</span>
        <ChevronDown size={16} className="muted" />
      </button>
      {open && place && createPortal(
        <div ref={panel} className="type-dropdown-list floating" style={floatingStyle(place)}>
          <ul role="listbox" aria-label="Vault">
            {providers.map((p, n) => (
              <li key={p.id} role="option" aria-selected={p.id === value} aria-disabled={!!p.unavailable || undefined}
                className={`type-dropdown-item vault-dd-item${n === active ? " active" : ""}${p.unavailable ? " unavailable" : ""}`}
                title={p.unavailable ?? undefined}
                onMouseEnter={() => ready(n) && setActive(n)} onMouseDown={(e) => { e.preventDefault(); choose(n); }}>
                {tile(p, 20)}
                <span className="vault-dd-text">
                  <span className="dropdown-leaf">{p.name}</span>
                  <span className="vault-dd-status">{p.unavailable ? `Not set up: ${p.unavailable}` : "Ready to search"}</span>
                </span>
                {p.id === value && <Check size={15} className="type-dropdown-check" />}
              </li>
            ))}
          </ul>
        </div>,
        document.body,
      )}
    </div>
  );
}
