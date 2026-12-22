import { useEffect, useState } from "react";
import { Boxes, CheckCircle2, Cloud, KeyRound, Link2, Plus, Server, Shield, Trash2, Upload, Vault, XCircle } from "lucide-react";
import { api, type ProviderStatus, type VaultEnvironment, type VaultProvider } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";
import Loading from "./Loading";

const settingLabel = (key: string) =>
  ({ kms_key_id: "KMS key ID", vault_name: "Key vault" } as Record<string, string>)[key] ?? key.charAt(0).toUpperCase() + key.slice(1).replace(/_/g, " ");

const looksLikeProduction = (name: string) => /^(prod|production|prd)$|^prod-/i.test(name);

/** What each provider is, in a line, and the look of its icon. */
const ABOUT: Record<string, { blurb: string; tool: string; icon: typeof Cloud; color: string }> = {
  "1password": { blurb: "Link to items in your 1Password vaults, or push secrets into one.", tool: "op", icon: KeyRound, color: "#1A8CFF" },
  aws: { blurb: "Link to AWS Secrets Manager, per environment, or push secrets into it.", tool: "aws", icon: Cloud, color: "#E8890C" },
  azure: { blurb: "Link to secrets in an Azure key vault, or push secrets into one.", tool: "az", icon: Cloud, color: "#0078D4" },
  bitwarden: { blurb: "Link to items in your Bitwarden vault, or push secrets into a folder.", tool: "bw", icon: Shield, color: "#175DDC" },
  doppler: { blurb: "Link to Doppler secrets, per config (dev, stg, prd), or push secrets into one.", tool: "doppler", icon: Boxes, color: "#4F5BD5" },
  gcp: { blurb: "Link to Google Cloud Secret Manager, or push secrets into a project.", tool: "gcloud", icon: Server, color: "#1A73E8" },
  vault: { blurb: "Link to key/value secrets in HashiCorp Vault, or push secrets into it.", tool: "vault", icon: Vault, color: "#1F1F1F" },
};

/**
 * Settings → Vault providers: what pushing uses (1Password vault, AWS profile and region…) and,
 * for AWS and Doppler, the environments per-environment links read from (for AWS a profile and
 * region on this computer, for Doppler a config and project). Saving asks for the identity check, since "always ask" decides what agents may use.
 */
export default function VaultsSection({ run, verifierName }: { run: Run; verifierName: string }) {
  const [providers, setProviders] = useState<VaultProvider[] | null>(null);
  // Providers added from the picker this visit, before they're saved.
  const [added, setAdded] = useState<string[]>([]);
  useEffect(() => {
    run(() => api.vaultProviders()).then((p) => p && setProviders(p));
  }, [run]);
  const shown = (providers ?? []).filter((p) => isSetUp(p) || added.includes(p.id));
  const available = (providers ?? []).filter((p) => !shown.includes(p));

  return (
    <>
      <section className="card">
        <h2 className="critical-title"><Link2 size={18} aria-hidden /> Vault providers</h2>
        <p className="muted">
          Link secrets to items in another vault (Link in the top bar), or push secrets into one. Keylo works through each
          vault's own command-line tool and keeps none of its credentials.
        </p>
      </section>
      {providers === null && <Loading label="Checking your vaults…" />}
      {shown.map((p) => (
        <ProviderCard key={p.id} provider={p} run={run} verifierName={verifierName} onSaved={setProviders}
          onCancel={isSetUp(p) ? undefined : () => setAdded((a) => a.filter((id) => id !== p.id))} />
      ))}
      {providers && available.length > 0 && (
        <section className="card provider-picker">
          <h2><Plus size={18} aria-hidden /> {shown.length ? "Add a provider" : "Choose a vault to connect"}</h2>
          <p className="muted small-text">{shown.length ? "Connect another vault." : "None are set up yet. Pick the vault you use; you can add more later."}</p>
          <div className="provider-picks">
            {available.map((p) => {
              const about = aboutOf(p);
              return (
                <button key={p.id} className="provider-pick" onClick={() => setAdded((a) => [...a, p.id])}>
                  <span className="provider-icon" style={{ background: about.color }}><about.icon size={18} aria-hidden /></span>
                  <span className="provider-pick-text">
                    <strong>{p.name}</strong>
                    <small className="muted">{about.blurb}</small>
                  </span>
                  <Plus size={16} aria-hidden className="provider-pick-plus" />
                </button>
              );
            })}
          </div>
        </section>
      )}
    </>
  );
}

/** Set up: a push setting saved, push ready, or environments defined. */
function isSetUp(p: VaultProvider): boolean {
  return p.pushConfigured || p.environments.length > 0 || p.settings.some((s) => (s.value ?? "").trim() !== "");
}

function aboutOf(p: VaultProvider) {
  return ABOUT[p.id] ?? { blurb: "", tool: p.id, icon: Cloud, color: "var(--accent)" };
}

function ProviderCard({ provider, run, verifierName, onSaved, onCancel }: {
  provider: VaultProvider;
  run: Run;
  verifierName: string;
  onSaved: (all: VaultProvider[]) => void;
  /** For a provider just added and not saved yet: take it back off the page. */
  onCancel?: () => void;
}) {
  const toast = useToast();
  const about = aboutOf(provider);
  const initial = () => ({
    settings: Object.fromEntries(provider.settings.map((s) => [s.key, s.value ?? ""])) as Record<string, string>,
    environments: provider.environments,
    defaultEnvironment: provider.defaultEnvironment,
  });
  const [draft, setDraft] = useState(initial);
  const [status, setStatus] = useState<ProviderStatus | null>(null);
  const [checking, setChecking] = useState(false);
  useEffect(() => setDraft(initial()), [provider]); // eslint-disable-line react-hooks/exhaustive-deps

  const dirty = JSON.stringify(draft) !== JSON.stringify(initial());
  const profiles = provider.settings.find((s) => s.key === "profile")?.options ?? [];
  const regions = provider.settings.find((s) => s.key === "region")?.options ?? [];
  const [first, second] = provider.environmentColumns;

  const setEnv = (i: number, change: Partial<VaultEnvironment>) =>
    setDraft((d) => ({ ...d, environments: d.environments.map((e, j) => (j === i ? { ...e, ...change } : e)) }));
  const addEnv = () => {
    const taken = new Set(draft.environments.map((e) => e.name.toLowerCase()));
    const name = ["dev", "uat", "prod"].find((n) => !taken.has(n)) ?? "";
    setDraft((d) => ({ ...d, environments: [...d.environments, { name, profile: null, region: null, alwaysAsk: looksLikeProduction(name) }] }));
  };
  const removeEnv = (i: number) =>
    setDraft((d) => {
      const removed = d.environments[i];
      return {
        ...d,
        environments: d.environments.filter((_, j) => j !== i),
        defaultEnvironment: d.defaultEnvironment === removed.name ? null : d.defaultEnvironment,
      };
    });

  const save = async () => {
    const all = await run(() => api.saveVaultProvider(provider.id, {
      settings: draft.settings,
      environments: draft.environments.map((e) => ({ ...e, name: e.name.trim(), profile: e.profile?.trim() || null, region: e.region?.trim() || null })),
      defaultEnvironment: draft.defaultEnvironment,
    }));
    if (all) {
      onSaved(all);
      toast(`${provider.name} saved.`);
      setStatus(null);
    }
  };

  const check = async () => {
    setChecking(true);
    const s = await run(() => api.vaultStatus(provider.id));
    setChecking(false);
    if (s) setStatus(s);
  };

  return (
    <section className="card provider-card">
      <header className="provider-head">
        <span className="provider-icon" style={{ background: about.color }}><about.icon size={20} aria-hidden /></span>
        <div className="provider-title">
          <h2>{provider.name}</h2>
          <p className="muted">{about.blurb} Uses <code>{about.tool}</code>.</p>
        </div>
        {onCancel ? (
          <span className="posture-chip reasonable">New</span>
        ) : (
          <span className={`posture-chip ${provider.pushConfigured ? "strong" : "reasonable"}`}>
            {provider.pushConfigured ? "Push ready" : "Push not set up"}
          </span>
        )}
      </header>

      <h3 className="provider-sub"><Upload size={15} aria-hidden /> Pushing</h3>
      <div className="provider-settings">
        {provider.settings.map((s) => (
          <label className="form-row" key={s.key}>
            <span>{settingLabel(s.key)}</span>
            <input
              value={draft.settings[s.key] ?? ""}
              onChange={(e) => setDraft((d) => ({ ...d, settings: { ...d.settings, [s.key]: e.target.value } }))}
              list={s.options ? `${provider.id}-${s.key}` : undefined}
              spellCheck={false}
              placeholder={s.options?.[0] ?? ""}
              aria-label={`${provider.name} ${s.key}`}
            />
            {s.options && <datalist id={`${provider.id}-${s.key}`}>{s.options.map((o) => <option key={o} value={o} />)}</datalist>}
            <small className="muted">{s.description}</small>
          </label>
        ))}
      </div>

      {provider.hasEnvironments && (
        <>
          <h3 className="provider-sub"><Cloud size={15} aria-hidden /> Environments</h3>
          <p className="muted small-text">
            Use a secret linked per environment as <code>name@env</code>, like <code>orders-db@uat</code>. Each environment reads
            from its own {first.label.toLowerCase()} and {second.label.toLowerCase()}. <b>Always ask</b> means agents need your approval every time, whatever their key covers.
          </p>
          {draft.environments.length === 0 ? (
            <p className="muted provider-empty">No environments yet.</p>
          ) : (
            <div className="env-rows">
              <div className="env-row env-row-head" aria-hidden>
                <span>Name</span><span>{first.label}</span><span>{second.label}</span><span /><span />
              </div>
              {draft.environments.map((e, i) => {
                const isDefault = draft.defaultEnvironment === e.name && !!e.name;
                return (
                  <div key={i} className={`env-row${e.alwaysAsk ? " guarded" : ""}`}>
                    <input value={e.name} maxLength={32} spellCheck={false} aria-label="Environment name" placeholder="name"
                      onChange={(x) => {
                        const name = x.target.value;
                        const wasDefault = draft.defaultEnvironment === e.name;
                        setEnv(i, { name, ...(looksLikeProduction(name) && !looksLikeProduction(e.name) ? { alwaysAsk: true } : {}) });
                        if (wasDefault) setDraft((d) => ({ ...d, defaultEnvironment: name }));
                      }} />
                    <input value={e.profile ?? ""} list={`${provider.id}-profiles`} placeholder={first.placeholder} spellCheck={false}
                      aria-label={`${first.label} for ${e.name}`} onChange={(x) => setEnv(i, { profile: x.target.value || null })} />
                    <input value={e.region ?? ""} list={`${provider.id}-regions`} placeholder={second.placeholder} spellCheck={false}
                      aria-label={`${second.label} for ${e.name}`} onChange={(x) => setEnv(i, { region: x.target.value || null })} />
                    <span className="env-toggles">
                      <button type="button" className={`pill-toggle${e.alwaysAsk ? " on warn" : ""}`} aria-pressed={e.alwaysAsk}
                        onClick={() => setEnv(i, { alwaysAsk: !e.alwaysAsk })} title="Agents need your approval every time">Always ask</button>
                      <button type="button" className={`pill-toggle${isDefault ? " on" : ""}`} aria-pressed={isDefault}
                        onClick={() => setDraft((d) => ({ ...d, defaultEnvironment: e.name }))} title="Used when a name has no @env">Default</button>
                    </span>
                    <button className="icon-button small" onClick={() => removeEnv(i)} aria-label={`Remove ${e.name}`} title="Remove"><Trash2 size={14} /></button>
                  </div>
                );
              })}
            </div>
          )}
          <datalist id={`${provider.id}-profiles`}>{profiles.map((o) => <option key={o} value={o} />)}</datalist>
          <datalist id={`${provider.id}-regions`}>{regions.map((o) => <option key={o} value={o} />)}</datalist>
          <div className="provider-env-actions">
            <button className="button small" onClick={addEnv}><Plus size={14} /> Add environment</button>
            {draft.environments.length > 1 && !draft.defaultEnvironment && (
              <span className="muted small-text">No default yet: a name without <code>@env</code> won't work until you pick one.</span>
            )}
          </div>
        </>
      )}

      <footer className="provider-foot">
        {status && (
          <span className={`provider-status ${status.ready ? "ok" : "bad"}`}>
            {status.ready ? <CheckCircle2 size={15} aria-hidden /> : <XCircle size={15} aria-hidden />} {status.message}
          </span>
        )}
        <span className="provider-foot-gap" />
        {dirty && <span className="muted small-text">Saving asks for {verifierName}.</span>}
        {onCancel && <button className="button" onClick={onCancel}>Cancel</button>}
        <button className="button" disabled={checking} onClick={check}>{checking ? "Checking…" : "Check setup"}</button>
        <button className="button primary" disabled={!dirty} onClick={save}>Save</button>
      </footer>
    </section>
  );
}
