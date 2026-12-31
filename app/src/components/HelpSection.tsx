import { useState, type ReactNode } from "react";
import { AppWindow, ArrowRight, BookOpen, Bot, ChevronDown, ExternalLink, EyeOff, Info, KeyRound, LifeBuoy, Lock, MonitorSmartphone, ScanFace, ShieldCheck, Sparkles, Stethoscope, type LucideIcon } from "lucide-react";
import { api, type AppInfo } from "../api";

type Go = "profile" | "general" | "agents" | "types" | "sync" | "backup" | "diagnostics";

interface Topic {
  id: string;
  icon: LucideIcon;
  title: string;
  summary: string;
  body: ReactNode;
  go?: { tab: Go; label: string };
}

/** Settings → Help: how Keylo works, as short topics that open, each pointing at the setting it's about. */
export default function HelpSection({ info, onGo }: { info: AppInfo; onGo?: (tab: Go) => void }) {
  const v = info.verifierName; // "Windows Hello" / "Touch ID" / "polkit"
  const account = `${info.platform} account`;
  const [open, setOpen] = useState<string | null>("agents");

  const groups: { title: string; topics: Topic[] }[] = [
    {
      title: "Agents",
      topics: [
        {
          id: "agents", icon: ShieldCheck, title: "Agents use secrets but never see them",
          summary: "Keylo runs the command with the secret in it. The agent only gets the output.",
          body: <>
            <p>An agent asks Keylo to run a command or call an API with a secret, through <code>keylo run</code> or the MCP server
              (<code>keylo mcp</code>). Keylo puts the value into that command and never hands it to the agent.</p>
            <p>If a value shows up in the output, Keylo replaces it with <code>[keylo:name]</code> before the agent sees it.</p>
          </>,
        },
        {
          id: "keys", icon: KeyRound, title: "Access keys decide what an agent can use",
          summary: `Inside a key's folders and secrets, no prompt. Outside it, ${v} asks you.`,
          body: <>
            <p>Give each agent its own access key. A key covers chosen folders or secrets, or everything. Within that, the agent
              runs commands without asking you.</p>
            <p>For anything else, Keylo shows you the exact command and reason, and you approve it with {v}. Every use is written
              to the Activity log.</p>
          </>,
          go: { tab: "agents", label: "Access keys" },
        },
        {
          id: "apps", icon: AppWindow, title: "Apps that sign in with your credentials",
          summary: "Keylo starts the app with the secrets you pick, for that run only.",
          body: <>
            <p>Open <strong>Apps</strong> and choose <strong>Add an app</strong>: pick it from your installed apps, choose what it may use, and
              Keylo can change its shortcuts to start it through Keylo. Each start asks you with {v}.</p>
            <p>While it runs, the app asks Keylo for what it needs: <code>keylo get</code> or <code>keylo otp</code> for a value
              or a one-time code, <code>keylo call</code> to call an API without seeing the secret. Its key ends when it closes.</p>
            <p>Your other rules still apply. A secret with a command rule goes only to programs on that list, the app included,
              and Keylo checks the app's program is the same file you approved.</p>
          </>,
        },
        {
          id: "apponly", icon: EyeOff, title: "App-only secrets stay out of reach",
          summary: "Cards, bank accounts and ID documents open only in this app.",
          body: <>
            <p>A secret set to <strong>Keylo app only</strong> can't be used by agents, the <code>keylo</code> command or headless
              machines, even with a key that covers everything. Credit cards, bank accounts and identity documents are app only
              by default.</p>
            <p>You can change that per type, per folder or per secret. Making a secret reachable again asks for {v}.</p>
          </>,
          go: { tab: "types", label: "Secret types" },
        },
        {
          id: "when", icon: Bot, title: "When agents can use secrets",
          summary: "Any time, unless you set a master passphrase. Then only while unlocked.",
          body: <>
            <ul className="help-list">
              <li><strong>No master passphrase:</strong> the vault opens with your {account}, so keys work whenever an agent runs.</li>
              <li><strong>With a master passphrase:</strong> agents can use secrets only while the vault is unlocked. It stays open
                about 15 minutes after you unlock, shared with <code>keylo</code> and agents. <code>keylo lock</code> ends it
                early. On a headless machine, set <code>KEYLO_PASSPHRASE</code>.</li>
            </ul>
            <p>{v} only saves you typing the passphrase. It doesn't change what an agent can reach, and a key never needs it.</p>
          </>,
        },
      ],
    },
    {
      title: "Locking and unlocking",
      topics: [
        {
          id: "passphrase", icon: Lock, title: `The master passphrase and ${v}`,
          summary: "A second lock, so a copied disk or other apps running as you can't open the vault.",
          body: <>
            <p>Without one, your {account} alone protects the vault. A master passphrase adds a second lock that other code running
              as you can't get past.</p>
            <p>Once it's set, you can unlock with {v} or a security key (like a YubiKey) instead of typing it. The passphrase stays your way back in.</p>
          </>,
          go: { tab: "general", label: "Passphrase & unlock" },
        },
        {
          id: "check", icon: ScanFace, title: "When Keylo asks for " + v,
          summary: "Before showing a value, and before approving an agent's request.",
          body: <>
            <p>Showing a value in the app or with <code>keylo get</code>, and approving an agent's request outside its key, ask
              for {v}.</p>
            <p>You choose how often: once per session, every time, or never. Changing that choice always asks for {v} too.</p>
          </>,
          go: { tab: "profile", label: "Security profile" },
        },
        {
          id: "fewer", icon: Bot, title: "See fewer prompts",
          summary: "Start the app that keeps asking from Keylo. That's the safest way.",
          body: <>
            <p>An app that keeps asking was probably not started from Keylo. Add it on the <strong>Apps</strong> page and start it there:
              it gets its own key and stops asking for the secrets you gave it while Keylo is unlocked.</p>
            <p>You can also make Keylo ask less in <strong>Security profile</strong>. Each of those settings lets other programs on
              this computer do more without you. Keylo says what, before you save.</p>
          </>,
          go: { tab: "profile", label: "Security profile" },
        },
      ],
    },
    {
      title: "Your other devices",
      topics: [
        {
          id: "backup", icon: LifeBuoy, title: "Keep a backup",
          summary: "Your vault is tied to this computer. A backup is how you get back in.",
          body: <>
            <p>The vault file won't open on another computer. If you forget the master passphrase or lose this one, an encrypted
              backup brings everything back. Keep it, and its password, somewhere other than Keylo.</p>
            <p>With sync on, your other devices have a copy too.</p>
          </>,
          go: { tab: "backup", label: "Backup & import" },
        },
        {
          id: "sync", icon: MonitorSmartphone, title: "Sync with your computers and phone",
          summary: "Through a folder you already share, such as OneDrive or iCloud Drive.",
          body: <>
            <p>Keylo writes only encrypted files to the folder. Only devices you approve can read them. Access keys,
              the Activity log and settings stay on each device.</p>
          </>,
          go: { tab: "sync", label: "Sync" },
        },
      ],
    },
  ];

  return (
    <>
      <section className="card help-hero">
        <h2 className="critical-title neutral"><BookOpen size={18} aria-hidden /> Help</h2>
        <p className="muted">How Keylo works, in a few short topics. The docs have the full guides. On any page, the <Info size={13} aria-label="ⓘ" className="inline-icon" /> beside a title says what it's for.</p>
        <div className="help-links">
          <button className="help-link" onClick={() => api.openDocs().catch(() => {})}>
            <BookOpen size={18} aria-hidden />
            <span><strong>Keylo docs <ExternalLink size={12} aria-hidden /></strong><small className="muted">Guides and the command line, at keylo.dev</small></span>
          </button>
          <button className="help-link" onClick={() => api.openReleases().catch(() => {})}>
            <Sparkles size={18} aria-hidden />
            <span><strong>What's new <ExternalLink size={12} aria-hidden /></strong><small className="muted">Release notes for every version</small></span>
          </button>
          {onGo && (
            <button className="help-link" onClick={() => onGo("diagnostics")}>
              <Stethoscope size={18} aria-hidden />
              <span><strong>Something wrong?</strong><small className="muted">The diagnostic log is safe to share</small></span>
            </button>
          )}
        </div>
      </section>

      {groups.map((g) => (
        <section key={g.title} className="card help-group">
          <h2>{g.title}</h2>
          <div className="help-topics">
            {g.topics.map((t) => {
              const isOpen = open === t.id;
              return (
                <div key={t.id} className={`help-topic${isOpen ? " open" : ""}`}>
                  <button className="help-topic-head" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : t.id)}>
                    <span className="help-topic-icon"><t.icon size={17} aria-hidden /></span>
                    <span className="help-topic-text">
                      <strong>{t.title}</strong>
                      <small className="muted">{t.summary}</small>
                    </span>
                    <ChevronDown size={16} className="help-topic-chevron" aria-hidden />
                  </button>
                  {isOpen && (
                    <div className="help-topic-body">
                      {t.body}
                      {t.go && onGo && (
                        <button className="button small" onClick={() => onGo(t.go!.tab)}>Open {t.go.label} <ArrowRight size={14} /></button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      ))}
    </>
  );
}
