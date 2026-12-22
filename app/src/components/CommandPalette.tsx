import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Activity, AppWindow, Bot, Box, Globe, KeyRound, Lock, Plus, Search, Settings, ShieldCheck } from "lucide-react";
import type { Secret } from "../api";
import { shortcut } from "./ui";

export interface PaletteActions {
  newSandbox: (secrets?: string[]) => void;
  showAgents: () => void;
  showApps: () => void;
  newSecret: () => void;
  openSecret: (name: string) => void;
  lock: () => void;
  activity: () => void;
  security: () => void;
  settings: () => void;
  /** Adds `host` to where `name` may be sent (asks for presence). */
  allow: (name: string, host: string) => Promise<void>;
}

interface Item {
  key: string;
  icon: React.ReactNode;
  title: string;
  sub?: string;
  /** "Asks first": it changes your vault, so it asks for the identity check. */
  tag?: "Asks first" | "Secret";
  run: () => void | Promise<void>;
}

/**
 * Ctrl+K (⌘K): do things in Keylo by typing. It's a shortcut for *your* GUI actions, not an agent
 * surface — anything that changes the vault still asks for your presence, and agents keep using MCP
 * and the CLI. Understands a few phrases: "allow NAME HOST", "sandbox NAME…".
 */
export default function CommandPalette({ secrets, actions, verifier, onClose }: {
  secrets: Secret[];
  actions: PaletteActions;
  verifier: string;
  onClose: () => void;
}) {
  const [q, setQ] = useState("");
  const [index, setIndex] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => { input.current?.focus(); }, []);

  const resolve = (word: string) => {
    const w = word.toLowerCase();
    return secrets.find((s) => s.name.toLowerCase() === w) ?? secrets.find((s) => s.name.toLowerCase().split("/").pop() === w) ?? null;
  };

  const items = useMemo<Item[]>(() => {
    const text = q.trim();
    const words = text.split(/\s+/).filter(Boolean);
    const first = (words[0] ?? "").toLowerCase();
    const out: Item[] = [];

    // Phrases first: they're what the typed text most likely means.
    if (first === "allow" && words.length >= 2) {
      const s = resolve(words[1]);
      const host = words[2];
      if (s && host) {
        out.push({
          key: "allow", icon: <Globe size={16} />, tag: "Asks first",
          title: `Let ${s.name} be sent to ${host}`,
          sub: s.egress.length ? `Adds ${host} to ${s.egress.join(", ")}. Asks for ${verifier}.` : `It may then only be sent to ${host} (it can go anywhere now). Asks for ${verifier}.`,
          run: () => actions.allow(s.name, host),
        });
      } else if (!s) {
        out.push({ key: "allow-hint", icon: <Globe size={16} />, title: `No secret called '${words[1]}'`, sub: "Type allow, then the secret's name, then the site", run: () => {} });
      }
    }
    if ((first === "sandbox" || first === "run") && words.length >= 2) {
      const found = words.slice(1).map(resolve).filter((s): s is Secret => !!s);
      if (found.length) {
        out.push({
          key: "sandbox-with", icon: <Box size={16} />,
          title: `New sandbox with ${found.map((s) => s.name).join(", ")}`,
          sub: "Review it, then start (asks for " + verifier + ")",
          run: () => actions.newSandbox(found.map((s) => s.name)),
        });
      }
    }

    // In order of everyday use.
    const commands: (Item & { words: string })[] = [
      { key: "new-secret", words: "add new secret create password", icon: <Plus size={16} />, title: "Add a secret…", sub: shortcut("N"), run: actions.newSecret },
      { key: "lock", words: "lock", icon: <Lock size={16} />, title: "Lock Keylo now", sub: shortcut("L"), run: actions.lock },
      { key: "security", words: "security score passwords audit generator tools activity", icon: <ShieldCheck size={16} />, title: "Open Security", sub: "Your setup score and password checks", run: actions.security },
      { key: "activity", words: "activity audit log history uses", icon: <Activity size={16} />, title: "Open Activity", sub: "Every use, by you, the command line or an agent", run: actions.activity },
      { key: "settings", words: "settings preferences keys access", icon: <Settings size={16} />, title: "Open Settings", sub: shortcut(","), run: actions.settings },
      { key: "apps", words: "apps launch start program sign in login password code shortcut trading", icon: <AppWindow size={16} />, title: "Go to Apps", sub: "Programs that sign in with your secrets", run: actions.showApps },
      { key: "agents", words: "agents ai connect claude desktop code cursor revoke keys sandboxes", icon: <Bot size={16} />, title: "Go to Agents", sub: "What each AI app may use", run: actions.showAgents },
      { key: "new-sandbox", words: "sandbox new start run agent claude shell", icon: <Box size={16} />, title: "New sandbox…", sub: "Run an agent with only the secrets you pick", run: () => actions.newSandbox() },
      { key: "allow", words: "allow egress limit send host network site", icon: <Globe size={16} />, title: "Limit where a secret may be sent…", sub: "Type allow, the secret's name, then the site", tag: "Asks first", run: () => setQ("allow ") },
    ];
    const matches = (c: { words: string; title: string }) => !first || c.words.includes(first) || c.title.toLowerCase().includes(first);
    out.push(...commands.filter(matches));

    if (text && !["allow", "sandbox", "run"].includes(first)) {
      const needle = text.toLowerCase();
      for (const s of secrets.filter((s) => s.name.toLowerCase().includes(needle)).slice(0, 6)) {
        out.push({
          key: `secret:${s.name}`, icon: <KeyRound size={16} />, tag: "Secret", title: s.name,
          sub: s.egress.length ? `May only be sent to ${s.egress.join(", ")}` : "May be sent anywhere",
          run: () => actions.openSecret(s.name),
        });
      }
    }
    return out.slice(0, 9);
  }, [q, secrets, actions, verifier]);

  useEffect(() => { setIndex(0); }, [q]);

  const choose = async (item: Item | undefined) => {
    if (!item) return;
    const keepOpen = item.key === "allow" && !q.trim().toLowerCase().startsWith("allow ");
    if (!keepOpen && item.key !== "allow-hint") onClose();
    await item.run();
  };

  const key = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setIndex((i) => Math.min(items.length - 1, i + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setIndex((i) => Math.max(0, i - 1)); }
    else if (e.key === "Enter") { e.preventDefault(); choose(items[index]); }
    else if (e.key === "Escape") { e.preventDefault(); onClose(); }
  };

  return createPortal(
    <div className="palette-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <label className="palette-input">
          <Search size={17} className="muted" />
          <input ref={input} value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={key}
            placeholder="Type a command or a secret's name" spellCheck={false} aria-label="Command"
            role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={items[index] ? `palette-${index}` : undefined} />
          <kbd>{shortcut("K")}</kbd>
        </label>
        <ul className="palette-list" id="palette-list" role="listbox">
          {items.map((it, i) => (
            <li key={it.key} id={`palette-${i}`} role="option" aria-selected={i === index}
              className={`palette-item${i === index ? " active" : ""}`}
              onMouseEnter={() => setIndex(i)} onMouseDown={(e) => { e.preventDefault(); choose(it); }}>
              <span className="palette-icon">{it.icon}</span>
              <span className="palette-text">
                <span>{it.title}</span>
                {it.sub && <span className="muted small-text">{it.sub}</span>}
              </span>
              {it.tag && <span className={`palette-tag${it.tag === "Asks first" ? " change" : ""}`} title={it.tag === "Asks first" ? `Changes your vault, so it asks for ${verifier}` : undefined}>{it.tag}</span>}
            </li>
          ))}
          {items.length === 0 && <li className="palette-empty muted">Nothing matches. Try "allow", "sandbox" or a secret's name.</li>}
        </ul>
        <footer className="palette-foot muted small-text">
          <span>↑↓ to choose · Enter to run</span>
          <span>Changes ask for {verifier}</span>
        </footer>
      </div>
    </div>,
    document.body,
  );
}
