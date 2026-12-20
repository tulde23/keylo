import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Activity, FolderTree, KeyRound, RefreshCw, ShieldCheck } from "lucide-react";
import { api, bandClass, timeAgo, type AppInfo, type PostureReport, type SecurityProfile, type SyncLast, type SyncReport } from "../api";
import { describe, levelInfo } from "../profile";
import { scoreWords } from "../posture";
import Shield from "./Shield";

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** What a sync moved, for the footer; nothing when it moved nothing (most background syncs). */
function moved(r: SyncReport): string | null {
  const parts = [
    r.received > 0 && `${plural(r.received, "change")} received`,
    r.sent > 0 && `${plural(r.sent, "change")} sent`,
    r.conflicts.length > 0 && plural(r.conflicts.length, "conflict"),
    r.deletedEverywhere > 0 && `${plural(r.deletedEverywhere, "secret")} deleted everywhere`,
  ].filter(Boolean);
  return parts.length ? `Synced: ${parts.join(" · ")}` : null;
}

/**
 * Sync in the footer: when the last sync was, "Syncing…" while one runs (after a moment, so a quick
 * one doesn't flicker), and for a few seconds what a sync brought or sent. Background syncs every
 * 30 seconds that move nothing only refresh the time. Rule changes to review, this device waiting
 * for approval, devices asking to join, held back or failed show in colour. Hidden
 * when this device doesn't sync; a click opens Settings → Sync.
 */
function SyncStat({ onOpen }: { onOpen: () => void }) {
  const [state, setState] = useState<SyncLast | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [, setTick] = useState(0);
  useEffect(() => {
    let slow: ReturnType<typeof setTimeout> | undefined;
    let fade: ReturnType<typeof setTimeout> | undefined;
    const load = () => api.syncLast().then(setState).catch(() => {});
    load();
    const started = listen("keylo://syncing", () => {
      clearTimeout(slow);
      slow = setTimeout(() => setSyncing(true), 600);
    });
    const done = listen<SyncReport | null>("keylo://synced", (e) => {
      clearTimeout(slow);
      setSyncing(false);
      load();
      const text = e.payload ? moved(e.payload) : null;
      if (text) {
        setNote(text);
        clearTimeout(fade);
        fade = setTimeout(() => setNote(null), 8000);
      }
    });
    const clock = setInterval(() => setTick((n) => n + 1), 30_000);
    return () => {
      clearTimeout(slow);
      clearTimeout(fade);
      clearInterval(clock);
      started.then((f) => f());
      done.then((f) => f());
    };
  }, []);
  if (!state) return null;
  const last = state.last;
  const held = last && !last.ok && last.pendingDeletions != null;
  const requests = last?.requests ?? 0;
  const [text, tone] = syncing
    ? ["Syncing…", "busy"]
    : note
      ? [note, "fresh"]
      : state.held > 0
        ? [`${plural(state.held, "rule change")} to review`, "warn"]
        : last?.waiting
          ? ["Waiting for approval", "warn"]
          : requests > 0
            ? [`${plural(requests, "device")} asking to join`, "warn"]
            : !last
              ? ["Not synced yet", ""]
              : held
                ? ["Sync held", "warn"]
                : !last.ok
                  ? ["Sync failed", "bad"]
                  : [`Synced ${timeAgo(last.at)}`, ""];
  const detail = last ? `${last.summary} (${new Date(last.at).toLocaleString()})` : "This device hasn't synced yet.";
  return (
    <button type="button" className={`footer-stat footer-sync ${tone}`} onClick={onOpen}
      title={`Sync: ${detail} Open Settings → Sync.`} aria-live="polite">
      <RefreshCw size={12} className={syncing ? "spinning" : undefined} /> {text}
    </button>
  );
}

/** The bar along the bottom of the window: vault metrics on the left, the build and security score on the right. */
/**
 * The security profile in the footer: its shield and name, left of the score. A click opens a small
 * card: the profile, the score, and for Custom what differs from the closest level with a way back.
 */
function ProfileChip({ profile, score, verifierName, onBack, onOpen }: {
  profile: SecurityProfile; score: number | null; verifierName: string;
  onBack: (level: string) => void; onOpen: () => void;
}) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !(e.target as Element).closest(".profile-pop, .footer-profile")) setOpen(false);
    };
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", close);
    return () => { window.removeEventListener("mousedown", close); window.removeEventListener("keydown", close); };
  }, [open]);
  const level = levelInfo(profile.level);
  const base = levelInfo(profile.nearest)!;
  const label = level?.label ?? "Custom";
  const now = describe(profile.current, verifierName);
  const near = describe(profile.levels.find((l) => l.id === profile.nearest)!.settings, verifierName);
  const differs = now.filter((r, i) => r.value !== near[i].value);
  return (
    <span className="footer-profile-wrap">
      <button type="button" className={`footer-profile lvl-${profile.level ?? "custom"}`} onClick={() => setOpen(!open)} aria-expanded={open}
        aria-label={`Security profile ${label}`} title="Your security profile">
        <Shield level={profile.level} size={12} /> {label}
      </button>
      {open && (
        <div className="profile-pop" role="dialog" aria-label="Security profile">
          <div className="profile-pop-head">
            <Shield level={profile.level} size={22} />
            <b>{level ? `${level.label} profile` : "Custom profile"}</b>
            {score !== null && <span className="muted small-text">Setup score {score}</span>}
          </div>
          <p className="muted small-text">
            {level ? level.blurb
              : differs.length === 1 ? `You changed ${differs[0].label} to ${differs[0].value}. Everything else matches ${base.label}.`
              : `${differs.length} settings differ from ${base.label}, the closest level.`}
          </p>
          <div className="profile-pop-actions">
            {!level && <button type="button" className="button small primary" onClick={() => { setOpen(false); onBack(base.id); }}>Back to {base.label}</button>}
            <button type="button" className="button small" onClick={() => { setOpen(false); onOpen(); }}>Open Security profile</button>
          </div>
        </div>
      )}
    </span>
  );
}

export default function Footer({ info, posture, profile, secretCount, folderCount, todayUses, onSecrets, onFolders, onActivity, onOpenSecurity, onOpenAbout, onOpenSync, onOpenProfile, onProfileLevel }: {
  info: AppInfo;
  posture: PostureReport | null;
  /** The security profile, shown left of the score. */
  profile: SecurityProfile | null;
  onOpenProfile: () => void;
  onProfileLevel: (level: string) => void;
  secretCount: number;
  folderCount: number;
  todayUses: number;
  onSecrets: () => void;
  /** Opens the Folders page at the folder open now. */
  onFolders: () => void;
  onActivity: () => void;
  onOpenSecurity: () => void;
  onOpenAbout: () => void;
  onOpenSync: () => void;
}) {
  return (
    <footer className="footer">
      <div className="footer-metrics">
        <button type="button" className="footer-stat" onClick={onSecrets} title="All secrets">
          <KeyRound size={12} /> {plural(secretCount, "secret")}
        </button>
        <button type="button" className="footer-stat" onClick={onFolders} title="Organize folders on the Folders page">
          <FolderTree size={12} /> {plural(folderCount, "folder")}
        </button>
        <button type="button" className="footer-stat" onClick={onActivity}
          title="Secret uses today (by you, the CLI, or an agent) — open Activity">
          <Activity size={12} /> {todayUses} today
        </button>
        <SyncStat onOpen={onOpenSync} />
      </div>
      <button type="button" className="footer-build" onClick={onOpenAbout}
        title={`${info.storeName} · ${info.dataDir} — check for updates`}
        aria-label={`Keylo ${info.version}. Open About to check for updates.`}>Keylo {info.version}</button>
      {profile && <ProfileChip profile={profile} score={posture?.score ?? null} verifierName={info.verifierName} onBack={onProfileLevel} onOpen={onOpenProfile} />}
      {posture && (
        <button type="button" className={`footer-posture ${bandClass(posture.score)}`} onClick={onOpenSecurity}
          title={`Setup score: ${posture.score}/100, ${scoreWords(posture.score).toLowerCase()}. How well Keylo is set up; open Security for details.`}
          aria-label={`Setup score ${posture.score} of 100, ${scoreWords(posture.score)}. Open Security.`}>
          <ShieldCheck size={13} aria-hidden /> {posture.score}
        </button>
      )}
    </footer>
  );
}
