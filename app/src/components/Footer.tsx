import { Activity, FolderTree, KeyRound, ShieldCheck } from "lucide-react";
import { bandClass, type AppInfo, type PostureReport } from "../api";

/** The bar along the bottom of the window: vault metrics on the left, the build and security score on the right. */
export default function Footer({ info, posture, secretCount, folderCount, todayUses, onSecrets, onActivity, onOpenSecurity, onOpenAbout }: {
  info: AppInfo;
  posture: PostureReport | null;
  secretCount: number;
  folderCount: number;
  todayUses: number;
  onSecrets: () => void;
  onActivity: () => void;
  onOpenSecurity: () => void;
  onOpenAbout: () => void;
}) {
  const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
  return (
    <footer className="footer">
      <div className="footer-metrics">
        <button type="button" className="footer-stat" onClick={onSecrets} title="All secrets">
          <KeyRound size={12} /> {plural(secretCount, "secret")}
        </button>
        <button type="button" className="footer-stat" onClick={onSecrets} title="Folders">
          <FolderTree size={12} /> {plural(folderCount, "folder")}
        </button>
        <button type="button" className="footer-stat" onClick={onActivity}
          title="Secret uses today (by you, the CLI, or an agent) — open Activity">
          <Activity size={12} /> {todayUses} today
        </button>
      </div>
      <button type="button" className="footer-build" onClick={onOpenAbout}
        title={`${info.storeName} · ${info.dataDir} — check for updates`}
        aria-label={`Keylo ${info.version}. Open About to check for updates.`}>Keylo {info.version}</button>
      {posture && (
        <button type="button" className={`footer-posture ${bandClass(posture.score)}`} onClick={onOpenSecurity}
          title={`Security posture: ${posture.score}/100 (${posture.band}). Click for details.`}
          aria-label={`Security posture ${posture.score} of 100, ${posture.band}. Open security settings.`}>
          <ShieldCheck size={13} aria-hidden /> {posture.score}
        </button>
      )}
    </footer>
  );
}
