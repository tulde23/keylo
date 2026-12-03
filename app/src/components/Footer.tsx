import { ShieldCheck } from "lucide-react";
import { bandClass, type AppInfo, type PostureReport } from "../api";

/** The bar along the bottom of the window: which Keylo build this is, its store, and the security score. */
export default function Footer({ info, posture, onOpenSecurity, onOpenAbout }: {
  info: AppInfo;
  posture: PostureReport | null;
  onOpenSecurity: () => void;
  onOpenAbout: () => void;
}) {
  return (
    <footer className="footer">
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
