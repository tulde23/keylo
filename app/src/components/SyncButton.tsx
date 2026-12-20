import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { RefreshCw } from "lucide-react";
import { api, message, timeAgo, type SyncLast, type SyncReport } from "../api";
import { reportText } from "./SyncSection";
import { useToast } from "./ui";

/**
 * Sync now, in the top bar beside Settings. Shown only when this device syncs. It spins while a
 * sync runs (this one, or one Keylo started by itself), and says what the sync did when it's done.
 */
export default function SyncButton({ onSynced }: { onSynced: () => void }) {
  const toast = useToast();
  const [state, setState] = useState<SyncLast | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [, setTick] = useState(0);
  useEffect(() => {
    const load = () => api.syncLast().then(setState).catch(() => setState(null));
    load();
    const started = listen("keylo://syncing", () => setSyncing(true));
    const done = listen("keylo://synced", () => { setSyncing(false); load(); });
    // Settings → Sync can turn sync on or off: look again now and then.
    const again = setInterval(() => { load(); setTick((n) => n + 1); }, 60_000);
    return () => { clearInterval(again); started.then((f) => f()); done.then((f) => f()); };
  }, []);
  if (!state) return null;

  const sync = async () => {
    if (syncing) return;
    setSyncing(true);
    try {
      const r: SyncReport = await api.syncNow();
      toast(reportText(r), !!r.errors.length);
      onSynced();
    } catch (e) {
      toast(message(e), true);
    } finally {
      setSyncing(false);
      api.syncLast().then(setState).catch(() => {});
    }
  };
  const last = state.last;
  const when = last ? `Last synced ${timeAgo(last.at)}${last.ok ? "" : ", with a problem"}` : "Not synced yet";
  return (
    <button className="tile quiet" onClick={sync} disabled={syncing} aria-busy={syncing}
      title={syncing ? "Syncing…" : `Sync now. ${when}.`} aria-label={syncing ? "Syncing" : "Sync now"}>
      <RefreshCw size={16} className={syncing ? "spin" : undefined} /><span className="tile-label">{syncing ? "Syncing" : "Sync"}</span>
    </button>
  );
}
