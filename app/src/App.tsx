import { PickProfileCard, ProfileOfferDialog, SetupWizard } from "./components/SetupWizard";
import { setupDismissed } from "./profile";
import { useCallback, useEffect, useMemo, useRef, useState, type SetStateAction } from "react";
import { transition } from "./transition";
import { refreshAppearance } from "./theme";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, LOCKED, message, type SecurityProfile, type AppInfo, type CategorySummary, type PostureReport, type RecentUse, type Secret, type SecretType, type Status } from "./api";
import FolderRail from "./components/FolderRail";
import FoldersView, { type FoldersFocus } from "./components/FoldersView";
import ImportPanel from "./components/ImportPanel";
import LinkPanel from "./components/LinkPanel";
import LockScreen from "./components/LockScreen";
import MoveDialog, { type MoveSubject } from "./components/MoveDialog";
import VaultUnlock from "./components/VaultUnlock";
import VaultRecovery from "./components/VaultRecovery";
import VaultLoading from "./components/VaultLoading";
import HomeView, { type View } from "./components/HomeView";
import SecretDetail from "./components/SecretDetail";
import DetailDock, { DetailSlideover, useDockable } from "./components/DetailDock";
import SecretEditor from "./components/SecretEditor";
import SettingsView from "./components/SettingsView";
import { pendingText } from "./components/SyncSection";
import AgentsView from "./components/AgentsView";
import AppsView from "./components/AppsView";
import type { LaunchRequest } from "./components/SandboxesView";
import CommandPalette, { type PaletteActions } from "./components/CommandPalette";
import type { SandboxProfile } from "./api";
import { iconRun, siteOf, unusualSite, useIconRun } from "./iconRun";
import WebsiteIconsSection from "./components/WebsiteIconsSection";
import SecurityView, { type SecurityTab } from "./components/SecurityView";
import Footer from "./components/Footer";
import TopBar from "./components/TopBar";
import MergeConflicts, { conflictPairs } from "./components/MergeConflicts";
import { PolicyBanner } from "./components/PolicyReview";
import { CliInstallCard } from "./components/CommandLineSection";
import { AlertTriangle, Images, Pause, Play, X } from "lucide-react";
import UpdateNotice from "./components/UpdateNotice";
import RekeyDialog from "./components/RekeyDialog";
import { AfterEmergencyUnlock } from "./components/EmergencyCode";
import BrowserLinkPrompt from "./components/BrowserLinkPrompt";
import BrowserConsentPrompt from "./components/BrowserConsentPrompt";
import { Modal, ToastProvider, useToast } from "./components/ui";
import { tagCounts } from "./tags";

export default function App() {
  return (
    <ToastProvider>
      <Shell />
      <UpdateNotice />
      <BrowserLinkPrompt />
      <BrowserConsentPrompt />
    </ToastProvider>
  );
}

// `folder`: where a new secret starts (the folder open on the left), so it isn't filed at the root.
type Editing = { secret: Secret | null; values: Record<string, string> | null; folder?: string } | null;

function Shell() {
  const toast = useToast();
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [secrets, setSecrets] = useState<Secret[]>([]);
  const [setupClosed, setSetupClosed] = useState(setupDismissed());
  const [types, setTypes] = useState<SecretType[]>([]);
  const [recent, setRecent] = useState<RecentUse[]>([]);
  const [todayUses, setTodayUses] = useState(0);
  const [view, setViewNow] = useState<View>("home");
  // Every change of screen fades from one to the next (see transition.ts); staying put doesn't.
  const viewRef = useRef<View>("home");
  viewRef.current = view;
  const setView = useCallback((next: SetStateAction<View>) => {
    const v = typeof next === "function" ? next(viewRef.current) : next;
    if (v === viewRef.current) return;
    transition(() => setViewNow(v));
  }, []);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  // A secret opened straight onto one of its tabs (an SSH key's Rules, from the SSH agent page).
  const [selectedTab, setSelectedTab] = useState<{ name: string; tab: "rules" } | null>(null);
  // Only for that one opening: the next secret opened, or this one again, starts on Details.
  useEffect(() => { if (selectedTab && selected !== selectedTab.name) setSelectedTab(null); }, [selected, selectedTab]);
  const [editing, setEditing] = useState<Editing>(null);
  const [categories, setCategories] = useState<CategorySummary[]>([]);
  // The Folders page: which folder it opens at (and what to start there), and the one open now.
  const [foldersFocus, setFoldersFocus] = useState<FoldersFocus | null>(null);
  const [foldersSel, setFoldersSel] = useState("");
  const [moving, setMoving] = useState<MoveSubject | null>(null);
  const [railCollapsed, setRailCollapsed] = useState(() => {
    try { return localStorage.getItem("keylo.folderRail") === "collapsed"; } catch { return false; }
  });
  const [importing, setImporting] = useState<string[] | null>(null);
  const [linking, setLinking] = useState(false);
  const [posture, setPosture] = useState<PostureReport | null>(null);
  // Which settings section to open on. The gear opens "profile"; the footer version opens "about".
  const [settingsTab, setSettingsTab] = useState<"profile" | "general" | "about" | "sync" | "headless" | "icons">("profile");
  // Bumped each time Settings is asked to open a tab, so asking again while it's open still switches.
  const [settingsAsk, setSettingsAsk] = useState(0);
  // Website icons for just these secrets (the ones an import just added), or null for all.
  const [iconScope, setIconScope] = useState<string[] | null>(null);
  // The offer after an import: the secrets it added that have a website and no icon. A banner that
  // stays until the person takes it or closes it (a toast was too easy to miss).
  const [iconOffer, setIconOffer] = useState<string[] | null>(null);
  // A run started from that banner: the banner shows its progress, then opens the review here.
  const [bannerRun, setBannerRun] = useState(false);
  const [iconReview, setIconReview] = useState(false);
  const icons = useIconRun();
  // Kept or discarded (or cleared in Settings): the banner and its review are done.
  useEffect(() => { if (icons.phase === "idle") { setBannerRun(false); setIconReview(false); } }, [icons.phase]);
  // The security profile and how you use Keylo: the footer chip, the setup wizard, and which pages show.
  const [profile, setProfile] = useState<SecurityProfile | null>(null);
  const usage = profile?.usage ?? "all";
  const openSettings = useCallback((tab: "profile" | "general" | "about" | "sync" | "headless" | "icons") => { setSettingsTab(tab); setSettingsAsk((n) => n + 1); setView("settings"); setQuery(""); setSelected(null); }, []);
  const secretsNow = useRef(secrets);
  secretsNow.current = secrets;
  const typesNow = useRef(types);
  typesNow.current = types;
  // After an import: if it added secrets with a website and no icon, offer to get their icons.
  // Only an offer; nothing is fetched unless the person clicks it and confirms on that page.
  const offerIcons = async () => {
    const before = new Set(secretsNow.current.map((s) => s.name));
    const list = await api.secrets().catch(() => [] as Secret[]);
    const fresh = list.filter((s) => !before.has(s.name) && !s.icon && !s.linked && siteOf(s, typesNow.current));
    if (fresh.length > 0) setIconOffer(fresh.map((s) => s.name));
  };
  const [securityTab, setSecurityTabNow] = useState<SecurityTab>("score");
  const setSecurityTab = useCallback((t: SecurityTab) => transition(() => setSecurityTabNow(t)), []);
  // The tab and the screen change together: one transition.
  const showSecurity = (tab: SecurityTab = "score") => { transition(() => { setSecurityTabNow(tab); setViewNow("security"); }); setQuery(""); setSelected(null); };
  // Activity, opened from another page with a search already in it (an app's name, say).
  const [activitySearch, setActivitySearch] = useState<{ q: string; nonce: number } | null>(null);
  // Agents, opened from another page on one access key's editor (Security → Score's "Limit it").
  const [agentsFocus, setAgentsFocus] = useState<{ keyId: string; nonce: number } | null>(null);
  const showActivityFor = (q: string) => { setActivitySearch({ q, nonce: Date.now() }); showSecurity("activity"); };
  const [dropping, setDropping] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [launch, setLaunch] = useState<LaunchRequest | null>(null);
  // False from unlock until the first load finishes, so a slow vault (e.g. just after a reinstall)
  // shows a splash instead of flashing an empty "no secrets" screen.
  const [loaded, setLoaded] = useState(false);
  // Settings only exists on the unlocked, loaded screen (not the lock, vault recovery or splash).
  const canOpenSettings = !!status?.unlocked && !status?.vaultLocked && !status?.vaultProblem && loaded;
  // First run on an empty vault: the wizard. Someone already using Keylo: a card on the start page.
  const shouldSetUp = !profile || profile.setUp || setupClosed || !loaded ? null : secrets.length === 0 ? "wizard" : "card";
  // Once the wizard is open it stays until it's finished: its own steps save the profile (which
  // marks it set up) and may import secrets, and neither should close it from under you.
  const [wizardOpen, setWizardOpen] = useState(false);
  useEffect(() => { if (shouldSetUp === "wizard") setWizardOpen(true); }, [shouldSetUp]);
  const setup = wizardOpen && !setupClosed ? "wizard" : shouldSetUp;
  // Just after the first load: the splash stays on top of the app for a moment, fading out.
  const [introLeaving, setIntroLeaving] = useState(false);

  /** A backend error that means the vault itself is in trouble (missing, damaged, its key gone):
   * the recovery screen instead of a toast over an empty list. True when it was one. */
  const vaultTrouble = useCallback(async (text: string) => {
    if (!/Keylo['’]s vault|vault key/i.test(text)) return false;
    const problem = await api.vaultProblem(text).catch(() => null);
    if (!problem) return false;
    setStatus((s) => (s ? { ...s, vaultProblem: problem } : s));
    return true;
  }, []);

  /** Runs a backend call; a "locked" error shows the lock screen, a broken vault the recovery
   * screen, others a toast. */
  const run = useCallback(async <T,>(call: () => Promise<T>): Promise<T | undefined> => {
    try {
      return await call();
    } catch (e) {
      const text = message(e);
      if (text === LOCKED) setStatus((s) => (s ? { ...s, unlocked: false } : s));
      else if (!(await vaultTrouble(text))) toast(text, true);
      return undefined;
    }
  }, [toast, vaultTrouble]);

  const refresh = useCallback(async () => {
    const [list, uses, cats, audit] = await Promise.all([api.secrets(), api.recent(), api.categories(), api.audit(2000)]);
    setSecrets(list);
    setRecent(uses);
    setCategories(cats);
    const today = new Date().toDateString();
    setTodayUses(audit.filter((r) => { if (r.kind === "change") return false; const t = new Date(r.time); return !isNaN(t.getTime()) && t.toDateString() === today; }).length);
  }, []);

  useEffect(() => {
    api.appInfo().then(setInfo);
    api.status().then(setStatus);
    api.types().then(setTypes).catch(() => {});
  }, []);

  // Changes made outside the window (the keylo command, an agent, another Keylo) show up when the
  // window comes back into focus, or when Keylo's files change. Quietly: no toasts if it fails.
  const [dataVersion, setDataVersion] = useState(0);
  const reloadTimer = useRef<number | undefined>(undefined);
  const reloadFromOutside = useCallback(() => {
    window.clearTimeout(reloadTimer.current);
    reloadTimer.current = window.setTimeout(async () => {
      try {
        const s = await api.status();
        setStatus(s);
        if (!s.unlocked) return;
        await refresh();
        setTypes(await api.types());
        setDataVersion((v) => v + 1);
      } catch {
        // Locked or busy: the next change or focus tries again.
      }
    }, 300);
  }, [refresh]);
  useEffect(() => {
    const focus = getCurrentWindow().onFocusChanged(({ payload: focused }) => { if (focused) reloadFromOutside(); });
    const files = listen("keylo://data-changed", reloadFromOutside);
    const synced = listen("keylo://synced", reloadFromOutside);
    return () => { focus.then((f) => f()); files.then((f) => f()); synced.then((f) => f()); };
  }, [reloadFromOutside]);

  // A sync held back by the mass-deletion guard: a banner until you review the deletions or restore
  // them (Settings → Sync).
  const [pendingDeletions, setPendingDeletions] = useState<number | null>(null);
  useEffect(() => {
    if (!status?.unlocked) { setPendingDeletions(null); return; }
    const check = () => api.syncStatus()
      .then((s) => setPendingDeletions(s?.last && !s.last.ok ? s.last.pendingDeletions ?? null : null))
      .catch(() => {});
    check();
    const synced = listen("keylo://synced", check);
    return () => { synced.then((f) => f()); };
  }, [status?.unlocked]);

  // Sync conflicts waiting to be resolved (secrets Keylo saved as "… (conflict …)"). The dialog
  // opens itself when new ones appear; a banner stays until they're all handled.
  const conflicts = useMemo(() => conflictPairs(secrets), [secrets]);
  const tagList = useMemo(() => tagCounts(secrets), [secrets]);
  // A rename or delete of a tag asked for from the folder rail's menu (the tag's page opens it).
  const [tagRequest, setTagRequest] = useState<{ action: "rename" | "delete"; nonce: number } | null>(null);
  const [mergeOpen, setMergeOpen] = useState(false);
  const autoShown = useRef(false);
  useEffect(() => {
    if (conflicts.length === 0) { autoShown.current = false; return; }
    if (!autoShown.current) { autoShown.current = true; setMergeOpen(true); }
  }, [conflicts.length]);

  // Reload on unlock, and when Settings opens (it counts secrets per type; the CLI may have added some).
  // The splash stays up until the first load settles AND a short minimum has passed — so it's a
  // consistent, calm "opening your vault" moment whether the vault loads instantly or is still
  // migrating after a reinstall. (`active` guards against a lock racing the resolve.)
  useEffect(() => {
    if (!status?.unlocked) return;
    let active = true;
    const minShow = new Promise<void>((resolve) => setTimeout(resolve, 2000));
    Promise.all([run(refresh), minShow]).then(() => {
      if (active) {
        setLoaded(true);
        setIntroLeaving(true);
        setTimeout(() => setIntroLeaving(false), 700);
      }
    });
    return () => {
      active = false;
    };
  }, [status?.unlocked, refresh, run]);
  useEffect(() => {
    if (view === "settings" && status?.unlocked) run(refresh);
  }, [view, status?.unlocked, refresh, run]);
  // The color theme is shared by your devices: one chosen elsewhere arrives with a sync.
  useEffect(() => {
    if (dataVersion > 0) refreshAppearance();
  }, [dataVersion]);
  // The footer's security badge: (re)load the posture when unlocked and whenever Keylo's data changes.
  useEffect(() => {
    if (status?.unlocked) {
      api.securityPosture().then(setPosture).catch(() => {});
      api.securityProfile().then(setProfile).catch(() => {});
    } else setPosture(null);
  }, [status?.unlocked, dataVersion]);
  // Pages the usage choice leaves out aren't shown; leave one if it's open.
  useEffect(() => {
    if (usage !== "all" && (view === "agents" || view === "apps")) setView("home");
  }, [usage, view]);
  // Locking leaves Settings; unlocking starts back at the secrets (and shows the splash again).
  useEffect(() => {
    if (status && !status.unlocked) {
      setView((v) => (v === "settings" ? "home" : v));
      setLoaded(false);
    }
  }, [status]);

  // Ctrl+K (⌘K) opens the command palette.
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const mac = /mac/i.test(navigator.platform || navigator.userAgent);
      const ctrl = mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
      if (ctrl && e.key.toLowerCase() === "k") { e.preventDefault(); setPaletteOpen((o) => !o); }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  // ⌘, (Ctrl+, on Windows and Linux) opens Settings, as on a Mac. It leaves Settings open when it
  // already is, and does nothing while the vault is locked, recovering or still loading, or while a
  // dialog or drawer is open (the editor, the new vault key), so nothing open loses its work.
  const overlayOpen = () => !!document.querySelector(".drawer-backdrop, .modal-backdrop");
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key !== "," || e.shiftKey || e.altKey || e.repeat) return;
      const mac = /mac/i.test(navigator.platform || navigator.userAgent);
      const ctrl = mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
      if (!ctrl || !canOpenSettings) return;
      e.preventDefault();
      if (view === "settings" || overlayOpen()) return;
      setPaletteOpen(false);
      openSettings("profile");
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [canOpenSettings, view, openSettings]);

  // The macOS menu's Settings… item (⌘,) asks for the same screen.
  useEffect(() => {
    const stop = listen("keylo://open-settings", () => {
      if (!canOpenSettings || view === "settings" || overlayOpen()) return;
      setPaletteOpen(false);
      openSettings("profile");
    });
    return () => { stop.then((f) => f()); };
  }, [canOpenSettings, view, openSettings]);

  // F5 or Ctrl+R (⌘R) refreshes whatever is on screen: the list, the open page and the lock state.
  // Keylo picks up outside changes by itself (focus, file changes, sync); this is for when you want
  // it now. It replaces the web view's own reload, which would restart the app's screens.
  const refreshNow = useCallback(async () => {
    try {
      const s = await api.status();
      setStatus(s);
      if (!s.unlocked) return;
      await refresh();
      setTypes(await api.types());
      setDataVersion((v) => v + 1);
      toast("Refreshed.");
    } catch (e) {
      const text = message(e);
      if (!(await vaultTrouble(text))) toast(text, true);
    }
  }, [refresh, toast, vaultTrouble]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const mac = /mac/i.test(navigator.platform || navigator.userAgent);
      const ctrl = mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
      if (e.key === "F5" || (ctrl && e.key.toLowerCase() === "r")) {
        e.preventDefault();
        refreshNow();
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [refreshNow]);

  // Esc clears the selection (back to "Select a secret"), unless something else wants it.
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const typing = e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement || e.target instanceof HTMLSelectElement;
      if (typing || document.querySelector(".drawer-backdrop, .modal-backdrop, .settings-backdrop")) return;
      setSelected(null);
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  // The screen locked: Keylo locked with it.
  useEffect(() => {
    const stop = listen("keylo://locked", () => {
      setSecrets([]);
      setSelected(null);
      setEditing(null);
      api.status().then(setStatus);
    });
    return () => { stop.then((f) => f()); };
  }, []);

  // Files dropped on the window, or given with `keylow --import`, open Import with them (once
  // unlocked; an open panel adds them).
  const unlocked = !!status?.unlocked;
  const addImports = useCallback((paths: string[]) => {
    if (paths.length) setImporting((current) => [...(current ?? []), ...paths.filter((x) => !current?.includes(x))]);
  }, []);
  useEffect(() => {
    if (!unlocked) return;
    api.takeStartupImport().then(addImports).catch(() => {});
    const stopArgs = listen<string[]>("keylo://import", (e) => addImports(e.payload));
    const stop = getCurrentWebview().onDragDropEvent((e) => {
      const p = e.payload;
      if (p.type === "enter") setDropping(true);
      else if (p.type === "leave") setDropping(false);
      else if (p.type === "drop") {
        setDropping(false);
        addImports(p.paths);
      }
    });
    return () => { stop.then((f) => f()); stopArgs.then((f) => f()); };
  }, [unlocked, addImports]);

  // Activity keeps the session alive; the session ending (or a lock from the CLI) shows the lock screen.
  const lastTouch = useRef(0);
  useEffect(() => {
    const onActivity = () => {
      if (Date.now() - lastTouch.current > 30_000) {
        lastTouch.current = Date.now();
        api.touch().catch(() => {});
      }
    };
    window.addEventListener("keydown", onActivity);
    window.addEventListener("pointerdown", onActivity);
    const poll = setInterval(() => api.status().then(setStatus).catch(() => {}), 20_000);
    return () => {
      window.removeEventListener("keydown", onActivity);
      window.removeEventListener("pointerdown", onActivity);
      clearInterval(poll);
    };
  }, []);

  const typeOf = useMemo(() => {
    const map = new Map(types.map((t) => [t.id, t]));
    return (s: Secret) => (s.type ? map.get(s.type) : undefined);
  }, [types]);

  const categoryOf = useMemo(() => {
    const map = new Map(categories.map((c) => [c.name.toLowerCase(), c]));
    return (s: Secret) => (s.category ? map.get(s.category.toLowerCase()) : undefined);
  }, [categories]);

  const current = secrets.find((s) => s.name === selected) ?? null;
  // A wide window shows a secret beside the Secrets list (DetailDock) instead of over it.
  const dockable = useDockable();
  const closeDetail = useCallback(() => setSelected(null), []);

  // Immediate pin/unpin: flip local state now, persist in the background, roll back if it fails.
  const togglePin = (name: string, pinned: boolean) => {
    setSecrets((prev) => prev.map((s) => (s.name === name ? { ...s, pinned } : s)));
    api.setPinned(name, pinned).catch(() =>
      setSecrets((prev) => prev.map((s) => (s.name === name ? { ...s, pinned: !pinned } : s))));
  };
  const toggleFolderPin = (path: string, pinned: boolean) => {
    const eq = (c: CategorySummary) => c.name.toLowerCase() === path.toLowerCase();
    setCategories((prev) => prev.map((c) => (eq(c) ? { ...c, pinned } : c)));
    api.setCategoryPinned(path, pinned)
      .then(setCategories)
      .catch(() => setCategories((prev) => prev.map((c) => (eq(c) ? { ...c, pinned: !pinned } : c))));
  };

  // The panic button's last step: replacing the vault key when you lock (see RekeyDialog).
  const [rekey, setRekey] = useState<null | "lock" | "required">(null);
  const unlockedNow = !!status?.unlocked && !status?.vaultLocked;
  useEffect(() => {
    // Unlocked with the key still to replace: Keylo locked some other way first, so it's due now.
    if (unlockedNow) api.panicStatus().then((p) => p.rekeyPending && setRekey("required")).catch(() => {});
  }, [unlockedNow]);

  if (!info || !status) return <div className="splash" />;
  if (status.vaultProblem) {
    return <VaultRecovery info={info} reason={status.vaultProblem} onDone={async () => setStatus(await api.status())} />;
  }
  if (status.vaultLocked) {
    return <VaultUnlock info={info} onUnlocked={async () => setStatus(await api.status())} />;
  }
  if (!status.unlocked) {
    return (
      <LockScreen
        info={info}
        onUnlock={async () => {
          await api.unlock();
          setStatus(await api.status());
        }}
      />
    );
  }
  // The splash keeps its place (second child) in both returns, so React keeps it mounted and its
  // animations carry on while it fades out over the app.
  if (!loaded) {
    return <>{null}<VaultLoading info={info} /></>;
  }

  const lock = async () => {
    const panic = await api.panicStatus().catch(() => null);
    if (panic?.rekeyPending) {
      setRekey("lock");
      return;
    }
    await api.lock();
    setSecrets([]);
    setSelected(null);
    setStatus(await api.status());
  };

  const openFolders = (path: string, action?: "new" | "rename" | "rules") => {
    setFoldersFocus({ path, action, nonce: Date.now() });
    setView("folders");
    setQuery("");
    setSelected(null);
  };
  const isSecretsView = view === "home" || view === "all" || view.startsWith("cat:") || view.startsWith("type:") || view.startsWith("tag:");
  // On the Secrets page of a wide window, a secret shows beside the list; elsewhere, over it.
  const docked = dockable && isSecretsView;
  const detail = current && (
    <SecretDetail
      key={current.name}
      secret={current}
      type={typeOf(current)}
      category={categoryOf(current)}
      info={info}
      run={run}
      autoRefreshCodes={status.mode !== "always"}
      usage={usage}
      onEdit={(values) => setEditing({ secret: current, values })}
      onMove={() => setMoving({ kind: "secrets", names: [current.name] })}
      allTags={tagList.map((t) => t.tag)}
      onOpenTag={(tag) => openTag(tag)}
      initialTab={selectedTab?.name === current.name ? selectedTab.tab : undefined}
      onOpenKey={usage === "all" ? (keyId) => { setAgentsFocus({ keyId, nonce: Date.now() }); go("agents"); } : undefined}
      onActivityFor={showActivityFor}
      onChanged={async (name) => {
        await run(refresh);
        setSelected(name === undefined ? current.name : name);
      }}
    />
  );
  const railFolder = view.startsWith("cat:") ? view.slice(4) : null;
  const railTag = view.startsWith("tag:") ? view.slice(4) : null;
  const openTag = (tag: string, action?: "rename" | "delete") => {
    setView(`tag:${tag}`);
    setQuery("");
    setSelected(null);
    setTagRequest(action ? { action, nonce: Date.now() } : null);
  };
  // New adds to the folder you're in: the one picked on the Secrets page, or the one open on Folders.
  const newSecret = () => setEditing({ secret: null, values: null, folder: (view === "folders" ? foldersSel || null : railFolder) ?? undefined });
  const selectFolder = (path: string | null) => {
    setView(path ? `cat:${path}` : "all");
    setQuery("");
    setSelected(null);
  };
  const toggleRail = () => setRailCollapsed((c) => {
    const next = !c;
    try { localStorage.setItem("keylo.folderRail", next ? "collapsed" : "open"); } catch { /* ignore */ }
    return next;
  });
  const go = (v: string) => { setView(v); setQuery(""); setSelected(null); };
  const paletteActions: PaletteActions = {
    newSandbox: (names) => {
      go("agents");
      const initial: Partial<SandboxProfile> | null = names?.length ? { secrets: names } : null;
      setLaunch({ nonce: Date.now(), initial });
    },
    showAgents: () => go("agents"),
    showApps: () => go("apps"),
    newSecret,
    openSecret: (name) => { if (!isSecretsView) setView("all"); setSelected(name); },
    lock,
    activity: () => showSecurity("activity"),
    security: () => showSecurity(),
    settings: () => openSettings("profile"),
    allow: async (name, host) => {
      const s = secrets.find((x) => x.name === name);
      if (!s) return;
      const next = s.egress.some((r) => r.toLowerCase() === host.toLowerCase()) ? s.egress : [...s.egress, host];
      const saved = await run(() => api.setEgress(name, next));
      if (saved) { await run(refresh); toast(`'${name}' may now be sent to ${next.join(", ")}.`); }
    },
  };
  const lockTitle = status.mode !== "never" && status.sessionExpires
    ? `Unlocked until ${new Date(status.sessionExpires).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
    : "Lock";

  return (
    <>
    <div className="shell">
      <TopBar
        usage={usage}
        onHome={() => { setView("home"); setQuery(""); setSelected(null); }}
        homeActive={isSecretsView}
        onFolders={() => openFolders(view === "folders" ? foldersSel : railFolder ?? "")}
        foldersActive={view === "folders"}
        onNew={newSecret}
        onImport={async (folder) => {
          const picked = await run(() => api.pickImport(folder));
          if (picked?.length) addImports(picked);
        }}
        onLink={() => setLinking(true)}
        onSettings={() => { if (view === "settings") { setView("home"); } else { openSettings("profile"); } setQuery(""); setSelected(null); }}
        onSandboxes={() => { setView("agents"); setQuery(""); setSelected(null); }}
        sandboxesActive={view === "agents"}
        onApps={() => go("apps")}
        appsActive={view === "apps"}
        onPalette={() => setPaletteOpen(true)}
        onSecurity={() => showSecurity()}
        securityActive={view === "security" || view === "activity"}
        onLock={lock}
        settingsActive={view === "settings"}
        lockTitle={lockTitle}
        onSynced={() => run(refresh)}
      />
      <PolicyBanner run={run} onOpenSecret={paletteActions.openSecret} />
      {view === "home" && info && <CliInstallCard run={run} platform={info.platform} />}
      {info && <AfterEmergencyUnlock unlocked={unlockedNow} verifierName={info.verifierName} run={run} />}
      {rekey && (
        <RekeyDialog required={rekey === "required"} onCancel={() => setRekey(null)}
          onDone={async (helloRemoved, emergencyCodeRemoved) => {
            setRekey(null);
            setSecrets([]);
            setSelected(null);
            if (helloRemoved) toast(`New vault key in place. Set up ${info.verifierName} unlock again in Settings.`);
            if (emergencyCodeRemoved) toast("Your emergency code no longer works. Make a new one in Settings → Passphrase & unlock.");
            setStatus(await api.status());
          }} />
      )}
      {pendingDeletions !== null && view !== "settings" && (
        <button className="conflict-banner" onClick={() => openSettings("sync")}>
          <AlertTriangle size={16} />
          {pendingText(pendingDeletions)}
          <span className="conflict-banner-cta">Review</span>
        </button>
      )}
      {bannerRun && icons.phase !== "idle" && status.unlocked && !(view === "settings" && settingsTab === "icons") && (() => {
        const through = icons.items.filter((i) => i.status === "done" || i.status === "failed").length;
        const got = icons.items.filter((i) => i.status === "done").length;
        return (
          <div className="offer-banner" role="status">
            <span className="offer-banner-icon" aria-hidden><Images size={16} /></span>
            {icons.phase === "review" ? <>
              <span className="offer-banner-text">
                <strong>{got === 0 ? "No website icons found." : `${got} website ${got === 1 ? "icon is" : "icons are"} ready.`}</strong>{" "}
                {got > 0 ? "Look them over; none is kept until you say so." : "These sites didn't have one Keylo could use."}
              </span>
              {got > 0
                ? <button className="button primary small" onClick={() => setIconReview(true)}>Review icons</button>
                : <button className="button small" onClick={() => { iconRun.clear(); setBannerRun(false); }}>OK</button>}
            </> : <>
              <span className="offer-banner-text">
                <strong>{icons.phase === "paused" ? "Paused" : "Getting website icons…"}</strong> {through} of {icons.items.length}
                <span className="offer-banner-bar" aria-hidden><span style={{ width: `${(through / Math.max(1, icons.items.length)) * 100}%` }} /></span>
              </span>
              {icons.phase === "running"
                ? <button className="button small" onClick={iconRun.pause}><Pause size={13} /> Pause</button>
                : <button className="button small" onClick={iconRun.resume}><Play size={13} /> Resume</button>}
              <button className="button small" onClick={iconRun.stop}>Stop</button>
            </>}
          </div>
        );
      })()}
      {iconReview && icons.phase === "review" && (
        <Modal icon={Images} title="Website icons" wide onClose={() => setIconReview(false)}>
          <WebsiteIconsSection bare secrets={secrets} types={types} run={run} onDataChanged={() => run(refresh)} />
        </Modal>
      )}
      {iconOffer && status.unlocked && !(view === "settings" && settingsTab === "icons") && (
        <div className="offer-banner" role="status">
          <span className="offer-banner-icon" aria-hidden><Images size={16} /></span>
          <span className="offer-banner-text">
            <strong>{iconOffer.length === 1 ? "1 new login has" : `${iconOffer.length} new logins have`} a website.</strong>{" "}
            Keylo can get each site's icon, so they're easier to spot. You'll see them before any is kept.
          </span>
          <button className="button primary small" disabled={icons.phase !== "idle"} onClick={() => {
            // Start right away: the click is the go-ahead. Unusual addresses are left out (Settings ›
            // Website icons can include them), and nothing is kept until the review.
            const scope = new Set(iconOffer);
            const list = secrets.flatMap((s) => {
              const site = scope.has(s.name) && !s.icon && !s.linked ? siteOf(s, types) : null;
              return site && !unusualSite(site.raw) ? [{ name: s.name, host: site.host }] : [];
            });
            setIconOffer(null);
            if (list.length) { setBannerRun(true); iconRun.start(list); }
          }}>
            Get website icons
          </button>
          <button className="icon-button" aria-label="Not now" title="Not now" onClick={() => setIconOffer(null)}><X size={16} /></button>
        </div>
      )}
      {conflicts.length > 0 && !mergeOpen && (
        <button className="conflict-banner" onClick={() => setMergeOpen(true)}>
          <AlertTriangle size={16} />
          {conflicts.length === 1
            ? `A synced secret has a conflict to resolve`
            : `${conflicts.length} synced secrets have conflicts to resolve`}
          <span className="conflict-banner-cta">Resolve</span>
        </button>
      )}
      <div className={`main${isSecretsView ? " with-rail" : ""}${railCollapsed ? " rail-collapsed" : ""}`}>
        {isSecretsView && (
          <FolderRail
            categories={categories}
            totalSecrets={secrets.length}
            selected={railFolder}
            allActive={view === "all"}
            onSelect={selectFolder}
            onManage={openFolders}
            onTogglePin={toggleFolderPin}
            collapsed={railCollapsed}
            onToggleCollapse={toggleRail}
            onDropSecrets={(names, folder) => setMoving({ kind: "secrets", names, target: folder })}
            tags={tagList}
            selectedTag={railTag}
            onSelectTag={openTag}
          />
        )}
        {isSecretsView ? (
          <HomeView
            view={view}
            query={query}
            onQuery={setQuery}
            secrets={secrets}
            categories={categories}
            recent={recent}
            typeOf={typeOf}
            categoryOf={categoryOf}
            selected={selected}
            onSelectSecret={setSelected}
            onOpenFolder={(path) => { setView(`cat:${path}`); setQuery(""); setSelected(null); }}
            onClearFolder={() => { setView("all"); setQuery(""); }}
            onTogglePin={togglePin}
            onToggleFolderPin={toggleFolderPin}
            onNew={newSecret}
            run={run}
            onCategoriesChanged={setCategories}
            onMoveSecrets={(names) => setMoving({ kind: "secrets", names })}
            onSecretsDeleted={async (names) => { if (selected && names.includes(selected)) setSelected(null); await run(refresh); }}
            onManageFolder={(path) => openFolders(path)}
            onFolderRules={(path) => openFolders(path, "rules")}
            onImport={async (folder) => { const picked = await run(() => api.pickImport(folder)); if (picked?.length) addImports(picked); }}
            onOpenTag={(tag) => openTag(tag)}
            onTagsChanged={async () => { await run(refresh); }}
            tagRequest={tagRequest}
          />
        ) : view === "folders" ? (
          <FoldersView
            info={info}
            categories={categories}
            secrets={secrets}
            recent={recent}
            typeOf={typeOf}
            categoryOf={categoryOf}
            run={run}
            focus={foldersFocus}
            refresh={refresh}
            onCategoriesChanged={setCategories}
            onOpenSecret={setSelected}
            onNewSecret={(folder) => setEditing({ secret: null, values: null, folder })}
            onSelected={setFoldersSel}
          />
        ) : view === "agents" ? (
          <AgentsView info={info} secrets={secrets} types={types} categories={categories} categoryOf={categoryOf} run={run} version={dataVersion} launch={launch} onApps={() => go("apps")} onLock={lock} focus={agentsFocus} />
        ) : view === "apps" ? (
          <AppsView info={info} secrets={secrets} types={types} categories={categories} run={run} version={dataVersion} onOpenActivity={showActivityFor} />
        ) : view === "security" || view === "activity" ? (
          <SecurityView run={run} version={dataVersion} tab={view === "activity" ? "activity" : securityTab} activitySearch={activitySearch}
            secrets={secrets} status={status} onLock={lock} onSettings={openSettings} onActivityFor={showActivityFor}
            onEditKey={(keyId) => { setAgentsFocus({ keyId, nonce: Date.now() }); go("agents"); }}
            onTab={(t) => { setSecurityTab(t); setView("security"); }} onOpenSecret={setSelected} />
        ) : view === "settings" ? (
          <SettingsView
            info={info}
            secrets={secrets}
            types={types}
            onTypes={setTypes}
            categories={categories}
            run={run}
            onSettingsSaved={async () => { setStatus(await api.status()); api.securityProfile().then(setProfile).catch(() => {}); api.securityPosture().then(setPosture).catch(() => {}); }}
            onDataChanged={() => { run(refresh); api.types().then(setTypes).catch(() => {}); }}
            onImported={() => { void offerIcons(); run(refresh); }}
            iconScope={iconScope}
            onClearIconScope={() => setIconScope(null)}
            tabAsk={settingsAsk}
            onClose={() => setView("home")}
            onOpenAgents={() => setView("agents")}
            onOpenRules={(name) => { setSelectedTab({ name, tab: "rules" }); setSelected(name); }}
            version={dataVersion}
            initialTab={settingsTab}
          />
        ) : null}
        {docked && current && !editing && <DetailDock name={current.name} onClose={closeDetail}>{detail}</DetailDock>}
      </div>

      {current && !editing && !docked && (
        <div className="detail-overlay" onMouseDown={(e) => e.target === e.currentTarget && setSelected(null)}>
          <DetailSlideover name={current.name} onClose={closeDetail}>{detail}</DetailSlideover>
        </div>
      )}
      {!setup && profile?.offer && status.unlocked && (
        <ProfileOfferDialog profile={profile} verifierName={info.verifierName} run={run}
          onDone={(p) => { setProfile(p); api.securityPosture().then(setPosture).catch(() => {}); }} />
      )}
      {setup === "card" && profile && (
        <PickProfileCard profile={profile} verifierName={info.verifierName} run={run}
          onDone={(p) => { setSetupClosed(true); if (p) { setProfile(p); api.securityPosture().then(setPosture).catch(() => {}); } }} />
      )}
      {setup === "wizard" && profile && (
        <SetupWizard profile={profile} verifierName={info.verifierName} platform={info.platform} run={run}
          onDone={(p) => { setSetupClosed(true); if (p) { setProfile(p); api.securityPosture().then(setPosture).catch(() => {}); } }}
          onImport={async () => { const picked = await run(() => api.pickImport(false)); if (picked?.length) addImports(picked); }} />
      )}
      <Footer info={info} posture={posture} profile={profile}
        onOpenProfile={() => openSettings("profile")}
        onProfileLevel={async (level) => {
          const p = await run(() => api.setSecurityProfile(level, null));
          if (p) { setProfile(p); setStatus(await api.status()); api.securityPosture().then(setPosture).catch(() => {}); }
        }}
        secretCount={secrets.length} folderCount={categories.length} todayUses={todayUses}
        onSecrets={() => { setView("home"); setQuery(""); setSelected(null); }}
        onFolders={() => openFolders(view === "folders" ? foldersSel : railFolder ?? "")}
        onActivity={() => showSecurity("activity")}
        onOpenSecurity={() => showSecurity()} onOpenAbout={() => openSettings("about")} onOpenSync={() => openSettings("sync")} />
      {editing && (
        <SecretEditor
          secret={editing.secret}
          values={editing.values}
          folder={editing.folder}
          types={types}
          categories={categories}
          categoryOf={categoryOf}
          run={run}
          onClose={() => setEditing(null)}
          onSaved={async (saved) => {
            setEditing(null);
            await run(refresh);
            setSelected(saved.name);
            toast(editing.secret ? `Saved '${saved.name}'.` : `Added '${saved.name}'.`);
          }}
        />
      )}
      {importing && (
        <ImportPanel
          initialPaths={importing}
          types={types}
          categories={categories}
          run={run}
          onClose={() => setImporting(null)}
          // After an import, show what came in: the folder it went into, else All secrets.
          onImported={(n, folder) => { if (n > 0) void offerIcons(); run(refresh); if (n > 0) go(folder ? `cat:${folder}` : "all"); }}
        />
      )}
      {linking && (
        <LinkPanel
          categories={categories}
          run={run}
          onClose={() => setLinking(false)}
          onLinked={async (name) => {
            await run(refresh);
            if (isSecretsView) setSelected(name);
            else { setView("all"); setSelected(name); }
          }}
        />
      )}
      {mergeOpen && conflicts.length > 0 && (
        <MergeConflicts
          secrets={secrets}
          typeOf={typeOf}
          run={run}
          onResolved={() => run(refresh).then(() => {})}
          onClose={() => setMergeOpen(false)}
        />
      )}
      {moving && (
        <MoveDialog
          subject={moving}
          categories={categories}
          run={run}
          onClose={() => setMoving(null)}
          onMoved={async (moved) => {
            setMoving(null);
            await run(refresh);
            // The open secret moved: keep it open at its new path.
            const now = moved.find(([from]) => from === selected);
            if (now) setSelected(now[1]);
          }}
        />
      )}
      {paletteOpen && <CommandPalette secrets={secrets} actions={paletteActions} verifier={info.verifierName} onClose={() => setPaletteOpen(false)} />}
      {dropping && <div className="drop-overlay"><div>Drop files or folders to import them</div></div>}
    </div>
    {introLeaving && <VaultLoading info={info} leaving />}
    </>
  );
}

export type Run = <T>(call: () => Promise<T>) => Promise<T | undefined>;
