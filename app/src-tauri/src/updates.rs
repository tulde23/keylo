//! The app's side of updates (see keylo_core::updates): check latest.json, and on Install download
//! and verify the update, install it and restart.
//! - Windows: the release zip; keylow.exe and keylo.exe are swapped in place (as `keylo update` does).
//! - macOS: Tauri's updater replaces Keylo.app (it checks the same signature).
//! - Linux: no in-place updates; the notice links to the release.

use keylo_core::updates;
use serde::Serialize;
use tauri::AppHandle;

use crate::commands::{err, Res};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    current: String,
    latest: String,
    notes: Option<String>,
    available: bool,
    /// Whether Install can update this copy in place; otherwise `reason` says why not and the
    /// release page is offered instead.
    can_install: bool,
    reason: Option<String>,
}

fn blocker() -> Option<String> {
    match updates::program_dir() {
        Ok(dir) => updates::install_blocker(&dir),
        Err(e) => Some(e.to_string()),
    }
}

#[tauri::command]
pub async fn check_update(automatic: Option<bool>) -> Res<UpdateInfo> {
    let manifest = tauri::async_runtime::spawn_blocking(updates::check).await.map_err(|e| e.to_string())?.map_err(err)?;
    // Only the automatic check, once a day at most, in the background: counts the app as in use on
    // keylo.dev/stats. Turning the automatic check off turns this off; Check now never sends it.
    if automatic == Some(true) {
        tauri::async_runtime::spawn_blocking(updates::checkin);
    }
    let reason = blocker();
    Ok(UpdateInfo {
        current: updates::CURRENT.to_string(),
        latest: manifest.latest().to_string(),
        notes: manifest.notes.clone().filter(|n| !n.trim().is_empty()),
        available: manifest.is_newer(),
        can_install: reason.is_none(),
        reason,
    })
}

/// Downloads and verifies the update, installs it, and restarts Keylo.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Res<()> {
    if let Some(reason) = blocker() {
        return Err(reason);
    }

    #[cfg(windows)]
    tauri::async_runtime::spawn_blocking(|| -> keylo_core::Result<()> {
        let manifest = updates::check()?;
        if !manifest.is_newer() {
            return Err(keylo_core::Error::msg("Keylo is up to date."));
        }
        let download = manifest.download().ok_or_else(|| keylo_core::Error::msg("The release has no Windows update."))?;
        let zip = updates::download_verified(download)?;
        updates::swap_in_place(&zip, &updates::program_dir()?)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(err)?;

    #[cfg(not(windows))]
    {
        use tauri_plugin_updater::UpdaterExt;
        let fail = |e: tauri_plugin_updater::Error| {
            keylo_core::diag::warn("update", format!("couldn't update: {e}"));
            format!("Couldn't update: {e}")
        };
        let update = app.updater().map_err(fail)?.check().await.map_err(fail)?.ok_or("Keylo is up to date.")?;
        update.download_and_install(|_, _| {}, || {}).await.map_err(fail)?;
    }

    app.restart();
}

#[tauri::command]
pub async fn open_releases() -> Res<()> {
    open_with_shell(updates::RELEASES_PAGE)
}

/// Keylo's docs on keylo.dev, from Settings → Help or a page's ⓘ help. Always on keylo.dev: `page`
/// is a docs path such as `launch-apps` or `security/unlocking` (lowercase letters, digits, '-' and
/// '/'), so the window can't open any other site.
#[tauri::command]
pub async fn open_docs(page: Option<String>) -> Res<()> {
    open_with_shell(&docs_url(page.as_deref()))
}

fn docs_url(page: Option<&str>) -> String {
    let ok = |p: &str| {
        !p.is_empty()
            && p.len() <= 64
            && !p.starts_with('/')
            && !p.contains("//")
            && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '/')
    };
    match page {
        Some(p) if ok(p) => format!("https://keylo.dev/docs/{}/", p.trim_end_matches('/')),
        _ => "https://keylo.dev/docs/".into(),
    }
}

/// Settings → About → Send feedback: a GitHub issue for a problem, a discussion for an idea or a
/// question, or an email to support. Only these four; each says which Keylo and which system, never
/// anything from the vault.
#[tauri::command]
pub async fn open_feedback(kind: String) -> Res<()> {
    open_with_shell(&feedback_url(&kind).ok_or("not a kind of feedback")?)
}

fn feedback_url(kind: &str) -> Option<String> {
    use keylo_core::feedback;
    let platform = keylo_core::feedback::system();
    let version = keylo_core::build_version!();
    let source = feedback::Source { app: "Desktop app", version: &version, platform: &platform };
    match kind {
        "bug" => Some(feedback::bug_url(source)),
        "idea" => Some(feedback::idea_url()),
        "question" => Some(feedback::question_url()),
        "email" => Some(feedback::email_url(source)),
        _ => None,
    }
}

/// One of keylo.dev's legal pages, from Settings → About: only `terms`, `privacy` or `license`.
#[tauri::command]
pub async fn open_legal(page: String) -> Res<()> {
    open_with_shell(legal_url(&page).ok_or("not a legal page")?)
}

fn legal_url(page: &str) -> Option<&'static str> {
    match page {
        "terms" => Some("https://keylo.dev/terms/"),
        "privacy" => Some("https://keylo.dev/privacy/"),
        "license" => Some("https://keylo.dev/license/"),
        _ => None,
    }
}

#[cfg(test)]
mod docs_tests {
    use super::{docs_url, legal_url};

    #[test]
    fn feedback_is_a_fixed_list() {
        assert!(super::feedback_url("bug").unwrap().starts_with("https://github.com/tulde23/keylo/issues/new?template=bug.yml&version="));
        assert!(super::feedback_url("email").unwrap().starts_with("mailto:support@keylo.dev?"));
        assert!(super::feedback_url("idea").is_some() && super::feedback_url("question").is_some());
        assert_eq!(super::feedback_url("https://example.com"), None);
    }

    #[test]
    fn legal_pages_are_a_fixed_list() {
        assert_eq!(legal_url("terms"), Some("https://keylo.dev/terms/"));
        assert_eq!(legal_url("privacy"), Some("https://keylo.dev/privacy/"));
        assert_eq!(legal_url("license"), Some("https://keylo.dev/license/"));
        for bad in ["", "docs", "https://evil.com", "terms/../x"] {
            assert_eq!(legal_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn docs_pages_stay_on_keylo_dev() {
        assert_eq!(docs_url(None), "https://keylo.dev/docs/");
        assert_eq!(docs_url(Some("launch-apps")), "https://keylo.dev/docs/launch-apps/");
        assert_eq!(docs_url(Some("security/unlocking")), "https://keylo.dev/docs/security/unlocking/");
        for bad in ["", "/evil", "//evil.com", "a/../b", "https://evil.com", "A", "x?y=1", "x#y", "x y"] {
            assert_eq!(docs_url(Some(bad)), "https://keylo.dev/docs/", "{bad}");
        }
    }
}

/// Opens a web address or a folder with the system's default handler.
pub fn open_with_shell(target: &str) -> Res<()> {
    #[cfg(windows)]
    let mut command = {
        // Explorer opens folders; url.dll hands a web address to the default browser.
        // A web address or an email ("mailto:") goes to its default app; anything else is a folder.
        let link = target.contains("://") || target.starts_with("mailto:");
        let mut c = std::process::Command::new(if link { "rundll32" } else { "explorer" });
        if link {
            c.args(["url.dll,FileProtocolHandler", target]);
        } else {
            c.arg(target);
        }
        c
    };
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut c = std::process::Command::new("open");
        c.arg(target);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(target);
        c
    };
    command.spawn().map(|_| ()).map_err(|e| format!("Couldn't open {target}: {e}"))
}

/// Deletes programs an earlier Windows update set aside (in the background; ones still running stay).
pub fn remove_old_programs() {
    if cfg!(windows) {
        std::thread::spawn(|| {
            if let Ok(dir) = updates::program_dir() {
                updates::remove_old_programs(&dir);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    /// The updater plugin (macOS) and keylo_core (Windows, `keylo update`) must trust the same key.
    #[test]
    fn tauri_conf_has_keylos_update_key() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["plugins"]["updater"]["pubkey"].as_str(), Some(keylo_core::updates::PUBLIC_KEY));
        assert_eq!(conf["plugins"]["updater"]["endpoints"][0].as_str(), Some(keylo_core::updates::LATEST_JSON));
    }
}
