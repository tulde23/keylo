//! Keylo's desktop app (Tauri + React). Started with `--approve <request>` by `keylo mcp`, it
//! shows only an approval window and exits with the answer (10 denied, 11 once, 12 always).
//! `keylow --import PATH...` opens the Import panel with those files and folders.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apps;
mod browser;
mod cli_install;
mod commands;
mod desktop_runs;
mod diag;
mod doctor;
mod email_alias;
mod emergency;
mod files;
mod headless;
mod mfa;
mod panic;
mod policy;
mod processes;
mod recovery;
mod sandboxes;
mod security;
mod ssh_agent;
mod sync;
mod transfer;
mod updates;
mod vaults;

use std::sync::Mutex;

use keylo_core::approval::{self, ApprovalRequest};
use keylo_core::config::KeyloConfig;
use keylo_core::gate::AccessGate;
use tauri::{Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

pub struct AppState {
    pub gate: Mutex<AccessGate>,
    pub approval: Option<ApprovalRequest>,
    /// Paths from `--import` waiting for the UI to pick them up.
    pub startup_import: Mutex<Vec<String>>,
    /// A decrypted backup between previewing and restoring it.
    pub pending_restore: Mutex<Option<keylo_core::backup::BackupContents>>,
    /// The headless vault passphrase, held in memory after a manual publish so kept-in-sync secrets
    /// can be re-published automatically for the rest of this unlocked session. Dropped on lock and
    /// on quit; never persisted. See headless.rs.
    pub headless_pass: Mutex<Option<zeroize::Zeroizing<String>>>,
}

fn main() {
    keylo_core::diag::init("app");
    keylo_core::diag::install_panic_hook();
    // Who the audit log says made this process's changes (a sync names its devices itself).
    keylo_core::changes::set_actor("you (app)");
    // Opened from the Dock, Finder or a desktop menu, the app's PATH lacks Homebrew's and npm's
    // folders: vault CLIs (`bw`, `op`, `aws`…) are looked up on the login shell's PATH too.
    keylo_core::links::process::set_login_path(sandboxes::login_path);
    keylo_platform::install();
    // Before the updater plugin's first request: it installs ring (no post-quantum key exchange)
    // as rustls' default when none is set, and Keylo wants aws-lc-rs's hybrid X25519MLKEM768.
    keylo_core::net::install_default_provider();

    let args: Vec<String> = std::env::args().collect();
    let approval = args
        .iter()
        .position(|a| a == approval::ARGUMENT)
        .and_then(|i| args.get(i + 1))
        .and_then(|encoded| ApprovalRequest::decode(encoded));
    if args.iter().any(|a| a == approval::ARGUMENT) && approval.is_none() {
        std::process::exit(approval::DENIED);
    }

    let config = KeyloConfig::load().unwrap_or_default();
    let approving = approval.is_some();
    let state = AppState { gate: Mutex::new(AccessGate::new(&config)), approval, startup_import: Mutex::new(import_args(&args)), pending_restore: Mutex::new(None), headless_pass: Mutex::new(None) };

    let mut builder = tauri::Builder::default();
    if !approving {
        // Opening Keylo again shows the window that's already open. (Approval windows are separate:
        // several agents can ask at once.)
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            // `keylow --import ...` while Keylo is open: hand the paths (relative to that shell) over.
            let paths: Vec<String> = import_args(&args)
                .into_iter()
                .map(|p| std::path::Path::new(&cwd).join(p).display().to_string())
                .collect();
            if !paths.is_empty() {
                let _ = app.emit("keylo://import", paths);
            }
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }));
    }
    // macOS's standard ⌘, for Settings: add the item to Tauri's default menu, after About. The rest
    // of the menu (Quit, Edit, Window, Services) is kept as Tauri made it.
    #[cfg(target_os = "macos")]
    if !approving {
        use tauri::menu::{Menu, MenuItem, MenuItemKind};
        builder = builder
            .menu(|app| {
                let menu = Menu::default(app)?;
                if let Some(MenuItemKind::Submenu(app_menu)) = menu.items()?.into_iter().next() {
                    let settings = MenuItem::with_id(app, "settings", "Settings…", true, Some("CmdOrCtrl+,"))?;
                    app_menu.insert(&settings, 1)?;
                }
                Ok(menu)
            })
            .on_menu_event(|app, event| {
                if event.id() == "settings" {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.unminimize();
                        let _ = w.show();
                        let _ = w.set_focus();
                        let _ = w.emit("keylo://open-settings", ());
                    }
                }
            });
    }

    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::status,
            recovery::vault_problem,
            recovery::start_new_vault,
            recovery::recover_from_sync,
            recovery::recover_from_backup,
            recovery::show_vault_folder,
            emergency::emergency_code_state,
            emergency::new_emergency_code,
            emergency::cancel_emergency_code,
            emergency::vault_unlock_emergency,
            emergency::emergency_new_passphrase,
            emergency::skip_emergency_code,
            commands::unlock,
            commands::lock,
            commands::vault_has_passphrase,
            commands::vault_unlock,
            commands::set_vault_passphrase,
            commands::hello_available,
            commands::vault_has_hello,
            commands::set_vault_hello,
            commands::vault_unlock_hello,
            commands::touch,
            commands::secrets,
            commands::search_secrets,
            commands::secret_types,
            commands::save_type,
            commands::delete_type,
            commands::categories,
            commands::fetch_image,
            commands::site_icon,
            commands::save_icon_image,
            commands::icon_image,
            commands::create_category,
            commands::set_category_style,
            commands::set_category_pinned,
            commands::set_category_egress,
            commands::set_category_commands,
            commands::known_services,
            commands::suggest_services,
            commands::rename_category,
            commands::set_category_description,
            commands::plan_move,
            commands::move_secrets,
            commands::delete_category,
            commands::plan_dissolve_category,
            commands::dissolve_category,
            commands::reveal,
            commands::copy_field,
            commands::custom_fields,
            commands::copy_sensitive,
            commands::otp_code,
            commands::save_secret,
            commands::check_pem,
            files::pick_secret_file,
            files::stage_secret_bytes,
            files::discard_staged_file,
            files::export_secret_to_file,
            files::preview_secret,
            files::replace_secret_from_file,
            commands::set_egress,
            commands::set_secret_style,
            commands::set_tags,
            commands::edit_tags,
            commands::rename_tag,
            commands::delete_tag,
            commands::set_commands,
            commands::set_visibility,
            commands::set_category_app_only,
            commands::delete_secret,
            commands::set_pinned,
            commands::recent,
            commands::settings,
            commands::save_settings,
            commands::security_profile,
            commands::set_security_profile,
            commands::set_keep_codes_separate,
            commands::dismiss_profile_offer,
            commands::access_keys,
            commands::create_key,
            commands::update_key,
            commands::revoke_key,
            apps::connected_apps,
            apps::installed_apps,
            apps::pick_program,
            apps::app_plan,
            apps::save_app,
            apps::remove_app,
            apps::launch_app,
            panic::panic_status,
            panic::panic_cutoff,
            panic::panic_remove_devices,
            panic::panic_rekey,
            panic::panic_finish,
            panic::panic_plan,
            panic::panic_preview,
            panic::panic_mark,
            panic::panic_set_kind,
            panic::account_set_change_url,
            panic::account_kind,
            panic::panic_kinds,
            panic::panic_open_change,
            apps::app_icon,
            apps::program_icon,
            apps::local_programs,
            apps::agent_program,
            commands::audit_log,
            commands::shared_activity,
            commands::activity_alerts,
            commands::secret_readers,
            commands::generate_password,
            commands::generate_passphrase,
            commands::approval_request,
            commands::answer_approval,
            transfer::pick_import,
            commands::claude_status,
            commands::ui_theme,
            commands::set_ui_theme,
            commands::add_to_claude,
            commands::mcp_clients,
            commands::connect_mcp_client,
            commands::disconnect_mcp_client,
            vaults::vault_providers,
            vaults::save_vault_provider,
            vaults::vault_status,
            vaults::aws_choices,
            vaults::link_search,
            vaults::link_describe,
            vaults::create_links,
            vaults::import_from_vault,
            vaults::stop_vault_import,
            vaults::push_preview,
            vaults::push_secret,
            transfer::take_startup_import,
            transfer::import_plan,
            transfer::import_files,
            transfer::pick_backup,
            transfer::check_backup_password,
            transfer::create_backup,
            transfer::open_backup,
            transfer::restore_backup,
            transfer::cancel_restore,
            transfer::pick_password_export,
            transfer::password_export_format,
            transfer::password_import_plan,
            transfer::password_import,
            transfer::pick_keepass_key_file,
            transfer::pick_password_export_save,
            transfer::export_passwords,
            transfer::export_keepass,
            transfer::paper_candidates,
            transfer::paper_sheet,
            transfer::print_page,
            cli_install::cli_status,
            cli_install::cli_install,
            cli_install::cli_remove,
            updates::check_update,
            updates::install_update,
            updates::open_releases,
            updates::open_docs,
            updates::open_legal,
            updates::open_feedback,
            browser::browser_status,
            browser::safari_problem,
            browser::safari_retry,
            ssh_agent::ssh_agent_status,
            ssh_agent::ssh_agent_wsl,
            ssh_agent::ssh_agent_set_enabled,
            ssh_agent::ssh_agent_set_offer,
            ssh_agent::ssh_agent_set_remember_until_lock,
            ssh_agent::ssh_agent_fill_public_keys,
            ssh_agent::ssh_agent_setup_ssh_config,
            ssh_agent::ssh_agent_fix_service,
            ssh_agent::ssh_agent_setup_git,
            ssh_agent::ssh_agent_restore_service,
            ssh_agent::ssh_agent_restore_git,
            ssh_agent::ssh_agent_setup_wsl,
            ssh_agent::ssh_agent_restore_wsl,
            ssh_agent::ssh_agent_wsl_install_socat,
            ssh_agent::ssh_agent_open_wsl,
            ssh_agent::ssh_agent_new_key,
            ssh_agent::ssh_agent_open_key_page,
            ssh_agent::ssh_agent_git_signing,
            ssh_agent::ssh_agent_setup_git_signing,
            ssh_agent::ssh_agent_restore_git_signing,
            browser::browser_connect,
            browser::browser_disconnect,
            browser::browser_links,
            browser::browser_unlink,
            browser::browser_frame_trust,
            browser::browser_frame_untrust,
            email_alias::email_alias_services,
            email_alias::email_alias_settings,
            email_alias::email_alias_save,
            email_alias::email_alias_check,
            browser::browser_link_requests,
            browser::browser_link_answer,
            browser::browser_icon,
            browser::browser_consent_requests,
            browser::browser_consent_answer,
            sync::sync_status,
            sync::sync_last,
            sync::sync_device_name,
            sync::pick_sync_folder,
            sync::sync_create,
            sync::sync_join,
            sync::sync_code,
            sync::sync_backup_password,
            sync::sync_approve,
            sync::sync_now,
            sync::sync_pending_deletions,
            sync::sync_delete_missing,
            sync::sync_restore_missing,
            sync::sync_rename,
            sync::sync_forget,
            sync::sync_leave,
            headless::headless_status,
            headless::headless_add,
            headless::headless_remove,
            headless::headless_set_sync,
            headless::headless_publish,
            headless::headless_set_target,
            headless::headless_pick_folder,
            headless::headless_set_ssh,
            headless::headless_test_ssh,
            mfa::mfa_providers,
            mfa::mfa_preflight,
            mfa::mfa_setup,
            security::security_posture,
            security::password_health,
            security::password_change_save,
            security::password_change_undo,
            security::account_set_not_important,
            doctor::doctor_scan,
            doctor::doctor_remove_code,
            doctor::doctor_merge,
            doctor::doctor_group_of,
            doctor::doctor_merge_preview,
            doctor::doctor_dismiss,
            doctor::doctor_rename,
            doctor::doctor_add_websites,
            doctor::secret_history,
            doctor::copy_earlier_value,
            security::passphrase_score,
            security::security_help,
            policy::policy_status,
            policy::policy_review,
            policy::policy_accept,
            policy::policy_discard,
            policy::policy_protect,
            policy::policy_secret_review,
            policy::policy_secret_accept,
            sandboxes::sandbox_defaults,
            sandboxes::sandbox_pick_folder,
            sandboxes::sandbox_profiles,
            sandboxes::save_sandbox_profile,
            sandboxes::delete_sandbox_profile,
            sandboxes::sandboxes,
            sandboxes::sandbox_output,
            sandboxes::sandbox_start,
            sandboxes::sandbox_write,
            sandboxes::sandbox_resize,
            sandboxes::sandbox_stop,
            sandboxes::sandbox_dismiss,
            diag::diag_read,
            diag::diag_clear,
            diag::diag_path,
            diag::diag_open_folder,
            processes::keylo_processes,
            processes::stop_keylo_processes,
            processes::lock_and_disconnect_agents,
        ])
        .setup(move |app| {
            // Some Windows Hello dialogs can't show what they're for (unlocking, approving a rules
            // change, an SSH signature): the window says it instead while one is open, and for a few
            // seconds after, with how it went ({ what } on opening, { confirmed } on closing).
            let notice = app.handle().clone();
            keylo_platform::on_hello_prompt(move |prompt| {
                let payload = match prompt {
                    keylo_platform::HelloPrompt::Open { what, in_prompt } => serde_json::json!({ "what": what, "inPrompt": in_prompt }),
                    keylo_platform::HelloPrompt::Closed { confirmed } => serde_json::json!({ "confirmed": confirmed }),
                };
                let _ = notice.emit("keylo://hello-prompt", payload);
            });
            // The main window only: an approval window runs beside it, and a second launch has
            // already handed over to the running app (single-instance) before setup.
            if !approving {
                sandboxes::revoke_orphaned_keys();
            }
            if approving {
                WebviewWindowBuilder::new(app, "approve", WebviewUrl::App("index.html#approve".into()))
                    .title("Keylo: approve access")
                    .inner_size(500.0, 520.0)
                    .min_inner_size(420.0, 320.0)
                    .resizable(true)
                    .minimizable(false)
                    .maximizable(false)
                    .always_on_top(true)
                    .center()
                    .focused(true)
                    .build()?;
                // The agent waits on this window; deny by itself after 5 minutes.
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(300));
                    handle.exit(approval::DENIED);
                });
            } else {
                // One-time upgrade to path identity (a secret's name is its full folder path),
                // before the UI reads the secret list. Gated by a config marker, so it only scans
                // the store on the first launch after the upgrade; best-effort and value-free.
                if let Ok(mut config) = keylo_core::config::KeyloConfig::load() {
                    let store = keylo_core::store::SecretStore::default();
                    let _ = keylo_core::migrate::to_paths_if_needed(&store, &mut config, &keylo_core::paths::data_dir());
                }
                let main = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("Keylo")
                    .inner_size(1120.0, 720.0)
                    .min_inner_size(760.0, 480.0)
                    .center()
                    // The OS-level drag/drop handler (on by default) swallows the webview's own
                    // HTML5 dragstart/drop events, which breaks in-app drag-to-reparent in the
                    // category manager. We don't accept dropped files here, so turn it off.
                    .disable_drag_drop_handler()
                    .build()?;
                // A settings save that needs an approval nobody asked for yet (the first folder after
                // protection is on) prompts over this window.
                #[cfg(windows)]
                if let Ok(h) = main.hwnd() {
                    keylo_core::policy::set_prompt_owner(h.0 as isize);
                }
                watch_screen_lock(app.handle().clone());
                // Apps started from here: `keylo` asks this window about their runs. The browser
                // extension's requests come the same way.
                browser::start(app.handle().clone());
                desktop_runs::start(app.handle().clone());
                // Keylo's SSH agent, when it's turned on in Settings.
                ssh_agent::start(app.handle().clone());
                watch_data_files(app.handle().clone());
                updates::remove_old_programs();
                sync::watch(app.handle().clone());
                headless::watch(app.handle().clone());
            }
            Ok(())
        })
        .on_window_event(move |window, event| {
            // Closing the approval window is a denial.
            if approving && matches!(event, tauri::WindowEvent::CloseRequested { .. }) {
                window.app_handle().exit(approval::DENIED);
            }
        })
        .build(tauri::generate_context!())
        .expect("error while running Keylo")
        .run(|app, event| {
            // Quitting stops every sandbox and revokes its key, stops the runs of apps started here
            // (they can go on after Keylo starts again, once you say yes), and locks Keylo: an app
            // that asks for a secret after that asks you.
            if let tauri::RunEvent::Exit = event {
                sandboxes::stop_all();
                desktop_runs::suspend_all();
                if let Some(state) = app.try_state::<AppState>() {
                    commands::lock_now(&state);
                }
            }
        });
}

/// The paths after `--import` (up to the next option).
fn import_args(args: &[String]) -> Vec<String> {
    match args.iter().position(|a| a == "--import") {
        Some(i) => args[i + 1..].iter().take_while(|a| !a.starts_with("--")).cloned().collect(),
        None => vec![],
    }
}

/// Tells the window when Keylo's files change outside it (the keylo command, another Keylo, an
/// agent's use), so it can reload: keys and settings, types, categories, pins and recent uses, the
/// audit log, the session. Checked every 2 seconds by modification time and size; cheap, no I/O
/// beyond file metadata.
fn watch_data_files(app: tauri::AppHandle) {
    const FILES: &[&str] = &[
        "config.json", "types.json", "categories.json", "pins.json", "recent.json", "audit.log", "session.bin", "vault.json", "vault.db",
    ];
    std::thread::spawn(move || {
        let stamp = || -> Vec<Option<(std::time::SystemTime, u64)>> {
            let dir = keylo_core::paths::data_dir();
            FILES
                .iter()
                .map(|f| std::fs::metadata(dir.join(f)).ok().and_then(|m| Some((m.modified().ok()?, m.len()))))
                .collect()
        };
        let mut last = stamp();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let now = stamp();
            if now != last {
                last = now;
                let _ = app.emit("keylo://data-changed", ());
            }
        }
    });
}

/// Locks Keylo when the screen locks: the session ends (for the keylo command too), a
/// master-passphrase vault locks, and the app shows its lock screen. Every 30 seconds it also deletes
/// the vault's shared session file once it has run out, so an expired unlock doesn't stay on disk.
fn watch_screen_lock(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let mut was_locked = false;
        let mut ticks: u32 = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let locked = keylo_platform::is_screen_locked();
            if locked && !was_locked {
                // Like Lock: the session, the vault's shared key, the headless passphrase.
                commands::lock_now(&app.state::<AppState>());
                let _ = app.emit("keylo://locked", ());
            }
            was_locked = locked;
            ticks = ticks.wrapping_add(1);
            if ticks % 15 == 0 {
                keylo_platform::sweep_vault_session();
            }
        }
    });
}
