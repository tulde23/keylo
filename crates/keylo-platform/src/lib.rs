//! Keylo's operating-system layer: Windows (Credential Manager, DPAPI, Windows Hello), macOS
//! (Keychain, Touch ID) and Linux (desktop keyring or Keylo's vault file, polkit). Call [`install`]
//! once at startup.

mod crypto;
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod crypto_compat;
/// Keylo's own processes on this computer (the app's Agents page lists and stops them).
pub mod apps;
pub mod processes;
/// The channel between `keylo` and the Keylo app, for runs of apps the app started.
pub mod desktop_link;
/// Where Keylo's SSH agent listens: a named pipe on Windows, a Unix socket elsewhere.
pub mod ssh_agent;
/// Programs' own icons, for the Apps page.
pub mod app_icons;
// The SQLite vault: Windows, macOS and phones always, Linux for the desktop-keyring store (the
// headless file vault stays in linux/vault.rs).
#[cfg(any(windows, target_os = "macos", target_os = "linux", target_os = "android", target_os = "ios"))]
mod sqlite_vault;
// Unlock with a security key (Windows: WebAuthn; macOS: USB with the `ctap` feature).
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod security_key;
#[cfg(windows)]
mod hello_key;
#[cfg(windows)]
mod tpm_secret;

// keylo shell's Windows sandbox engine (AppContainer).
#[cfg(windows)]
pub mod appcontainer;
#[cfg(windows)]
pub mod afunix;

#[cfg(windows)]
mod windows_platform;
#[cfg(windows)]
pub use windows_platform::WindowsPlatform;

#[cfg(unix)]
mod unix;

// Keylo's passphrase-wrapped vault file: the store on a headless Linux box, and the headless/SSH
// fallback on macOS. Windows only writes one, for `keylo headless publish --to` (WSL, a container).
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod file_vault;

/// A Windows Hello dialog that can't show Keylo's text: opening (with what it's for), or closed
/// (and whether you confirmed). See [`on_hello_prompt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloPrompt<'a> {
    /// What it's for, and whether Hello's own dialog shows that too (then the app needn't, until it
    /// closes: a face match closes it in about a second).
    Open { what: &'a str, in_prompt: bool },
    Closed { confirmed: bool },
}

type HelloNotice = Box<dyn Fn(HelloPrompt) + Send + Sync>;
static HELLO_NOTICE: std::sync::OnceLock<HelloNotice> = std::sync::OnceLock::new();

/// Lets the app say what a Windows Hello prompt is for. Some of Hello's dialogs (unlocking the vault,
/// approving a change to Keylo's rules) come from the hardware key, which takes no message: Windows
/// shows only "Making sure it's you". The app shows the reason itself while one is open. Without a
/// handler (the CLI), the reason goes to the terminal. Set once, at startup.
pub fn on_hello_prompt(notice: impl Fn(HelloPrompt) + Send + Sync + 'static) {
    let _ = HELLO_NOTICE.set(Box::new(notice));
}

/// Brings a window of this app to the front, even when another app has the foreground (where
/// Windows' plain call only flashes the taskbar). For a request from another app (an SSH client, say)
/// that's about to ask with Windows Hello: its prompt opens over the app's window, so that window has
/// to be where you can see it. Does nothing on other systems.
pub fn bring_to_front(_window: isize) {
    #[cfg(windows)]
    hello_key::bring_forward(windows::Win32::Foundation::HWND(_window as *mut core::ffi::c_void));
}

/// Tells the app (or the terminal) what an open Hello prompt is for, until dropped.
#[cfg(windows)]
pub(crate) struct HelloNoticeGuard {
    shown: bool,
    confirmed: bool,
}

#[cfg(windows)]
impl HelloNoticeGuard {
    pub(crate) fn show(message: &str, in_prompt: bool) -> Self {
        match HELLO_NOTICE.get() {
            Some(notice) => {
                notice(HelloPrompt::Open { what: message, in_prompt });
                HelloNoticeGuard { shown: true, confirmed: false }
            }
            None if in_prompt => HelloNoticeGuard { shown: false, confirmed: false },
            None => {
                eprintln!("{message}. Approve with Windows Hello.");
                HelloNoticeGuard { shown: false, confirmed: false }
            }
        }
    }

    /// You confirmed it: the app says so as the notice closes.
    pub(crate) fn confirmed(&mut self) {
        self.confirmed = true;
    }
}

#[cfg(windows)]
impl Drop for HelloNoticeGuard {
    fn drop(&mut self) {
        if let (true, Some(notice)) = (self.shown, HELLO_NOTICE.get()) {
            notice(HelloPrompt::Closed { confirmed: self.confirmed });
        }
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::LinuxPlatform;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::MacPlatform;

/// Phones (Android, iOS): the vault under a hardware-held key the app supplies. Built on every OS so
/// the phone API (keylo-ffi) can be tested on a desktop.
#[cfg(any(windows, target_os = "macos", target_os = "linux", target_os = "android", target_os = "ios"))]
pub mod mobile;

/// Installs this OS's platform as Keylo's.
pub fn install() {
    keylo_core::desktop_run::set_transport(desktop_link::request);
    #[cfg(windows)]
    keylo_core::platform::install(Box::new(WindowsPlatform::new()));
    #[cfg(target_os = "linux")]
    linux::install();
    #[cfg(target_os = "macos")]
    macos::install();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    panic!("On a phone, install Keylo's platform with keylo_platform::mobile::install and the device's hardware keys.");
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos", target_os = "android", target_os = "ios")))]
    panic!("Keylo doesn't support this OS.");
}

/// Whether the store may ask for a passphrase on the terminal (Linux's vault file). The CLI allows
/// it; the MCP server and the app don't (they have no terminal to ask on).
pub fn set_terminal_prompts(allowed: bool) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    file_vault::CAN_PROMPT_ON_TERMINAL.store(allowed, std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = allowed;
}

/// `keylo unlock` for stores that lock on their own (Linux's vault file: asks for the passphrase).
/// Some(message) when there was one to unlock.
pub fn unlock_store() -> keylo_core::Result<Option<String>> {
    #[cfg(target_os = "linux")]
    return linux::unlock_store();
    #[cfg(target_os = "macos")]
    return macos::unlock_store();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Ok(None)
}

/// `keylo lock`: forgets a store's unlocked key (Linux's vault file, or a Windows/macOS master passphrase).
pub fn lock_store() {
    #[cfg(target_os = "linux")]
    linux::lock_store();
    #[cfg(windows)]
    windows_platform::lock();
    #[cfg(target_os = "macos")]
    macos::lock();
}

/// Where secrets are kept, with its state, for `keylo status` (None: nothing to add).
pub fn store_status() -> Option<String> {
    #[cfg(target_os = "linux")]
    return linux::store_status();
    #[cfg(windows)]
    return windows_platform::status();
    #[cfg(target_os = "macos")]
    return macos::status();
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    None
}

/// What's wrong with this computer's vault, if anything, for the recovery screens and the CLI:
/// missing (it existed, its file is gone), damaged, changed outside Keylo, or its key gone. None when
/// it's fine, brand new, or locked behind a passphrase. See [`keylo_core::vault_marker`].
pub fn vault_health() -> Option<(keylo_core::vault_marker::Problem, String)> {
    #[cfg(windows)]
    return windows_platform::health();
    #[cfg(target_os = "macos")]
    return macos::health();
    #[cfg(target_os = "linux")]
    return linux::health();
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    None
}

/// The vault file in use (for "Show the vault folder").
pub fn vault_path() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    return windows_platform::vault_path();
    #[cfg(target_os = "macos")]
    return macos::vault_path();
    #[cfg(target_os = "linux")]
    return linux::vault_path();
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    None
}

/// Starts a new vault in place of a lost or damaged one: locks, moves the old file aside as
/// `keylo.db.damaged-<time>` (never deleting it), and, when this device syncs, marks it so the next
/// sync restores its secrets instead of deleting them anywhere. The next use makes the new vault.
/// Returns where the old file went.
pub fn start_new_vault() -> keylo_core::Result<Option<std::path::PathBuf>> {
    lock_store();
    let moved = start_over_here()?;
    keylo_core::sync::note_started_over(&keylo_core::sync::Device::local())?;
    let kept = moved.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "(nothing to keep)".into());
    keylo_core::diag::warn("vault", format!("started a new vault; the old one was kept as {kept}"));
    Ok(moved)
}

/// Moves this OS's vault aside (see [`start_new_vault`]). On a phone the app uses
/// [`mobile::MobileVault::start_over`] instead.
fn start_over_here() -> keylo_core::Result<Option<std::path::PathBuf>> {
    #[cfg(windows)]
    return windows_platform::start_over();
    #[cfg(target_os = "macos")]
    return macos::start_over();
    #[cfg(target_os = "linux")]
    return linux::start_over();
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    keylo_core::bail!("Starting a new vault isn't available here.")
}

/// Whether the vault is unlocked with a master passphrase (Windows/macOS). False where there's none.
pub fn vault_has_passphrase() -> keylo_core::Result<bool> {
    #[cfg(windows)]
    return windows_platform::has_passphrase();
    #[cfg(target_os = "macos")]
    return macos::has_passphrase();
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(false)
}

/// Unlocks the vault: `Some(passphrase)` to open a passphrase vault, `None` to try quietly (the
/// session cache or KEYLO_PASSPHRASE). Returns whether it's unlocked afterwards.
pub fn unlock_vault(passphrase: Option<&str>) -> keylo_core::Result<bool> {
    #[cfg(windows)]
    return windows_platform::unlock(passphrase);
    #[cfg(target_os = "macos")]
    return macos::unlock(passphrase);
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = passphrase;
        Ok(true)
    }
}

/// Sets, changes or removes the vault's master passphrase (Windows/macOS). `current` must match when
/// given; it's required to remove one, and may be None to set or change one while the vault is
/// unlocked. `new` of None removes it. Setting or changing it replaces the vault key, which removes
/// any Windows Hello / Touch ID unlock (check [`vault_has_hello`] first to tell the user).
pub fn set_vault_passphrase(current: Option<&str>, new: Option<&str>) -> keylo_core::Result<()> {
    #[cfg(windows)]
    return windows_platform::set_passphrase(current, new);
    #[cfg(target_os = "macos")]
    return macos::set_passphrase(current, new);
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (current, new);
        keylo_core::bail!("A master passphrase isn't available on this platform yet.")
    }
}

/// What replacing the vault key changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RotateReport {
    /// A Windows Hello / Touch ID unlock was on and has been removed: it wrapped the old key, so it
    /// has to be set up again.
    pub hello_removed: bool,
    /// How many security keys were removed: they unlocked the old key, so they have to be added again.
    pub security_keys_removed: usize,
}

/// Replaces the vault key (Windows/macOS) with a new random one, sealing every secret again under
/// it, and protects it with `new_passphrase`. For the panic button: an old copy of the vault, or of
/// its wrapped key, with the old passphrase opens nothing written after this. The vault must be
/// unlocked; the current passphrase isn't needed. It stays unlocked in this process under the new
/// key, and other Keylo processes have to unlock again; call [`lock_store`] to lock it here too.
/// Any Windows Hello / Touch ID unlock is removed (see [`RotateReport::hello_removed`]).
pub fn rotate_vault_key(new_passphrase: &str) -> keylo_core::Result<RotateReport> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        // Passphrase set and change replace the key; with no current passphrase given, the unlocked
        // key is used.
        let had_hello = vault_has_hello()?;
        let had_keys = vault_security_keys().map(|k| k.len()).unwrap_or(0);
        set_vault_passphrase(None, Some(new_passphrase))?;
        Ok(RotateReport { hello_removed: had_hello, security_keys_removed: had_keys })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = new_passphrase;
        keylo_core::bail!("Replacing the vault key isn't available on this platform: Keylo's vault isn't where secrets are kept here.")
    }
}

/// Whether a biometric unlock is available as a key source: Windows Hello (TPM via
/// KeyCredentialManager) or macOS Touch ID (a key behind biometrics in the Keychain).
pub fn hello_available() -> bool {
    #[cfg(windows)]
    return hello_key::available();
    #[cfg(target_os = "macos")]
    return macos::hello_available();
    #[cfg(not(any(windows, target_os = "macos")))]
    false
}

/// Whether the biometric unlock also needs a secret only this device's security chip can read back
/// (Windows Hello with a TPM-sealed secret), so a copy of the disk can't open the vault that way.
pub fn vault_hello_chip_bound() -> bool {
    #[cfg(windows)]
    return windows_platform::hello_chip_bound();
    #[cfg(not(windows))]
    false
}

/// Whether a biometric unlock (Windows Hello / Touch ID) is set up for the vault.
pub fn vault_has_hello() -> keylo_core::Result<bool> {
    #[cfg(windows)]
    return windows_platform::has_hello();
    #[cfg(target_os = "macos")]
    return macos::has_hello();
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(false)
}

/// Turns the biometric unlock (Windows Hello / Touch ID) on (needs the gesture and, if no session is
/// live, the current passphrase to bind the key) or off.
pub fn set_vault_hello(enable: bool, passphrase: Option<&str>) -> keylo_core::Result<()> {
    #[cfg(windows)]
    return windows_platform::set_hello(enable, passphrase);
    #[cfg(target_os = "macos")]
    return macos::set_hello(enable, passphrase);
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (enable, passphrase);
        keylo_core::bail!("A biometric unlock isn't available on this platform.")
    }
}

/// Unlocks the vault with the biometric unlock (Windows Hello / Touch ID; asks for the gesture).
/// Returns whether it's unlocked after.
pub fn unlock_vault_hello() -> keylo_core::Result<bool> {
    #[cfg(windows)]
    {
        windows_platform::unlock_hello()?;
        return Ok(true);
    }
    #[cfg(target_os = "macos")]
    {
        macos::unlock_hello()?;
        return Ok(true);
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    keylo_core::bail!("A biometric unlock isn't available on this platform.")
}

/// Confirms the biometric unlock works on this machine: Windows Hello signs a stable key; macOS Touch
/// ID runs an end-to-end vault round-trip on a throwaway KEYLO_HOME.
pub fn hello_selftest() -> keylo_core::Result<String> {
    #[cfg(windows)]
    return hello_key::selftest();
    #[cfg(target_os = "macos")]
    return macos::touchid_selftest();
    #[cfg(not(any(windows, target_os = "macos")))]
    keylo_core::bail!("A biometric unlock isn't available on this platform.")
}

/// A security key that unlocks the vault (Settings lists them; nothing here is secret).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityKeyInfo {
    pub id: String,
    /// What the person called it.
    pub name: String,
    /// When it was added (RFC 3339).
    pub created: String,
}

/// Whether a security key can unlock the vault on this computer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityKeySupport {
    pub available: bool,
    /// Keylo asks for the key's PIN itself (macOS); on Windows, Windows' own dialog does.
    pub asks_for_pin: bool,
    /// Why it isn't available, when it isn't (an older Windows, say).
    pub reason: Option<String>,
}

/// Whether security keys can unlock the vault here: Windows 11 22H2 or later, or macOS with the app's
/// USB support; not Linux (no master passphrase there), phones, or a headless vault file.
pub fn security_key_support() -> SecurityKeySupport {
    #[cfg(any(windows, target_os = "macos"))]
    if desktop_vault().is_ok() {
        return security_key::support();
    }
    SecurityKeySupport { available: false, asks_for_pin: false, reason: Some("Security keys unlock a vault with a master passphrase on Windows and macOS.".into()) }
}

/// The master-passphrase vault security keys work with (Windows, or macOS's Keychain vault).
#[cfg(any(windows, target_os = "macos"))]
fn desktop_vault() -> keylo_core::Result<&'static sqlite_vault::SqliteVault> {
    #[cfg(windows)]
    return windows_platform::desktop_vault();
    #[cfg(target_os = "macos")]
    return macos::desktop_vault();
}

/// The security keys that unlock the vault. Readable while it's locked.
pub fn vault_security_keys() -> keylo_core::Result<Vec<SecurityKeyInfo>> {
    #[cfg(any(windows, target_os = "macos"))]
    return match desktop_vault() {
        Ok(v) => security_key::list(v),
        Err(_) => Ok(Vec::new()),
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(Vec::new())
}

/// Adds a security key that unlocks the vault: asks for the key (its PIN, and two touches). `owner`
/// is the window Windows' dialogs open over (0: the one in front); `pin` is the key's PIN where Keylo
/// asks for it ([`SecurityKeySupport::asks_for_pin`]). Needs a master passphrase and the vault
/// unlocked, or `passphrase`.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(unused_variables))]
pub fn add_vault_security_key(owner: isize, name: &str, passphrase: Option<&str>, pin: Option<&str>) -> keylo_core::Result<SecurityKeyInfo> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let support = security_key::support();
        if !support.available {
            keylo_core::bail!("{}", support.reason.unwrap_or_else(|| "Security keys aren't available here.".into()));
        }
        return security_key::add(desktop_vault()?, &*security_key::authenticator(owner)?, name, passphrase, pin);
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    keylo_core::bail!("Security keys unlock a vault with a master passphrase on Windows and macOS.")
}

/// Removes a security key from the vault. False when there was none with that id.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(unused_variables))]
pub fn remove_vault_security_key(id: &str) -> keylo_core::Result<bool> {
    #[cfg(any(windows, target_os = "macos"))]
    return security_key::remove(desktop_vault()?, id);
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(false)
}

/// Unlocks the vault with a security key (asks for the key: its PIN and a touch). Returns the key
/// used. Caches the session for the CLI and MCP server, as a passphrase unlock does.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(unused_variables))]
pub fn unlock_vault_security_key(owner: isize, pin: Option<&str>) -> keylo_core::Result<SecurityKeyInfo> {
    #[cfg(any(windows, target_os = "macos"))]
    return security_key::unlock(desktop_vault()?, &*security_key::authenticator(owner)?, pin);
    #[cfg(not(any(windows, target_os = "macos")))]
    keylo_core::bail!("Security keys unlock a vault with a master passphrase on Windows and macOS.")
}

/// Result of publishing a chosen subset of secrets into the headless vault file.
pub struct HeadlessPublish {
    /// Secrets written or updated in the headless vault.
    pub written: usize,
    /// Stale secrets removed from the headless vault (present there, no longer in the chosen set).
    pub removed: usize,
    /// Why the passphrase of an existing file is a weak one, if it is. New files refuse those.
    pub weak: Option<String>,
}

/// Publishes a chosen subset of secrets into the headless vault file (`headless-vault.db` in
/// `dir`), encrypted under `passphrase`, so an SSH/headless session on this machine can use them.
/// The file is created on first publish. Afterwards it mirrors `creds`: each is written, and any
/// item under `prefix` that is no longer in `creds` is removed. This is a separate file from the
/// store-selection `vault.db`, so it never changes which store a desktop session uses. Any value
/// fits, files and large values included.
///
/// A new file needs a passphrase that passes [`keylo_core::backup::check_password`]. With
/// `new_passphrase`, an existing file is replaced by a new one under `passphrase`, with a new key;
/// the old one isn't needed.
///
/// Windows, macOS and Linux. Returns an error elsewhere (phones).
#[cfg_attr(not(any(windows, target_os = "linux", target_os = "macos")), allow(unused_variables))]
pub fn publish_headless(
    dir: &std::path::Path,
    passphrase: &str,
    prefix: &str,
    creds: &[keylo_core::platform::RawCredential],
    new_passphrase: bool,
) -> keylo_core::Result<HeadlessPublish> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    return file_vault::publish(dir, passphrase, prefix, creds, new_passphrase);
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    keylo_core::bail!("Publishing a headless vault needs Keylo on Windows, macOS or Linux.")
}

/// Auto-sync: rewrites just `creds` into an existing headless vault (`headless-vault.db` in `dir`)
/// under `passphrase`, without reconciling — every other published secret is left as it is. Use this
/// to propagate a drifted keep-in-sync secret; use [`publish_headless`] to (re)mirror the whole set.
/// Errors if the headless vault doesn't exist yet. Returns how many were written. Windows, macOS and
/// Linux.
#[cfg_attr(not(any(windows, target_os = "linux", target_os = "macos")), allow(unused_variables))]
pub fn headless_update(dir: &std::path::Path, passphrase: &str, creds: &[keylo_core::platform::RawCredential]) -> keylo_core::Result<usize> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    return file_vault::update(dir, passphrase, creds);
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    keylo_core::bail!("Publishing a headless vault needs Keylo on Windows, macOS or Linux.")
}

/// An approval dialog for the MCP server when the app isn't installed (macOS and Linux; Windows
/// uses a message box in keylo itself). 10 denied, 11 once, 12 always.
pub fn approval_dialog(title: &str, message: &str, allow_always: bool) -> keylo_core::Result<i32> {
    #[cfg(target_os = "linux")]
    return linux::approval_dialog(title, message, allow_always);
    #[cfg(target_os = "macos")]
    return macos::approval_dialog(title, message, allow_always);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (title, message, allow_always);
        Ok(10)
    }
}

/// True while the screen is locked (or the session is disconnected); false when it can't tell.
/// Deletes the master-passphrase vault's shared session file if it has run out (Windows/macOS). The
/// app calls this on a timer; every Keylo process also does when it starts.
pub fn sweep_vault_session() {
    #[cfg(windows)]
    windows_platform::sweep_session();
    #[cfg(target_os = "macos")]
    macos::sweep_session();
}

/// Puts this process (`keylo shell`) in a job object named `name` that its sandboxed command can't
/// leave (Windows). `Ok(false)` where there are no job objects.
pub fn enter_sandbox_job(name: &str) -> keylo_core::Result<bool> {
    #[cfg(windows)]
    return windows_platform::enter_sandbox_job(name).map(|()| true);
    #[cfg(not(windows))]
    {
        let _ = name;
        Ok(false)
    }
}

pub fn is_screen_locked() -> bool {
    #[cfg(windows)]
    return windows_platform::is_screen_locked();
    #[cfg(target_os = "linux")]
    return linux::is_screen_locked();
    #[cfg(target_os = "macos")]
    return macos::is_screen_locked();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    false
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn an_unlocked_desktop_reads_as_unlocked() {
        // Run from an interactive, unlocked session (as these tests are).
        assert!(!super::is_screen_locked());
    }
}
