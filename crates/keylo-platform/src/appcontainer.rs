//! Windows **AppContainer** engine for `keylo shell` (Windows only). An AppContainer is the kernel's
//! own app sandbox: a process in one runs with a token carrying the container's SID, so it can open a
//! file only where that SID (or "ALL APPLICATION PACKAGES") is granted access, and it has no network
//! unless the container holds a network capability. That would give `keylo shell` the same two
//! boundaries it gets from bubblewrap on Linux and sandbox-exec on macOS:
//!
//! - **Files**: the agent sees Windows itself and Program Files (granted to every app package by
//!   default), its own container folder, and the folders Keylo grants it for the session (the working
//!   folder, the agent's toolchain, `--share` paths). Your home folder, `.ssh`, and Keylo's data folder
//!   are refused by the kernel.
//! - **Network**: the container gets no network capability, so every outbound connection is refused
//!   by the kernel. The one way out is Keylo's egress proxy, reached over a UNIX socket in the
//!   container's own folder (no admin step, no loopback exemption).
//!
//! **Opt-in in `keylo shell`** (`--isolate-fs` on Windows). Common agent tools can't run inside a
//! container today: Node.js and Bun (libuv before 1.53) hang starting a child with pipes, PowerShell
//! can't start its FileSystem provider without list access on the drive root, and MSYS2 programs (Git
//! Bash) fail to start with 0xC0000142. cmd, git.exe, Python and Rust tools do run.
//!
//! This module only talks to Windows: profiles, ACL entries, and starting a process inside a container.
//!
//! Every ACL entry Keylo adds (allow or deny) is for the session's own container SID, so removing it is
//! exact ([`revoke`] drops that SID's entries and nothing else). A caller must still keep a ledger of
//! its grants and profiles so a crash is swept on the next start.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};

use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{CloseHandle, DuplicateHandle, LocalFree, DUPLICATE_SAME_ACCESS, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, HLOCAL, WAIT_OBJECT_0, WIN32_ERROR};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath};
use windows::Win32::Security::{
    DeleteAce, EqualSid, FreeSid, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl, ACE_FLAGS, ACE_HEADER, ACL, INHERIT_ONLY_ACE, NO_PROPAGATE_INHERIT_ACE,
    OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT};
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, CREATE_SUSPENDED, GetCurrentProcess, GetExitCodeProcess, InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

/// How much of a folder or file a container is granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read, list and run (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE).
    Read,
    /// Read, write, create and delete inside (FILE_ALL_ACCESS minus WRITE_DAC / WRITE_OWNER, so the
    /// agent can't hand the folder to someone else or loosen it further, and minus FILE_DELETE_CHILD,
    /// so deleting or renaming an entry needs DELETE on the entry itself: a [`hold`] below a writable
    /// folder then holds).
    ReadWrite,
    /// List and read attributes only, on this folder itself (not inherited): enough for a program to
    /// walk *through* it to a granted folder below, without reading any file in it.
    Traverse,
    /// Read and run the folder and the files directly in it, not its subfolders (a `PATH` folder:
    /// its programs, without the packages some keep below it).
    ReadFiles,
}

impl Access {
    fn mask(self) -> u32 {
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
        const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
        const WRITE_DAC: u32 = 0x0004_0000;
        const WRITE_OWNER: u32 = 0x0008_0000;
        const FILE_DELETE_CHILD: u32 = 0x0040;
        // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE
        const TRAVERSE: u32 = 0x0001 | 0x0080 | 0x0020 | 0x0010_0000;
        match self {
            Access::Read | Access::ReadFiles => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            Access::ReadWrite => FILE_ALL_ACCESS & !(WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD),
            Access::Traverse => TRAVERSE,
        }
    }
}

fn err(what: &str, e: impl std::fmt::Display) -> String {
    format!("{what}: {e}")
}

fn win32(what: &str, code: WIN32_ERROR) -> Result<(), String> {
    if code.0 == 0 {
        Ok(())
    } else {
        Err(format!("{what}: {}", std::io::Error::from_raw_os_error(code.0 as i32)))
    }
}

/// An owned SID (a copy of the bytes, so nothing needs freeing).
#[derive(Clone)]
pub struct Sid(Vec<u8>);

impl Sid {
    pub fn parse(s: &str) -> Result<Sid, String> {
        let mut p = PSID::default();
        unsafe { ConvertStringSidToSidW(&HSTRING::from(s), &mut p) }.map_err(|e| err(&format!("bad SID {s}"), e))?;
        let sid = unsafe { Sid::copy(p) };
        unsafe {
            let _ = LocalFree(Some(HLOCAL(p.0)));
        }
        Ok(sid)
    }

    unsafe fn copy(p: PSID) -> Sid {
        let len = unsafe { windows::Win32::Security::GetLengthSid(p) } as usize;
        Sid(unsafe { std::slice::from_raw_parts(p.0 as *const u8, len) }.to_vec())
    }

    fn psid(&self) -> PSID {
        PSID(self.0.as_ptr() as *mut c_void)
    }

    pub fn to_string_sid(&self) -> String {
        let mut s = PWSTR::null();
        if unsafe { ConvertSidToStringSidW(self.psid(), &mut s) }.is_err() {
            return String::new();
        }
        let out = unsafe { s.to_string() }.unwrap_or_default();
        unsafe {
            let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        }
        out
    }
}

/// A container profile: its name, SID and own folder (under `%LOCALAPPDATA%\Packages`).
pub struct Container {
    pub name: String,
    pub sid: Sid,
    pub folder: PathBuf,
}

/// Creates the AppContainer profile `name` (or opens it, if it's left over), with no capabilities.
pub fn create_profile(name: &str, display: &str) -> Result<Container, String> {
    let n = HSTRING::from(name);
    let created = unsafe { CreateAppContainerProfile(&n, &HSTRING::from(display), &HSTRING::from(display), None) };
    let psid = match created {
        Ok(p) => p,
        // ERROR_ALREADY_EXISTS as an HRESULT: a profile from a run that didn't clean up. Reuse it.
        Err(e) if e.code().0 as u32 == 0x8007_00B7 => unsafe { DeriveAppContainerSidFromAppContainerName(&n) }.map_err(|e| err("Couldn't open the sandbox's AppContainer", e))?,
        Err(e) => return Err(err("Couldn't create the sandbox's AppContainer", e)),
    };
    let sid = unsafe { Sid::copy(psid) };
    unsafe {
        FreeSid(psid);
    }
    let folder = folder_of(&sid)?;
    Ok(Container { name: name.to_string(), sid, folder })
}

/// The SID a profile named `name` has (or would have): derived from the name alone.
pub fn sid_for(name: &str) -> Result<Sid, String> {
    let p = unsafe { DeriveAppContainerSidFromAppContainerName(&HSTRING::from(name)) }.map_err(|e| err("Couldn't derive the AppContainer SID", e))?;
    let sid = unsafe { Sid::copy(p) };
    unsafe {
        FreeSid(p);
    }
    Ok(sid)
}

fn folder_of(sid: &Sid) -> Result<PathBuf, String> {
    let p = unsafe { GetAppContainerFolderPath(&HSTRING::from(sid.to_string_sid())) }.map_err(|e| err("Couldn't find the AppContainer's folder", e))?;
    let s = unsafe { p.to_string() }.unwrap_or_default();
    unsafe { windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as *const c_void)) };
    Ok(PathBuf::from(s))
}

/// Deletes the profile `name` and its folder. Missing is fine.
pub fn delete_profile(name: &str) -> Result<(), String> {
    match unsafe { DeleteAppContainerProfile(&HSTRING::from(name)) } {
        Ok(()) => Ok(()),
        // Not found (ERROR_FILE_NOT_FOUND / ERROR_NOT_FOUND / ERROR_INVALID_PARAMETER): already gone.
        Err(e) if matches!(e.code().0 as u32, 0x8007_0002 | 0x8007_0490 | 0x8007_0057) => Ok(()),
        Err(e) => Err(err("Couldn't delete the sandbox's AppContainer", e)),
    }
}

fn edit_dacl(path: &Path, entry: EXPLICIT_ACCESS_W) -> Result<(), String> {
    let name = HSTRING::from(path.as_os_str());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    win32(
        &format!("Couldn't read the permissions of {}", path.display()),
        unsafe { GetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(&mut dacl), None, &mut sd) },
    )?;
    let mut new_acl: *mut ACL = std::ptr::null_mut();
    let r = unsafe { SetEntriesInAclW(Some(&[entry]), Some(dacl), &mut new_acl) };
    let out = win32("Couldn't build the permissions", r).and_then(|()| {
        win32(
            &format!("Couldn't change the permissions of {}", path.display()),
            unsafe { SetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(new_acl), None) },
        )
    });
    unsafe {
        if !new_acl.is_null() {
            let _ = LocalFree(Some(HLOCAL(new_acl as *mut c_void)));
        }
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    out
}

fn trustee(sid: &Sid) -> TRUSTEE_W {
    TRUSTEE_W {
        pMultipleTrustee: std::ptr::null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
        ptstrName: PWSTR(sid.psid().0 as *mut u16),
    }
}

/// Grants `sid` `access` to `path`. On a folder the entry is inherited by everything below it (except
/// [`Access::Traverse`], which covers the folder alone).
pub fn grant(path: &Path, sid: &Sid, access: Access) -> Result<(), String> {
    let inherit: ACE_FLAGS = match access {
        _ if !path.is_dir() => NO_INHERITANCE,
        Access::Traverse => NO_INHERITANCE,
        Access::ReadFiles => ACE_FLAGS(OBJECT_INHERIT_ACE.0 | NO_PROPAGATE_INHERIT_ACE.0),
        Access::Read | Access::ReadWrite => SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    edit_dacl(path, EXPLICIT_ACCESS_W { grfAccessPermissions: access.mask(), grfAccessMode: GRANT_ACCESS, grfInheritance: inherit, Trustee: trustee(sid) })
}

/// How [`hold`] keeps a path inside a writable grant from being changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Read-only for the container, the path and everything below it.
    ReadOnly,
    /// A folder the container may still write *into*, but not rename, remove or replace.
    Pin,
}

/// `path`'s own permissions as SDDL (`D:…`), to put back with [`restore`].
pub fn dacl_sddl(path: &Path) -> Result<String, String> {
    let name = HSTRING::from(path.as_os_str());
    let mut sd = PSECURITY_DESCRIPTOR::default();
    win32(
        &format!("Couldn't read the permissions of {}", path.display()),
        unsafe { GetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, None, None, &mut sd) },
    )?;
    let mut text = PWSTR::null();
    let r = unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, None) };
    let out = r.map(|()| unsafe { text.to_string() }.unwrap_or_default()).map_err(|e| err(&format!("Couldn't read the permissions of {}", path.display()), e));
    unsafe {
        if !text.is_null() {
            let _ = LocalFree(Some(HLOCAL(text.0 as *mut c_void)));
        }
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    out
}

/// Puts back the permissions [`dacl_sddl`] read, inheritance included. A path that's gone is fine.
pub fn restore(path: &Path, sddl: &str) -> Result<(), String> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None) }
        .map_err(|e| err(&format!("Couldn't read the saved permissions of {}", path.display()), e))?;
    let mut control = 0u16;
    let mut revision = 0u32;
    let mut present = windows::core::BOOL(0);
    let mut defaulted = windows::core::BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let out = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) }
        .and_then(|()| unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) })
        .map_err(|e| err("Couldn't read the saved permissions", e))
        .and_then(|()| {
            let protect = if control & SE_DACL_PROTECTED.0 != 0 { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
            win32(
                &format!("Couldn't put back the permissions of {}", path.display()),
                unsafe { SetNamedSecurityInfoW(&HSTRING::from(path.as_os_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | protect, None, None, Some(dacl), None) },
            )
        });
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    out
}

/// Holds `path` for `sid` ([`Hold`]): stops it inheriting the container's access from the writable
/// folder above (keeping everyone else's, as explicit entries) and gives the container only what the
/// hold allows. (A deny entry can't do this: Windows weighs only *allow* entries for an AppContainer's
/// own SID.) Save [`dacl_sddl`] first and [`restore`] it afterwards.
pub fn hold(path: &Path, sid: &Sid, how: Hold) -> Result<(), String> {
    let name = HSTRING::from(path.as_os_str());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    win32(
        &format!("Couldn't read the permissions of {}", path.display()),
        unsafe { GetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(&mut dacl), None, &mut sd) },
    )?;
    // A copy of the DACL without the container's entries, everything else made explicit. Held in
    // u32s so it has the 4-byte alignment an ACL needs (a byte buffer only promises 1).
    let mut copy: Vec<u32> = if dacl.is_null() {
        Vec::new()
    } else {
        unsafe {
            let size = (*dacl).AclSize as usize;
            let mut buf = vec![0u32; size.div_ceil(4)];
            std::ptr::copy_nonoverlapping(dacl as *const u8, buf.as_mut_ptr() as *mut u8, size);
            buf
        }
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    let base: Option<*mut ACL> = (!copy.is_empty()).then_some(copy.as_mut_ptr() as *mut ACL);
    if let Some(acl) = base {
        unsafe {
            remove_sid_entries_all(acl, sid);
            let count = (*acl).AceCount as u32;
            for i in 0..count {
                let mut ace: *mut c_void = std::ptr::null_mut();
                if GetAce(acl, i, &mut ace).is_ok() && !ace.is_null() {
                    (*(ace as *mut ACE_HEADER)).AceFlags &= !0x10; // INHERITED_ACE
                }
            }
        }
    }
    let dir = path.is_dir();
    const DELETE: u32 = 0x0001_0000;
    let entries: Vec<EXPLICIT_ACCESS_W> = match how {
        Hold::ReadOnly => vec![EXPLICIT_ACCESS_W {
            grfAccessPermissions: Access::Read.mask(),
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: if dir { SUB_CONTAINERS_AND_OBJECTS_INHERIT } else { NO_INHERITANCE },
            Trustee: trustee(sid),
        }],
        Hold::Pin => vec![
            EXPLICIT_ACCESS_W { grfAccessPermissions: Access::ReadWrite.mask() & !DELETE, grfAccessMode: GRANT_ACCESS, grfInheritance: NO_INHERITANCE, Trustee: trustee(sid) },
            EXPLICIT_ACCESS_W {
                grfAccessPermissions: Access::ReadWrite.mask(),
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: ACE_FLAGS(SUB_CONTAINERS_AND_OBJECTS_INHERIT.0 | INHERIT_ONLY_ACE.0),
                Trustee: trustee(sid),
            },
        ],
    };
    let mut new_acl: *mut ACL = std::ptr::null_mut();
    let r = unsafe { SetEntriesInAclW(Some(&entries), base.map(|p| p as *const ACL), &mut new_acl) };
    let out = win32("Couldn't build the permissions", r).and_then(|()| {
        win32(
            &format!("Couldn't change the permissions of {}", path.display()),
            unsafe { SetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, None, None, Some(new_acl), None) },
        )
    });
    unsafe {
        if !new_acl.is_null() {
            let _ = LocalFree(Some(HLOCAL(new_acl as *mut c_void)));
        }
    }
    drop(copy);
    out
}

/// Removes every entry for `sid` from `path`, allow and deny alike (and, through inheritance, below
/// it). A path that's gone is fine. Entries for anyone else are left exactly as they are.
pub fn revoke(path: &Path, sid: &Sid) -> Result<(), String> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let name = HSTRING::from(path.as_os_str());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    win32(
        &format!("Couldn't read the permissions of {}", path.display()),
        unsafe { GetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(&mut dacl), None, &mut sd) },
    )?;
    let removed = unsafe { remove_sid_entries(dacl, sid) };
    let out = if removed == 0 {
        Ok(())
    } else {
        win32(
            &format!("Couldn't change the permissions of {}", path.display()),
            unsafe { SetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(dacl), None) },
        )
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    out
}

/// Deletes, in place, every allow and deny entry in `dacl` that names `sid`, inherited ones too.
unsafe fn remove_sid_entries_all(dacl: *mut ACL, sid: &Sid) {
    let count = unsafe { (*dacl).AceCount } as u32;
    for i in (0..count).rev() {
        let mut ace: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, i, &mut ace) }.is_err() || ace.is_null() {
            continue;
        }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        if header.AceType <= 1 && unsafe { EqualSid(PSID((ace as *mut u8).add(8) as *mut c_void), sid.psid()) }.is_ok() {
            let _ = unsafe { DeleteAce(dacl, i) };
        }
    }
}

/// Deletes, in place, the explicit allow and deny entries in `dacl` that name `sid`. Returns how many.
unsafe fn remove_sid_entries(dacl: *mut ACL, sid: &Sid) -> usize {
    if dacl.is_null() {
        return 0;
    }
    let count = unsafe { (*dacl).AceCount } as u32;
    let mut removed = 0;
    for i in (0..count).rev() {
        let mut ace: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, i, &mut ace) }.is_err() || ace.is_null() {
            continue;
        }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        // ACCESS_ALLOWED_ACE_TYPE (0) and ACCESS_DENIED_ACE_TYPE (1): header, mask, then the SID.
        // Inherited entries go when the folder above them loses its own.
        const INHERITED_ACE: u8 = 0x10;
        if header.AceType > 1 || header.AceFlags & INHERITED_ACE != 0 {
            continue;
        }
        let ace_sid = PSID(unsafe { (ace as *mut u8).add(8) } as *mut c_void);
        if unsafe { EqualSid(ace_sid, sid.psid()) }.is_ok() && unsafe { DeleteAce(dacl, i) }.is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Whether `path` carries an explicit entry for `sid` (for tests and the ledger sweep's report).
pub fn has_entry(path: &Path, sid: &Sid) -> bool {
    let name = HSTRING::from(path.as_os_str());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    if unsafe { GetNamedSecurityInfoW(&name, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(&mut dacl), None, &mut sd) }.0 != 0 {
        return false;
    }
    let mut found = false;
    if !dacl.is_null() {
        for i in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, i, &mut ace) }.is_err() || ace.is_null() {
                continue;
            }
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if header.AceType <= 1 && unsafe { EqualSid(PSID((ace as *mut u8).wrapping_add(8) as *mut c_void), sid.psid()) }.is_ok() {
                found = true;
                break;
            }
        }
    }
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    found
}

/// A process started in a container. It and everything it starts are in a job of their own that is
/// closed with this value (or when this process ends, however it ends), which ends them all: nothing
/// started in the container outlives the sandbox.
pub struct Child {
    process: OwnedHandle,
    _job: Option<OwnedHandle>,
    pub pid: u32,
}

impl Child {
    /// Waits for the process to end and returns its exit code.
    pub fn wait(&self) -> u32 {
        let h = HANDLE(self.process.as_raw_handle());
        unsafe {
            let _ = WaitForSingleObject(h, INFINITE);
            let mut code = 1u32;
            let _ = GetExitCodeProcess(h, &mut code);
            code
        }
    }

    /// Waits up to `ms`; `Some(code)` if it ended.
    pub fn wait_timeout(&self, ms: u32) -> Option<u32> {
        let h = HANDLE(self.process.as_raw_handle());
        unsafe {
            if WaitForSingleObject(h, ms) != WAIT_OBJECT_0 {
                return None;
            }
            let mut code = 1u32;
            let _ = GetExitCodeProcess(h, &mut code);
            Some(code)
        }
    }

    pub fn kill(&self) {
        unsafe {
            match &self._job {
                Some(job) => {
                    let _ = windows::Win32::System::JobObjects::TerminateJobObject(HANDLE(job.as_raw_handle()), 1);
                }
                None => {
                    let _ = windows::Win32::System::Threading::TerminateProcess(HANDLE(self.process.as_raw_handle()), 1);
                }
            }
        }
    }
}

/// The three standard handles a child gets. Each is duplicated (inheritable) for the child only.
pub struct StdHandles {
    pub stdin: RawHandle,
    pub stdout: RawHandle,
    pub stderr: RawHandle,
}

impl StdHandles {
    /// This process's own standard handles.
    pub fn inherit() -> StdHandles {
        use std::os::windows::io::AsRawHandle as _;
        StdHandles { stdin: std::io::stdin().as_raw_handle(), stdout: std::io::stdout().as_raw_handle(), stderr: std::io::stderr().as_raw_handle() }
    }
}

/// Quotes one argument the way `CommandLineToArgvW` (and the MSVC runtime) splits it.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// What to start in a container.
pub struct Launch<'a> {
    /// The program's full path.
    pub program: &'a Path,
    /// The whole command line (program first), already quoted.
    pub command_line: String,
    pub cwd: &'a Path,
    /// The complete environment.
    pub env: &'a [(String, String)],
    /// Capability SIDs (e.g. `S-1-15-3-1` internetClient). Empty: no network at all.
    pub capabilities: &'a [Sid],
    pub stdio: StdHandles,
}

fn env_block(env: &[(String, String)]) -> Vec<u16> {
    // Sorted case-insensitively, as Windows expects; "K=V\0" … "\0".
    let mut sorted: Vec<&(String, String)> = env.iter().collect();
    sorted.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in sorted {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn dup_inheritable(h: RawHandle) -> Result<OwnedHandle, String> {
    let mut out = HANDLE::default();
    unsafe {
        DuplicateHandle(GetCurrentProcess(), HANDLE(h), GetCurrentProcess(), &mut out, 0, true, DUPLICATE_SAME_ACCESS)
            .map_err(|e| err("Couldn't pass the standard handles to the sandbox", e))?;
        let _ = windows::Win32::Foundation::SetHandleInformation(out, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(HANDLE_FLAG_INHERIT.0));
        Ok(OwnedHandle::from_raw_handle(out.0))
    }
}

/// A job whose processes all end when its last handle closes, and which none of them may leave.
fn kill_on_close_job() -> Result<OwnedHandle, String> {
    use windows::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    unsafe {
        let job = CreateJobObjectW(None, None).map_err(|e| err("Couldn't create the sandbox's job", e))?;
        let job = OwnedHandle::from_raw_handle(job.0);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            HANDLE(job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| err("Couldn't set up the sandbox's job", e))?;
        Ok(job)
    }
}

/// Starts `launch` inside the container whose SID is `container`. The child inherits only its three
/// standard handles. It starts suspended, joins a kill-on-close job of its own (nested in this
/// process's sandbox job, so it's in both), and only then runs: nothing it starts can be outside.
pub fn spawn(container: &Sid, launch: &Launch) -> Result<Child, String> {
    let job = kill_on_close_job()?;
    let handles = [dup_inheritable(launch.stdio.stdin)?, dup_inheritable(launch.stdio.stdout)?, dup_inheritable(launch.stdio.stderr)?];
    // The handle list can't name the same handle twice; duplicates are distinct handles, so it can't.
    let raw: Vec<HANDLE> = handles.iter().map(|h| HANDLE(h.as_raw_handle())).collect();
    let mut caps: Vec<SID_AND_ATTRIBUTES> = launch.capabilities.iter().map(|c| SID_AND_ATTRIBUTES { Sid: c.psid(), Attributes: 0x4 /* SE_GROUP_ENABLED */ }).collect();
    let sc = SECURITY_CAPABILITIES {
        AppContainerSid: container.psid(),
        Capabilities: if caps.is_empty() { std::ptr::null_mut() } else { caps.as_mut_ptr() },
        CapabilityCount: caps.len() as u32,
        Reserved: 0,
    };
    unsafe {
        let mut size = 0usize;
        let _ = InitializeProcThreadAttributeList(None, 2, None, &mut size);
        let mut buf = vec![0u8; size];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr() as *mut c_void);
        InitializeProcThreadAttributeList(Some(list), 2, None, &mut size).map_err(|e| err("Couldn't prepare the sandbox", e))?;
        let result = (|| {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                Some(&sc as *const _ as *const c_void),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                None,
                None,
            )
            .map_err(|e| err("Couldn't prepare the sandbox", e))?;
            UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize, Some(raw.as_ptr() as *const c_void), std::mem::size_of_val(&raw[..]), None, None)
                .map_err(|e| err("Couldn't prepare the sandbox", e))?;
            let mut si = STARTUPINFOEXW::default();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = raw[0];
            si.StartupInfo.hStdOutput = raw[1];
            si.StartupInfo.hStdError = raw[2];
            si.lpAttributeList = list;
            let mut cmd: Vec<u16> = launch.command_line.encode_utf16().chain(std::iter::once(0)).collect();
            let env = env_block(launch.env);
            let mut pi = PROCESS_INFORMATION::default();
            CreateProcessW(
                &HSTRING::from(launch.program.as_os_str()),
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                true,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                Some(env.as_ptr() as *const c_void),
                &HSTRING::from(launch.cwd.as_os_str()),
                &si.StartupInfo,
                &mut pi,
            )
            .map_err(|e| err(&format!("Couldn't start {} in the sandbox", launch.program.display()), e))?;
            let process = OwnedHandle::from_raw_handle(pi.hProcess.0);
            if let Err(e) = windows::Win32::System::JobObjects::AssignProcessToJobObject(HANDLE(job.as_raw_handle()), pi.hProcess) {
                let _ = windows::Win32::System::Threading::TerminateProcess(pi.hProcess, 1);
                let _ = CloseHandle(pi.hThread);
                return Err(err("Couldn't put the sandbox in its job", e));
            }
            windows::Win32::System::Threading::ResumeThread(pi.hThread);
            let _ = CloseHandle(pi.hThread);
            Ok(Child { process, _job: Some(job), pid: pi.dwProcessId })
        })();
        DeleteProcThreadAttributeList(list);
        drop(handles);
        result
    }
}

/// Whether this process runs inside an AppContainer.
pub fn in_app_container() -> bool {
    use windows::Win32::Security::{GetTokenInformation, TokenIsAppContainer, TOKEN_QUERY};
    use windows::Win32::System::Threading::OpenProcessToken;
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut is_ac = 0u32;
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenIsAppContainer, Some(&mut is_ac as *mut u32 as *mut c_void), 4, &mut len).is_ok();
        let _ = CloseHandle(token);
        ok && is_ac != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_arguments_like_commandlinetoargvw() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("two words"), "\"two words\"");
        assert_eq!(quote_arg(r#"say "hi""#), r#""say \"hi\"""#);
        // Backslashes double only before a quote (and before the closing quote).
        assert_eq!(quote_arg(r"C:\Program Files\x\"), r#""C:\Program Files\x\\""#);
        assert_eq!(quote_arg(r"C:\dir\file"), r"C:\dir\file");
    }

    #[test]
    fn env_block_is_sorted_and_double_terminated() {
        let env = vec![("b".to_string(), "2".to_string()), ("A".to_string(), "1".to_string())];
        let block = env_block(&env);
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "A=1\0b=2\0\0");
        assert_eq!(String::from_utf16(&env_block(&[])).unwrap(), "\0\0");
    }

    #[test]
    fn read_write_never_includes_changing_permissions() {
        const WRITE_DAC: u32 = 0x0004_0000;
        const WRITE_OWNER: u32 = 0x0008_0000;
        assert_eq!(Access::ReadWrite.mask() & (WRITE_DAC | WRITE_OWNER), 0);
        assert_eq!(Access::Read.mask() & 0x0002, 0, "read has no FILE_WRITE_DATA");
        assert_eq!(Access::Traverse.mask() & 0x0002, 0);
        assert_eq!(Access::ReadWrite.mask() & 0x0040, 0, "no FILE_DELETE_CHILD: a deny below a writable folder holds");
    }

    #[test]
    fn container_sids_are_derived_from_the_name() {
        let a = sid_for("Keylo.UnitTest.Derive").unwrap().to_string_sid();
        let b = sid_for("Keylo.UnitTest.Derive").unwrap().to_string_sid();
        assert!(a.starts_with("S-1-15-2-"), "{a}");
        assert_eq!(a, b);
        assert_ne!(a, sid_for("Keylo.UnitTest.Other").unwrap().to_string_sid());
    }
}
