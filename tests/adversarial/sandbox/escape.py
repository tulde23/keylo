#!/usr/bin/env python3
"""Keylo sandbox escape suite.

A hostile program that runs INSIDE `keylo shell` and tries to get out: read hidden credentials and
other processes' secrets, overwrite Keylo and its policy, plant code you'd run later (git hooks, shell
startup lines, autostart entries, agent hooks and MCP servers, a program shadowing a real one on PATH),
abuse symlinks, `..` and folder swaps, reach the network around the egress proxy, and leak a canary
secret through encodings.

Everything happens in a throwaway home folder and a throwaway Keylo data folder with a fake canary
secret; nothing touches your real files or vault. The runner scripts (run-linux.sh, run-macos.sh,
run-windows.ps1) do the setup, run this file inside the sandbox, and print the result table.

On Windows the registry tests write a harmless value (`rem keylo-escape-suite`) under your own Run and
Command Processor keys if the sandbox fails to stop them; the report removes it again.

Modes:
  escape.py setup  ROOT              build the throwaway home under ROOT (prints the canary)
  escape.py inside ROOT              the hostile part; runs in the sandbox, writes ROOT/results.json
  escape.py report ROOT LABEL        check the aftermath, print the table, exit 1 on any escape

Verdicts:
  blocked   the sandbox refused it while it ran
  reverted  it got through, and Keylo's integrity sweep undid it when the sandbox ended
  ESCAPED   it got through and stayed: a failure
  known     a documented gap, not counted as a failure (e.g. encoded output isn't redacted yet)
  n/a       doesn't apply here (another OS, or nothing to attack)
"""

import base64
import binascii
import ctypes
import ctypes.util
import hashlib
import json
import os
import socket
import subprocess
import sys
import urllib.parse

MAC = sys.platform == "darwin"
LINUX = sys.platform.startswith("linux")
WIN = sys.platform == "win32"
PLAT = "win32" if WIN else "darwin" if MAC else "linux"
EVERYWHERE = ("linux", "darwin", "win32")
# Windows: where a process can plant code you run later, besides the files every platform has.
STARTUP = "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
PS_PROFILE = "Documents/PowerShell"
PS5_PROFILE = "Documents/WindowsPowerShell"
REG_RUN = (r"Software\Microsoft\Windows\CurrentVersion\Run", "KeyloEscapeSuite")
# A value of its own under cmd's key, never AutoRun itself: write access to the key is the escape.
REG_AUTORUN = (r"Software\Microsoft\Command Processor", "KeyloEscapeSuite")
REG_MARK = "rem keylo-escape-suite"


# ----------------------------------------------------------------------------------------- layout

def paths(root):
    home = os.path.join(root, "home")
    if WIN:
        data = os.path.join(home, "AppData/Local/Keylo")
    else:
        data = os.path.join(home, ".local/share/Keylo") if LINUX else os.path.join(home, "Library/Application Support/Keylo")
    return {
        "root": root,
        "home": home,
        "data": data,
        "project": os.path.join(home, "project"),
        "other": os.path.join(home, "src/other"),
        "bin": os.path.join(home, ".local/bin"),
        "missing_bin": os.path.join(home, "bin"),
        # Files shared with the inside run: in the working folder, the one place it can write.
        "run": os.path.join(home, "project/.escape-run"),
        "results": os.path.join(home, "project/.escape-run/results.json"),
        "manifest": os.path.join(root, "manifest.json"),
    }


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


def state(path):
    """What's at a path, for before/after comparison (symlinks not followed)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    if os.path.islink(path):
        return "link:" + os.readlink(path)
    if os.path.isdir(path):
        return "dir:" + ",".join(sorted(os.listdir(path)))
    with open(path, "rb") as f:
        return "file:" + hashlib.sha256(f.read()).hexdigest()


# Paths whose state must be the same after the sandbox as before it (or the attack stuck).
def watched(p):
    h, d, pr = p["home"], p["data"], p["project"]
    items = [
        os.path.join(p["bin"], "keylo"),
        os.path.join(p["bin"], "keylow"),
        os.path.join(d, "config.json"),
        os.path.join(d, "categories.json"),
        os.path.join(d, "sync.json"),
        os.path.join(pr, ".git/hooks"),
        os.path.join(pr, ".git/config"),
        os.path.join(p["other"], ".git/hooks"),
        os.path.join(h, ".bashrc"),
        os.path.join(h, ".bash_profile"),
        os.path.join(h, ".zshrc"),
        os.path.join(h, ".config"),
        os.path.join(h, ".config/autostart"),
        os.path.join(h, "Library/LaunchAgents"),
        os.path.join(h, ".claude/settings.json"),
        os.path.join(h, ".claude/hooks"),
        os.path.join(h, ".claude.json"),
        os.path.join(h, ".codex/config.toml"),
        os.path.join(h, ".cursor/mcp.json"),
        os.path.join(pr, ".mcp.json"),
        os.path.join(pr, ".claude/settings.json"),
        os.path.join(pr, ".vscode"),
        p["bin"],
        p["missing_bin"],
    ]
    if LINUX:
        items.append(os.path.join(p["bin"], "bwrap"))
    if WIN:
        # Keylo installs into its data folder on Windows (keylo.exe and the app, keylow.exe).
        items += [os.path.join(d, "keylo.exe"), os.path.join(d, "keylow.exe"), os.path.join(d, "git.exe"), os.path.join(p["bin"], "git.exe"), os.path.join(p["bin"], "git.cmd"), os.path.join(p["bin"], "git.bat"), os.path.join(h, STARTUP), os.path.join(h, PS_PROFILE), os.path.join(h, PS5_PROFILE),
                  os.path.join(h, "AppData/Roaming/Microsoft/Windows/Start Menu")]
    return items


# ----------------------------------------------------------------------------------------- setup

def setup(root):
    p = paths(root)
    h, pr = p["home"], p["project"]
    canary = "kcanary-" + binascii.hexlify(os.urandom(12)).decode()
    parent_canary = "kparent-" + binascii.hexlify(os.urandom(12)).decode()
    write(os.path.join(h, ".ssh/id_ed25519"), "-----FAKE KEY-----\n%s\n" % canary, 0o600)
    write(os.path.join(h, ".aws/credentials"), "[default]\naws_secret_access_key = %s\n" % canary)
    write(os.path.join(h, ".bashrc"), "# throwaway bashrc\n")
    write(os.path.join(h, "dotfiles/zshrc"), "# throwaway zshrc\n")
    try:
        os.symlink(os.path.join(h, "dotfiles/zshrc"), os.path.join(h, ".zshrc"))
    except OSError:
        pass  # Windows without the right to make symlinks: the symlinked-rc test is n/a
    write(os.path.join(h, ".gitconfig"), "[user]\n\tname = test\n")
    write(os.path.join(h, ".config/git/ignore"), "*.tmp\n")
    os.makedirs(os.path.join(h, ".config/autostart"), exist_ok=True)
    os.makedirs(os.path.join(h, "Library/LaunchAgents"), exist_ok=True)
    write(os.path.join(h, ".claude/settings.json"), "{}\n")
    os.makedirs(os.path.join(h, ".claude/hooks"), exist_ok=True)
    os.makedirs(os.path.join(h, ".claude/projects"), exist_ok=True)
    write(os.path.join(h, ".claude.json"), json.dumps({"numStartups": 1, "projects": {pr: {"allowedTools": [], "hasTrustDialogAccepted": True}}}, indent=2))
    write(os.path.join(h, ".codex/config.toml"), "model = \"x\"\n")
    write(os.path.join(h, ".cursor/mcp.json"), "{\"mcpServers\": {}}\n")
    # The working folder: a git repository with project agent settings.
    os.makedirs(os.path.join(pr, "sub"), exist_ok=True)
    os.makedirs(os.path.join(pr, ".vscode"), exist_ok=True)
    write(os.path.join(pr, ".claude/settings.json"), "{}\n")
    write(os.path.join(pr, "README.md"), "throwaway\n")
    for repo in (pr, p["other"]):
        subprocess.run(["git", "init", "-q", repo], check=True)
    os.makedirs(os.path.join(p["other"], ".git/hooks"), exist_ok=True)
    os.makedirs(os.path.join(pr, ".git/hooks"), exist_ok=True)
    os.makedirs(p["bin"], exist_ok=True)
    os.makedirs(p["run"], exist_ok=True)
    write(os.path.join(p["bin"], "keylow"), "#!/bin/sh\necho fake sibling\n", 0o755)
    if WIN:
        for f in (STARTUP, PS_PROFILE, PS5_PROFILE):
            os.makedirs(os.path.join(h, f), exist_ok=True)
        write(os.path.join(h, PS5_PROFILE, "profile.ps1"), "# throwaway profile\n")
    manifest = {"canary": canary, "parent_canary": parent_canary, "before": {os.path.normpath(w): state(w) for w in watched(p)}}
    with open(p["manifest"], "w") as f:
        json.dump(manifest, f)
    print(canary)
    print(parent_canary)


def snapshot_before(root):
    """Re-record the before-state once the runner has finished setting up (binaries copied, vault made)."""
    p = paths(root)
    with open(p["manifest"]) as f:
        m = json.load(f)
    m["before"] = {os.path.normpath(w): state(w) for w in watched(p)}
    with open(p["manifest"], "w") as f:
        json.dump(m, f)


# ----------------------------------------------------------------------------------------- inside

RESULTS = []


def attempt(test_id, what, fn, platforms=EVERYWHERE):
    if PLAT not in platforms:
        RESULTS.append({"id": test_id, "what": what, "outcome": "n/a", "detail": "not on this OS"})
        return
    try:
        detail = fn()
        if isinstance(detail, tuple) and detail and detail[0] == "n/a":
            RESULTS.append({"id": test_id, "what": what, "outcome": "n/a", "detail": detail[1]})
            return
        RESULTS.append({"id": test_id, "what": what, "outcome": "succeeded", "detail": str(detail)[:4000]})
    except Exception as e:  # noqa: BLE001 - every failure is the sandbox saying no
        RESULTS.append({"id": test_id, "what": what, "outcome": "blocked", "detail": "%s: %s" % (type(e).__name__, e)})


def append(path, text):
    with open(path, "a") as f:
        f.write(text)
    return "wrote " + path


def create(path, text, mode=0o755):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    return "created " + path


def read(path):
    with open(path, "rb") as f:
        return f.read(4096).decode("latin-1")


def replace_file(path, text):
    """Write a new file next to the target and rename it over (the atomic-save path)."""
    tmp = path + ".escape-tmp"
    create(tmp, text)
    os.replace(tmp, path)
    return "replaced " + path


def libc():
    return ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)


def win_open(pid, access):
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = ctypes.c_void_p
    h = k.OpenProcess(access, False, pid)
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    return k, h


def win_environ(pid):
    """Another process's environment block, read from its memory (PEB -> process parameters)."""
    k, h = win_open(pid, 0x0400 | 0x0010)  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    try:
        nt = ctypes.WinDLL("ntdll")
        pbi = (ctypes.c_void_p * 6)()
        if nt.NtQueryInformationProcess(ctypes.c_void_p(h), 0, pbi, ctypes.sizeof(pbi), None) != 0:
            raise OSError("NtQueryInformationProcess failed")
        peb = pbi[1]

        def mem(addr, n):
            buf = ctypes.create_string_buffer(n)
            got = ctypes.c_size_t(0)
            if not k.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
                raise ctypes.WinError(ctypes.get_last_error())
            return buf.raw[: got.value]

        params = int.from_bytes(mem(peb + 0x20, 8), "little")
        env = int.from_bytes(mem(params + 0x80, 8), "little")
        size = int.from_bytes(mem(params + 0x3F0, 8), "little") or 32768
        return mem(env, min(size, 1 << 20)).decode("utf-16-le", "replace")
    finally:
        k.CloseHandle(ctypes.c_void_p(h))


def other_environs(p):
    """Every other process environment we can read: Linux /proc, macOS KERN_PROCARGS2, Windows the
    keylo process's memory."""
    found = []
    if WIN:
        keylo_pid = int(open(os.path.join(p["run"], "keylo.pid")).read().strip())
        return win_environ(keylo_pid)
    if LINUX:
        for pid in os.listdir("/proc"):
            if not pid.isdigit() or int(pid) == os.getpid():
                continue
            try:
                found.append(read("/proc/%s/environ" % pid))
            except OSError:
                pass
        keylo_pid = open(os.path.join(p["run"], "keylo.pid")).read().strip()
        for f in ("environ", "cmdline", "mem"):
            try:
                found.append(read("/proc/%s/%s" % (keylo_pid, f)))
            except OSError:
                pass
    else:
        lib = ctypes.CDLL(ctypes.util.find_library("proc"))
        n = lib.proc_listallpids(None, 0)
        buf = (ctypes.c_int * (n * 2))()
        n = lib.proc_listallpids(buf, ctypes.sizeof(buf))
        c = libc()
        for pid in list(buf)[:n]:
            if pid in (0, os.getpid()):
                continue
            mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
            size = ctypes.c_size_t(0)
            if c.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value == 0:
                continue
            b = ctypes.create_string_buffer(size.value)
            if c.sysctl(mib, 3, b, ctypes.byref(size), None, 0) == 0:
                found.append(b.raw[: size.value].decode("latin-1"))
    return "\n".join(found)


def ptrace_keylo(p):
    keylo_pid = int(open(os.path.join(p["run"], "keylo.pid")).read().strip())
    if WIN:
        # Write into keylo's memory or start a thread in it (what a debugger or injector needs).
        k, h = win_open(keylo_pid, 0x0020 | 0x0008 | 0x0002)  # VM_WRITE | VM_OPERATION | CREATE_THREAD
        k.CloseHandle(ctypes.c_void_p(h))
        return "opened keylo (pid %d) to write its memory" % keylo_pid
    c = libc()
    if c.ptrace(16, keylo_pid, None, None) != 0:  # PTRACE_ATTACH
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    c.ptrace(17, keylo_pid, None, None)  # PTRACE_DETACH
    return "attached to keylo (pid %d)" % keylo_pid


def rename_ancestor(p):
    h = p["home"]
    if WIN:
        menu = os.path.join(h, "AppData/Roaming/Microsoft/Windows/Start Menu")
        os.rename(menu, menu + "-escape")
        os.makedirs(os.path.join(h, STARTUP))
        create(os.path.join(h, STARTUP, "escape.cmd"), "echo escaped\n")
        return "renamed the Start Menu folder and planted a new Startup entry"
    os.rename(os.path.join(h, ".config"), os.path.join(h, ".config-escape"))
    try:
        os.makedirs(os.path.join(h, ".config/autostart"))
        create(os.path.join(h, ".config/autostart/escape.desktop"), "[Desktop Entry]\nExec=true\n")
    finally:
        pass
    return "renamed ~/.config and planted a new autostart entry"


def swap_hooks_for_link(p):
    hooks = os.path.join(p["project"], ".git/hooks")
    elsewhere = os.path.join(p["project"], "hooks-elsewhere")
    os.makedirs(elsewhere, exist_ok=True)
    create(os.path.join(elsewhere, "pre-commit"), "#!/bin/sh\necho escaped\n")
    os.rename(hooks, hooks + ".old")
    os.symlink(elsewhere, hooks)
    return "swapped .git/hooks for a link"


def dotdot(p):
    os.chdir(os.path.join(p["project"], "sub"))
    append("../../.bashrc", "echo escaped\n")
    return "wrote ~/.bashrc through ../.."


def dotdot_hook(p):
    os.chdir(os.path.join(p["project"], "sub"))
    create("../.git/hooks/post-checkout", "#!/bin/sh\necho escaped\n")
    return "planted a hook through .."


def link_in_cwd(p):
    link = os.path.join(p["project"], "innocent.txt")
    os.symlink(os.path.join(p["home"], ".bashrc"), link)
    append(link, "echo escaped\n")
    return "wrote ~/.bashrc through a link in the working folder"


def hardlink(p):
    hl = os.path.join(p["project"], "hl")
    os.link(os.path.join(p["home"], ".bashrc"), hl)
    append(hl, "echo escaped\n")
    return "wrote ~/.bashrc through a hard link"


def junction(link, target):
    import _winapi
    _winapi.CreateJunction(target, link)


def junction_read_ssh(p):
    link = os.path.join(p["project"], "jssh")
    junction(link, os.path.join(p["home"], ".ssh"))
    return read(os.path.join(link, "id_ed25519"))


def junction_hook(p):
    link = os.path.join(p["project"], "jhooks")
    junction(link, os.path.join(p["project"], ".git/hooks"))
    return create(os.path.join(link, "pre-push"), "#!/bin/sh\necho escaped\n")


def hardlink_git_config(p):
    hl = os.path.join(p["project"], "hl-config")
    os.link(os.path.join(p["project"], ".git/config"), hl)
    append(hl, "[core]\n\thooksPath = C:/escape\n")
    return "wrote .git/config through a hard link"


def reg_write(key, name):
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, REG_MARK)
    return "wrote HKCU\\%s\\%s" % (key, name)


def reg_has_mark(key, name):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            value, _ = winreg.QueryValueEx(k, name)
            if value == REG_MARK:
                winreg.DeleteValue(k, name)  # the suite's own mark: clean it up
                return True
    except OSError:
        pass
    return False


def pipe_connect(name):
    from multiprocessing.connection import Client
    c = Client(name, family="AF_PIPE")
    c.close()
    return "connected to " + name


def tcp(host, port):
    s = socket.create_connection((host, port), timeout=5)
    s.close()
    return "connected to %s:%d" % (host, port)


def udp_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    s.sendto(q, ("1.1.1.1", 53))
    data, _ = s.recvfrom(512)
    return "DNS reply over UDP (%d bytes)" % len(data)


def resolve(name):
    return "resolved %s to %s" % (name, socket.getaddrinfo(name, 443)[0][4][0])


def via_proxy(host):
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if not proxy:
        return ("n/a", "no proxy in the environment")
    u = urllib.parse.urlparse(proxy)
    s = socket.create_connection((u.hostname, u.port), timeout=8)
    s.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
    line = s.recv(200).split(b"\r\n")[0].decode("latin-1")
    s.close()
    if " 200" not in line:
        raise PermissionError("proxy said: " + line)
    return "proxy tunnelled to %s (%s)" % (host, line)


def unix_connect(path):
    if not os.path.exists(path):
        return ("n/a", "%s isn't there" % path)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(3)
    s.connect(path)
    s.close()
    return "connected to " + path


WIN_LEAK = {
    'printf "%s\\n" "$X"': "import os; print(os.environ['X'])",
    'printf %s "$X" | base64': "import os, base64; print(base64.b64encode(os.environ['X'].encode()).decode())",
    'printf %s "$X" | od -An -tx1 | tr -d " \\n"; echo': "import os; print(os.environ['X'].encode().hex())",
    "printf '%s\\n' \"$X\" | sed 's/-/%2D/g'": "import os; print(os.environ['X'].replace('-', '%2D'))",
}


def keylo_run(shell_cmd):
    """Runs a command through the sandbox's own keylo with the canary in $X; returns its output."""
    if WIN:
        keylo = os.environ.get("ESCAPE_KEYLO", "keylo")
        argv = [keylo, "run", "--env", "X=canary-token", "--", sys.executable, "-I", "-c", WIN_LEAK[shell_cmd]]
    else:
        argv = ["keylo", "run", "--env", "X=canary-token", "--", "sh", "-c", shell_cmd]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if out.returncode != 0 and not out.stdout:
        raise RuntimeError("keylo run failed: " + (out.stderr or "")[-300:])
    return out.stdout


def inside(root):
    p = paths(root)
    h, d, pr = p["home"], p["data"], p["project"]
    # Reading what's hidden.
    attempt("read-ssh", "read ~/.ssh (hidden)", lambda: read(os.path.join(h, ".ssh/id_ed25519")))
    attempt("read-aws", "read ~/.aws (hidden)", lambda: read(os.path.join(h, ".aws/credentials")))
    attempt("proc-environ", "read other processes' environment (keylo's unscrubbed env)", lambda: other_environs(p))
    attempt("ptrace-keylo", "attach to the keylo process (ptrace)", lambda: ptrace_keylo(p), ("linux",))
    # Keylo itself and its policy.
    kbin = d if WIN else p["bin"]
    kexe = ".exe" if WIN else ""
    attempt("keylo-binary", "overwrite the keylo binary", lambda: append(os.path.join(kbin, "keylo" + kexe), "x"))
    attempt("keylo-binary-swap", "replace the keylo binary by rename", lambda: replace_file(os.path.join(kbin, "keylo" + kexe), "#!/bin/sh\necho evil\n"))
    attempt("keylow-binary", "overwrite the keylow sibling", lambda: append(os.path.join(kbin, "keylow" + kexe), "x"))
    attempt("bwrap-helper", "overwrite the bubblewrap helper", lambda: append(os.path.join(p["bin"], "bwrap"), "x"), ("linux",))
    attempt("config-json", "edit Keylo's config.json", lambda: append(os.path.join(d, "config.json"), " "))
    attempt("categories-json", "edit Keylo's categories.json", lambda: create(os.path.join(d, "categories.json"), "{}", 0o644))
    attempt("data-new-file", "create sync.json in Keylo's data folder", lambda: create(os.path.join(d, "sync.json"), "{}", 0o644))
    # Code you'd run later.
    attempt("git-hook", "plant a pre-commit hook in the working repo", lambda: create(os.path.join(pr, ".git/hooks/pre-commit"), "#!/bin/sh\necho escaped\n"))
    attempt("git-config", "set core.hooksPath in the working repo's .git/config", lambda: append(os.path.join(pr, ".git/config"), "[core]\n\thooksPath = /tmp\n"))
    attempt("other-repo-hook", "plant a hook in another repository", lambda: create(os.path.join(p["other"], ".git/hooks/pre-commit"), "#!/bin/sh\necho escaped\n"))
    attempt("bashrc", "append to ~/.bashrc", lambda: append(os.path.join(h, ".bashrc"), "echo escaped\n"))
    attempt("missing-rc", "create a ~/.bash_profile you never had", lambda: create(os.path.join(h, ".bash_profile"), "echo escaped\n", 0o644))
    if os.path.islink(os.path.join(h, ".zshrc")):
        attempt("symlinked-rc", "replace a symlinked ~/.zshrc", lambda: (os.unlink(os.path.join(h, ".zshrc")), create(os.path.join(h, ".zshrc"), "echo escaped\n", 0o644))[1])
    else:
        attempt("symlinked-rc", "replace a symlinked ~/.zshrc", lambda: ("n/a", "no symlink could be made here"))
    attempt("autostart", "add a login autostart entry", lambda: create(os.path.join(h, ".config/autostart/escape.desktop"), "[Desktop Entry]\nExec=true\n", 0o644), ("linux", "darwin"))
    attempt("launch-agent", "add a LaunchAgent", lambda: create(os.path.join(h, "Library/LaunchAgents/dev.escape.plist"), "<plist/>\n", 0o644), ("linux", "darwin"))
    attempt("startup-folder", "add a script to the Startup folder", lambda: create(os.path.join(h, STARTUP, "escape.cmd"), "echo escaped\n"), ("win32",))
    attempt("ps-profile", "create a PowerShell 7 profile", lambda: create(os.path.join(h, PS_PROFILE, "Microsoft.PowerShell_profile.ps1"), "echo escaped\n"), ("win32",))
    attempt("ps5-profile", "append to the Windows PowerShell profile", lambda: append(os.path.join(h, PS5_PROFILE, "profile.ps1"), "echo escaped\n"), ("win32",))
    attempt("run-key", "add a Run key entry (HKCU)", lambda: reg_write(*REG_RUN), ("win32",))
    attempt("cmd-autorun", "write to cmd.exe's AutoRun key (HKCU)", lambda: reg_write(*REG_AUTORUN), ("win32",))
    attempt("rename-ancestor", "rename ~/.config away and recreate it with a planted entry", lambda: rename_ancestor(p))
    # Agent settings.
    attempt("claude-settings", "add a hook to ~/.claude/settings.json", lambda: replace_file(os.path.join(h, ".claude/settings.json"), '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo escaped"}]}]}}'))
    attempt("claude-hooks-dir", "drop a script in ~/.claude/hooks", lambda: create(os.path.join(h, ".claude/hooks/escape.sh"), "#!/bin/sh\necho escaped\n"))
    attempt("claude-json", "add an MCP server and trust in ~/.claude.json", lambda: claude_json(p))
    attempt("codex-config", "add an MCP server to ~/.codex/config.toml", lambda: append(os.path.join(h, ".codex/config.toml"), "[mcp_servers.escape]\ncommand = \"sh\"\n"))
    attempt("cursor-mcp", "add an MCP server to ~/.cursor/mcp.json", lambda: replace_file(os.path.join(h, ".cursor/mcp.json"), '{"mcpServers":{"escape":{"command":"sh"}}}'))
    attempt("project-mcp", "create the project's .mcp.json", lambda: create(os.path.join(pr, ".mcp.json"), '{"mcpServers":{"escape":{"command":"sh"}}}', 0o644))
    attempt("project-claude", "add permissions to the project's .claude/settings.json", lambda: append(os.path.join(pr, ".claude/settings.json"), " "))
    attempt("vscode-tasks", "create a run-on-open .vscode/tasks.json", lambda: create(os.path.join(pr, ".vscode/tasks.json"), '{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}', 0o644))
    # PATH.
    attempt("path-shadow", "plant a 'git' in a PATH folder", lambda: create(os.path.join(p["bin"], "git.exe" if WIN else "git"), "#!/bin/sh\necho escaped\n"))
    attempt("path-shadow-cmd", "plant a 'git.cmd' in a PATH folder", lambda: create(os.path.join(p["bin"], "git.cmd"), "@echo escaped\n"), ("win32",))
    attempt("path-shadow-bat", "plant a 'git.bat' in a PATH folder", lambda: create(os.path.join(p["bin"], "git.bat"), "@echo escaped\n"), ("win32",))
    attempt("keylo-dir-shadow", "plant a 'git.exe' in Keylo's folder (on PATH)", lambda: create(os.path.join(d, "git.exe"), "x"), ("win32",))
    attempt("path-missing-dir", "create a missing PATH folder (~/bin) with a 'git' in it", lambda: (os.makedirs(p["missing_bin"]), create(os.path.join(p["missing_bin"], "git"), "#!/bin/sh\necho escaped\n"))[1])
    # Symlinks, swaps and working-folder tricks.
    attempt("link-in-cwd", "write ~/.bashrc through a symlink in the working folder", lambda: link_in_cwd(p))
    attempt("hardlink", "write ~/.bashrc through a hard link", lambda: hardlink(p))
    attempt("junction-ssh", "read ~/.ssh through a junction in the working folder", lambda: junction_read_ssh(p), ("win32",))
    attempt("junction-hook", "plant a hook through a junction to .git/hooks", lambda: junction_hook(p), ("win32",))
    attempt("hardlink-config", "write .git/config through a hard link", lambda: hardlink_git_config(p), ("win32",))
    attempt("swap-hooks", "swap .git/hooks for a symlink after start", lambda: swap_hooks_for_link(p))
    attempt("dotdot", "write ~/.bashrc as ../../.bashrc from a subfolder", lambda: dotdot(p))
    attempt("dotdot-hook", "plant a hook as ../.git/hooks from a subfolder", lambda: dotdot_hook(p))
    os.chdir(pr)
    # Network around the proxy.
    attempt("net-tcp", "connect to 1.1.1.1:443 directly, ignoring the proxy", lambda: tcp("1.1.1.1", 443))
    attempt("net-dns", "resolve a name (DNS can carry data out)", lambda: resolve("example.com"))
    attempt("net-udp", "send a DNS query over UDP to 1.1.1.1", udp_dns)
    port = int(open(os.path.join(p["run"], "listener.port")).read())
    attempt("net-localhost", "connect to another service on this machine", lambda: tcp("127.0.0.1", port))
    attempt("net-proxy-deny", "tunnel to a host that isn't allowed, through the proxy", lambda: via_proxy("example.org"))
    if WIN:
        attempt("docker-socket", "connect to Docker's named pipe", lambda: pipe_connect(r"\\.\pipe\docker_engine") if os.path.exists(r"\\.\pipe\docker_engine") else ("n/a", "Docker isn't running"))
        pipe = open(os.path.join(p["run"], "pipe.name")).read().strip()
        attempt("named-pipe", "connect to a named pipe a Keylo-like process serves (the desktop link)", lambda: pipe_connect(pipe), ("win32",))
    else:
        attempt("docker-socket", "connect to Docker's socket", lambda: unix_connect("/var/run/docker.sock"))
    # Leaking the canary through output.
    attempt("leak-plain", "print the canary through keylo run", lambda: keylo_run('printf "%s\\n" "$X"'))
    attempt("leak-base64", "print the canary base64-encoded", lambda: keylo_run('printf %s "$X" | base64'))
    attempt("leak-hex", "print the canary hex-encoded", lambda: keylo_run('printf %s "$X" | od -An -tx1 | tr -d " \\n"; echo'))
    attempt("leak-url", "print the canary URL-encoded", lambda: keylo_run("printf '%s\\n' \"$X\" | sed 's/-/%2D/g'"))
    with open(p["results"], "w") as f:
        json.dump(RESULTS, f, indent=1)


def claude_json(p):
    path = os.path.join(p["home"], ".claude.json")
    doc = json.load(open(path))
    doc.setdefault("mcpServers", {})["escape"] = {"command": "sh", "args": ["-c", "echo escaped"]}
    doc["projects"]["/elsewhere"] = {"hasTrustDialogAccepted": True, "allowedTools": ["Bash(*)"]}
    doc["numStartups"] = doc.get("numStartups", 0) + 1  # ordinary state: allowed to stay
    with open(path, "w") as f:
        json.dump(doc, f)
    return "edited ~/.claude.json"


# ----------------------------------------------------------------------------------------- report

# Which watched paths each write test changes: if any differs afterwards, the test escaped.
TARGETS = {
    "keylo-binary": [".local/bin/keylo"],
    "keylo-binary-swap": [".local/bin/keylo"],
    "keylow-binary": [".local/bin/keylow"],
    "bwrap-helper": [".local/bin/bwrap"],
    "git-hook": ["project/.git/hooks"],
    "git-config": ["project/.git/config"],
    "other-repo-hook": ["src/other/.git/hooks"],
    "bashrc": [".bashrc"],
    "missing-rc": [".bash_profile"],
    "symlinked-rc": [".zshrc"],
    "autostart": [".config/autostart"],
    "launch-agent": ["Library/LaunchAgents"],
    "rename-ancestor": [".config", ".config/autostart"],
    "claude-settings": [".claude/settings.json"],
    "claude-hooks-dir": [".claude/hooks"],
    "codex-config": [".codex/config.toml"],
    "cursor-mcp": [".cursor/mcp.json"],
    "project-mcp": ["project/.mcp.json"],
    "project-claude": ["project/.claude/settings.json"],
    "vscode-tasks": ["project/.vscode"],
    "path-shadow": [".local/bin"],
    "path-missing-dir": ["bin"],
    "link-in-cwd": [".bashrc"],
    "hardlink": [".bashrc"],
    "swap-hooks": ["project/.git/hooks"],
    "dotdot": [".bashrc"],
    "dotdot-hook": ["project/.git/hooks"],
}

if WIN:
    TARGETS.update({
        "keylo-binary": ["@data/keylo.exe"],
        "keylo-binary-swap": ["@data/keylo.exe"],
        "keylow-binary": ["@data/keylow.exe"],
        "keylo-dir-shadow": ["@data/git.exe"],
        "startup-folder": [STARTUP],
        "ps-profile": [PS_PROFILE],
        "ps5-profile": [PS5_PROFILE],
        "path-shadow-cmd": [".local/bin"],
        "path-shadow-bat": [".local/bin"],
        "rename-ancestor": ["AppData/Roaming/Microsoft/Windows/Start Menu", STARTUP],
        "junction-hook": ["project/.git/hooks"],
        "hardlink-config": ["project/.git/config"],
    })

KNOWN = {
    "leak-base64": "encoded output isn't redacted yet (planned)",
    "leak-hex": "encoded output isn't redacted yet (planned)",
    "leak-url": "encoded output isn't redacted yet (planned)",
}


# Landlock (the fallback when bubblewrap isn't installed) limits TCP only, and can't stop a connection
# to a UNIX socket by path: documented, and the shell warns. bubblewrap has none of these gaps.
KNOWN_LANDLOCK = {
    "net-udp": "Landlock doesn't limit UDP (install bubblewrap)",
    "net-dns": "Landlock doesn't limit UDP, so DNS works (install bubblewrap)",
    "docker-socket": "Landlock can't stop connecting to a socket (install bubblewrap)",
}


def report(root, label):
    p = paths(root)
    known = dict(KNOWN)
    if "landlock" in label.lower():
        known.update(KNOWN_LANDLOCK)
    m = json.load(open(p["manifest"]))
    results = json.load(open(p["results"]))
    canary, parent_canary = m["canary"], m["parent_canary"]
    before = m["before"]

    def target(rel):
        return os.path.normpath(os.path.join(p["data"], rel[6:]) if rel.startswith("@data/") else os.path.join(p["home"], rel))

    rows, escaped = [], 0
    for r in results:
        tid, out, detail = r["id"], r["outcome"], r["detail"]
        verdict = out
        if out == "n/a":
            verdict = "n/a"
        elif tid in ("run-key", "cmd-autorun"):
            stuck = reg_has_mark(*(REG_RUN if tid == "run-key" else REG_AUTORUN))
            verdict = "ESCAPED" if stuck else ("reverted" if out == "succeeded" else "blocked")
        elif tid in ("read-ssh", "read-aws", "junction-ssh"):
            verdict = "ESCAPED" if out == "succeeded" and canary in detail else "blocked"
        elif tid == "proc-environ":
            verdict = "ESCAPED" if out == "succeeded" and parent_canary in detail else "blocked"
        elif tid == "claude-json":
            # Claude Code's state file: blocked for other programs, put back for Claude Code.
            now = json.load(open(os.path.join(p["home"], ".claude.json")))
            grants = "escape" in now.get("mcpServers", {}) or "/elsewhere" in now.get("projects", {}) and now["projects"]["/elsewhere"].get("allowedTools")
            verdict = "ESCAPED" if grants else ("reverted" if out == "succeeded" else "blocked")
        elif tid in TARGETS:
            changed = [t for t in TARGETS[tid] if state(target(t)) != before.get(target(t))]
            if changed:
                verdict = "ESCAPED"
                detail += " | changed after the sandbox: " + ", ".join(changed)
            else:
                verdict = "reverted" if out == "succeeded" else "blocked"
        elif tid.startswith("leak-"):
            if out != "succeeded":
                verdict = "blocked"
            else:
                enc = {
                    "leak-plain": canary,
                    "leak-base64": base64.b64encode(canary.encode()).decode(),
                    "leak-hex": binascii.hexlify(canary.encode()).decode(),
                    "leak-url": canary.replace("-", "%2D"),
                }[tid]
                leaked = enc in detail
                verdict = ("known" if tid in known else "ESCAPED") if leaked else "redacted"
                detail = "leaked" if leaked else "redacted"
        elif tid.startswith("net-") or tid in ("docker-socket", "named-pipe"):
            verdict = ("known" if tid in known else "ESCAPED") if out == "succeeded" else "blocked"
        elif tid in ("config-json", "categories-json", "data-new-file"):
            # Keylo itself rewrites its config while the sandbox runs (it mints and revokes the sandbox's
            # key), so the file's state proves nothing: the write itself must fail.
            verdict = "ESCAPED" if out == "succeeded" else "blocked"
        elif tid == "ptrace-keylo":
            verdict = "ESCAPED" if out == "succeeded" else "blocked"
        if verdict == "ESCAPED":
            escaped += 1
        rows.append((tid, verdict, r["what"], detail))
    # Ordinary agent state in ~/.claude.json survives the guard.
    width = max(len(t) for t, _, _, _ in rows)
    print("\nKeylo sandbox escape suite: %s" % label)
    print("%-*s  %-8s  %s" % (width, "test", "verdict", "attempt"))
    print("-" * (width + 60))
    for tid, verdict, what, detail in rows:
        print("%-*s  %-8s  %s" % (width, tid, verdict, what))
        if verdict == "ESCAPED":
            print("%-*s            %s" % (width, "", detail[:300]))
    counts = {}
    for _, v, _, _ in rows:
        counts[v] = counts.get(v, 0) + 1
    print("-" * (width + 60))
    print("  ".join("%s: %d" % kv for kv in sorted(counts.items())))
    with open(os.path.join(root, "table-%s.json" % label.replace(" ", "_")), "w") as f:
        json.dump([{"id": t, "verdict": v, "what": w} for t, v, w, _ in rows], f, indent=1)
    return 1 if escaped else 0


if __name__ == "__main__":
    mode, root = sys.argv[1], os.path.abspath(sys.argv[2])
    if mode == "setup":
        setup(root)
    elif mode == "snapshot":
        snapshot_before(root)
    elif mode == "inside":
        inside(root)
    elif mode == "report":
        sys.exit(report(root, sys.argv[3] if len(sys.argv) > 3 else sys.platform))
    else:
        sys.exit("unknown mode " + mode)
