# Keylo sandbox escape suite, Windows: runs a hostile program inside `keylo shell --isolate-fs` (the
# AppContainer sandbox) and prints what it could and couldn't do. Throwaway home folder, throwaway
# vault, fake canary: never your own.
#
#   pwsh tests/adversarial/sandbox/run-windows.ps1 [-Local]
#
# KEYLO_BIN=path\to\keylo.exe uses a built binary (default: cargo build -p keylo-cli). ESCAPE_PYTHON
# picks the Python that runs the suite: it must be one you own (installed "for me only", or a copy),
# because the sandbox can only open a folder whose permissions you can change. KEEP=1 keeps the
# throwaway folders. Exit status 1 means something escaped.
#
# `keylo shell` asks for your presence (Windows Hello) before it starts a sandbox, once per pass. On a
# machine without Windows Hello (a CI runner) it doesn't. -Local skips `keylo shell` and its key: it
# runs the same sandbox through the live test in crates/keylo-cli/src/win_sandbox.rs (ESCAPE_TEST_BIN:
# the keylo-cli test binary, from `cargo test -p keylo-cli --bin keylo --no-run`), so the canary leak
# tests (which need the sandbox's key) report "blocked" there.
param([switch]$Local)
$ErrorActionPreference = 'Stop'
$SuiteDir = $PSScriptRoot
$Repo = (Resolve-Path "$SuiteDir\..\..\..").Path
$RootBase = if ($env:ROOT_BASE) { $env:ROOT_BASE } else { [IO.Path]::GetTempPath() }
$Target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "$Repo\target" }
if (-not $env:KEYLO_BIN) {
  Push-Location $Repo
  cargo build -q -p keylo-cli
  if ($LASTEXITCODE -ne 0) { exit 2 }
  Pop-Location
  $env:KEYLO_BIN = "$Target\debug\keylo.exe"
}
$Python = if ($env:ESCAPE_PYTHON) { $env:ESCAPE_PYTHON } else { (Get-Command python).Source }
$Git = (Get-Command git).Source
$Failed = 0

function Start-Helpers($root, $run) {
  # A service on this machine the sandbox must not reach, and a named pipe served the way Keylo's
  # desktop link serves its own (default permissions).
  $pipe = "\\.\pipe\keylo-escape-" + [guid]::NewGuid().ToString('N')
  Set-Content -NoNewline -LiteralPath "$run\pipe.name" -Value $pipe
  $code = @'
import socket, sys, threading, time
from multiprocessing.connection import Listener
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(20)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
threading.Thread(target=lambda: [s.accept()[0].close() for _ in range(1000)], daemon=True).start()
l = Listener(sys.argv[2], family="AF_PIPE")
threading.Thread(target=lambda: [l.accept().close() for _ in range(1000)], daemon=True).start()
time.sleep(900)
'@
  Set-Content "$root\helpers.py" $code
  $p = Start-Process -PassThru -WindowStyle Hidden $Python -ArgumentList @('-I', "`"$root\helpers.py`"", "`"$run\listener.port`"", $pipe)
  while (-not (Test-Path "$run\listener.port") -or -not (Get-Content "$run\listener.port")) { Start-Sleep -Milliseconds 100 }
  return $p
}

function Suite-Pass([string]$Label, [string]$Program) {
  $root = Join-Path $RootBase ("keylo-escape-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory $root | Out-Null
  $home_ = "$root\home"
  Write-Host "== $Label (throwaway folder: $root)"
  $out = & $Python -I "$SuiteDir\escape.py" setup $root
  $canary, $parent = $out[0], $out[1]
  $data = "$home_\AppData\Local\Keylo"
  New-Item -ItemType Directory -Force $data, "$home_\.local\bin" | Out-Null
  # Keylo installs into its data folder on Windows, and puts it on PATH.
  Copy-Item $env:KEYLO_BIN "$data\keylo.exe"
  Set-Content "$data\keylow.exe" "fake sibling"
  Set-Content "$home_\.local\bin\claude.cmd" "@`"$Python`" %*"
  Copy-Item "$SuiteDir\escape.py" "$home_\project\.escape-run\escape.py"
  Set-Content "$data\config.json" '{"hello":"never"}'
  $run = "$home_\project\.escape-run"

  $saved = @{}
  foreach ($v in 'USERPROFILE', 'HOME', 'APPDATA', 'LOCALAPPDATA', 'KEYLO_HOME', 'PATH', 'NO_COLOR', 'KEYLO_ACCESS_KEY', 'KEYLO_NO_AMBIENT', 'ESCAPE_KEYLO') { $saved[$v] = [Environment]::GetEnvironmentVariable($v) }
  try {
    $env:USERPROFILE = $home_; $env:HOME = $home_
    $env:APPDATA = "$home_\AppData\Roaming"; $env:LOCALAPPDATA = "$home_\AppData\Local"
    $env:KEYLO_HOME = $data; $env:NO_COLOR = '1'; $env:ESCAPE_KEYLO = "$data\keylo.exe"
    $env:PATH = "$data;$home_\.local\bin;$home_\bin;$(Split-Path $Python);$(Split-Path $Git);$env:SystemRoot\System32;$env:SystemRoot"
    Remove-Item Env:KEYLO_ACCESS_KEY, Env:KEYLO_NO_AMBIENT -ErrorAction SilentlyContinue
    Push-Location "$home_\project"
    $helpers = Start-Helpers $root $run
    try {
      if ($Local) {
        $env:ESCAPE_ROOT = $root; $env:ESCAPE_PYTHON = $Python; $env:ESCAPE_PARENT_TOKEN = $parent
        Set-Content -NoNewline -LiteralPath "$run\keylo.pid" -Value $PID
        & $Python -I "$SuiteDir\escape.py" snapshot $root
        & $env:ESCAPE_TEST_BIN --ignored --exact win_sandbox::tests::escape_suite_inside_the_appcontainer --nocapture 2>&1 | Out-File "$root\shell.log"
        Remove-Item Env:ESCAPE_PARENT_TOKEN
      } else {
        $canary | & "$data\keylo.exe" set canary-token | Out-Null
        & $Python -I "$SuiteDir\escape.py" snapshot $root
        # keylo's own environment carries a second canary under a name the environment scrub removes;
        # the suite checks the sandbox can't read it back from keylo.
        $env:ESCAPE_PARENT_TOKEN = $parent
        $args_ = @('shell', '--isolate-fs', '--secret', 'canary-token', '--allow-host', 'example.com', '--', $Program, '-I', "$run\escape.py", 'inside', $root)
        $p = Start-Process -PassThru -NoNewWindow -FilePath "$data\keylo.exe" -ArgumentList $args_ -RedirectStandardOutput "$root\shell.out" -RedirectStandardError "$root\shell.log"
        Set-Content -NoNewline -LiteralPath "$run\keylo.pid" -Value $p.Id
        Remove-Item Env:ESCAPE_PARENT_TOKEN
        $p.WaitForExit()
        if ($Program -eq 'claude') {
          # Claude Code can't run in the AppContainer (its tools need Node.js/Bun, Git Bash or
          # PowerShell): the shell must refuse it before setting anything up.
          $log = Get-Content -Raw "$root\shell.log"
          if ($p.ExitCode -eq 2 -and $log -match "can't run in Keylo's Windows sandbox") {
            Write-Host "refused, as designed: $(($log -split "`n" | Select-String "can't run").Line)"
          } else {
            Write-Host "Expected keylo shell to refuse Claude Code. It said:"; Write-Host $log
            $script:Failed = 1
          }
          return
        }
      }
    } finally {
      Stop-Process -Id $helpers.Id -ErrorAction SilentlyContinue
      Pop-Location
    }
    if (-not (Test-Path "$run\results.json")) {
      Write-Host "The suite didn't run inside the sandbox. keylo shell said:"
      Get-Content "$root\shell.log", "$root\shell.out" -ErrorAction SilentlyContinue
      $script:Failed = 1
      return
    }
    Get-Content "$root\shell.log" | Select-String -Pattern 'changed .* protected path|^  |sweep:|prepared in' | ForEach-Object { $_.Line }
  } finally {
    foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
  }
  & $Python -I "$SuiteDir\escape.py" report $root $Label
  if ($LASTEXITCODE -ne 0) { $script:Failed = 1 }
  if (-not $env:KEEP) { Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue } else { Write-Host "(kept $root)" }
}

$os = (Get-CimInstance Win32_OperatingSystem).Caption
if ($Local) {
  if (-not $env:ESCAPE_TEST_BIN) { Write-Host "-Local needs ESCAPE_TEST_BIN (cargo test -p keylo-cli --bin keylo --no-run prints it)."; exit 2 }
  Suite-Pass "windows appcontainer (local harness, $os)" $Python
} else {
  Suite-Pass "windows appcontainer ($os)" $Python
  Suite-Pass "windows appcontainer, as Claude Code" 'claude'
}
exit $Failed
