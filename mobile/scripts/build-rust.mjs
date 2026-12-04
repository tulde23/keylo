#!/usr/bin/env node
/**
 * Builds Keylo's Rust core (crates/keylo-ffi) for the phone and regenerates its TypeScript bindings,
 * with uniffi-bindgen-react-native's jsi2 flavour (see keylo-rn/ubrn.config.yaml).
 *
 *   node scripts/build-rust.mjs android [--release] [--targets x86_64,arm64-v8a]
 *   node scripts/build-rust.mjs ios     [--release] [--sim]   (on a Mac; --sim: simulator only; the
 *     simulator slice is arm64 + x86_64, so the Mac needs rustup's x86_64-apple-ios target too)
 *
 * Android needs cargo-ndk and ANDROID_NDK_HOME (defaults to the newest NDK under ANDROID_HOME). On
 * Windows the MSVC environment (vcvars64) is loaded for the host build scripts if it isn't already.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const lib = join(here, '..', 'keylo-rn');
const cli = join(here, '..', 'node_modules', 'uniffi-bindgen-react-native', 'bin', 'cli.cjs');

const [platform, ...rest] = process.argv.slice(2);
if (platform !== 'android' && platform !== 'ios') {
  console.error('usage: build-rust.mjs android|ios [--release] [--targets …] [--sim]');
  process.exit(2);
}

const args = ['build', 'jsi2', platform, '--config', 'ubrn.config.yaml', '--and-generate'];
if (rest.includes('--release')) args.push('--release');
const t = rest.indexOf('--targets');
if (t >= 0 && rest[t + 1]) args.push('--targets', rest[t + 1]);
// iOS: both simulator architectures, lipo'd into one slice. ubrn's default is only the Mac's own,
// and Xcode's generic-simulator builds (and CocoaPods' "Copy XCFrameworks" step, which picks a slice
// for every architecture it builds) need arm64 and x86_64.
else if (platform === 'ios') args.push('--targets', 'aarch64-apple-ios,aarch64-apple-ios-sim,x86_64-apple-ios');
if (platform === 'ios' && rest.includes('--sim')) args.push('--sim-only');

const env = { ...process.env };
if (platform === 'android' && !env.ANDROID_NDK_HOME) {
  const sdk = env.ANDROID_HOME || env.ANDROID_SDK_ROOT || (process.platform === 'win32' ? 'C:\\AndroidSDK' : join(process.env.HOME ?? '', 'Library/Android/sdk'));
  const ndks = existsSync(join(sdk, 'ndk')) ? readdirSync(join(sdk, 'ndk')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })) : [];
  if (ndks.length) env.ANDROID_NDK_HOME = join(sdk, 'ndk', ndks[ndks.length - 1]);
}

let command = process.execPath;
let commandArgs = [cli, ...args];
let shell = false;
if (process.platform === 'win32' && !env.VCINSTALLDIR) {
  const vswhere = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe';
  const found = existsSync(vswhere)
    ? spawnSync(vswhere, ['-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-version', '[17.0,18.0)', '-property', 'installationPath'], { encoding: 'utf8' }).stdout.trim()
    : '';
  const vcvars = found && join(found, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat');
  if (vcvars && existsSync(vcvars)) {
    command = 'cmd.exe';
    commandArgs = ['/d', '/s', '/c', `""${vcvars}" >nul && "${process.execPath}" "${cli}" ${args.join(' ')}"`];
    shell = false;
  } else {
    console.warn('No Visual Studio 2022 C++ tools found; run from a VS developer prompt if the build fails to link.');
  }
}

const r = spawnSync(command, commandArgs, { cwd: lib, env, stdio: 'inherit', shell, windowsVerbatimArguments: command === 'cmd.exe' });
process.exit(r.status ?? 1);
