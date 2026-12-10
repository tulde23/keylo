#!/usr/bin/env node
/**
 * Builds Keylo's Rust core (crates/keylo-ffi) for the phone and regenerates its TypeScript bindings,
 * with uniffi-bindgen-react-native's jsi2 flavour (see keylo-rn/ubrn.config.yaml).
 *
 *   node scripts/build-rust.mjs android [--release] [--targets x86_64,arm64-v8a] [--release-targets arm64-v8a]
 *   node scripts/build-rust.mjs ios     [--release] [--sim]   (on a Mac; --sim: simulator only; the
 *     simulator slice is arm64 + x86_64, so the Mac needs rustup's x86_64-apple-ios target too)
 *
 * Release or debug: --release, or Fluxon's FLUXON_RELEASE=1 (a release APK or bundle, an iOS Release
 * build), so one hook line builds an optimized core for a release and a quick one for a debug build.
 * A release builds --release-targets when given (a phone needs only arm64-v8a; the emulator's x86_64
 * is for debug builds), else --targets.
 *
 * uniffi-bindgen-react-native's own CLI is compiled from source on first use. Its npm launcher keeps
 * that build inside node_modules, which `npm ci` deletes, so every fresh install rebuilt it (minutes).
 * This runs it with cargo directly, its build kept outside node_modules (KEYLO_UBRN_TARGET, default
 * ~/.cache/keylo-build/ubrn), shared by every checkout.
 *
 * Android needs cargo-ndk and ANDROID_NDK_HOME (defaults to the newest NDK under ANDROID_HOME). On
 * Windows the MSVC environment (vcvars64) is loaded for the host build scripts if it isn't already.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const lib = join(here, '..', 'keylo-rn');
const ubrn = join(here, '..', 'node_modules', 'uniffi-bindgen-react-native');

const [platform, ...rest] = process.argv.slice(2);
if (platform !== 'android' && platform !== 'ios') {
  console.error('usage: build-rust.mjs android|ios [--release] [--targets …] [--release-targets …] [--sim]');
  process.exit(2);
}

const option = (name) => {
  const i = rest.indexOf(name);
  return i >= 0 && rest[i + 1] ? rest[i + 1] : undefined;
};
const release = rest.includes('--release') || process.env.FLUXON_RELEASE === '1';
const targets = (release && option('--release-targets')) || option('--targets');

const args = ['build', 'jsi2', platform, '--config', 'ubrn.config.yaml', '--and-generate'];
if (release) args.push('--release');
if (targets) args.push('--targets', targets);
// iOS: both simulator architectures, lipo'd into one slice. ubrn's default is only the Mac's own,
// and Xcode's generic-simulator builds (and CocoaPods' "Copy XCFrameworks" step, which picks a slice
// for every architecture it builds) need arm64 and x86_64.
else if (platform === 'ios') args.push('--targets', 'aarch64-apple-ios,aarch64-apple-ios-sim,x86_64-apple-ios');
if (platform === 'ios' && rest.includes('--sim')) args.push('--sim-only');

const env = { ...process.env };
// The workspace's release profile strips symbols, and that removes the UNIFFI_META_* symbols ubrn reads
// the bindings from: it then writes an empty generated/index.ts and the app crashes at startup. Strip
// only debug info here; Gradle and Xcode strip the library's symbols when they package the app.
if (release) env.CARGO_PROFILE_RELEASE_STRIP = 'debuginfo';
if (platform === 'android' && !env.ANDROID_NDK_HOME) {
  const sdk = env.ANDROID_HOME || env.ANDROID_SDK_ROOT || (process.platform === 'win32' ? 'C:\\AndroidSDK' : join(process.env.HOME ?? '', 'Library/Android/sdk'));
  const ndks = existsSync(join(sdk, 'ndk')) ? readdirSync(join(sdk, 'ndk')).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })) : [];
  if (ndks.length) env.ANDROID_NDK_HOME = join(sdk, 'ndk', ndks[ndks.length - 1]);
}

const manifest = join(ubrn, 'crates', 'ubrn_cli', 'Cargo.toml');
if (!existsSync(manifest)) {
  console.error(`No uniffi-bindgen-react-native in ${ubrn}: run npm ci in mobile/ first.`);
  process.exit(1);
}

// ubrn's CLI, run as its npm launcher would (cargo run, from keylo-rn/), but built outside node_modules.
const ubrnTarget = env.KEYLO_UBRN_TARGET || join(homedir(), '.cache', 'keylo-build', 'ubrn');
console.log(`build-rust: ${platform}, ${release ? 'release (optimized)' : 'debug'}${targets ? `, ${targets}` : ''}`);
if (!existsSync(join(ubrnTarget, 'debug'))) console.log(`build-rust: compiling uniffi-bindgen-react-native once, kept in ${ubrnTarget}`);
const cargoArgs = ['run', '--quiet', '--manifest-path', manifest, '--target-dir', ubrnTarget, '--', ...args];

/** cargo with these arguments, inside the MSVC environment on Windows (host build scripts link). */
function cargoCommand(cargoArgs) {
  if (process.platform === 'win32' && !env.VCINSTALLDIR) {
    const vswhere = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe';
    const found = existsSync(vswhere)
      ? spawnSync(vswhere, ['-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-version', '[17.0,18.0)', '-property', 'installationPath'], { encoding: 'utf8' }).stdout.trim()
      : '';
    const vcvars = found && join(found, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat');
    if (vcvars && existsSync(vcvars)) {
      const quoted = cargoArgs.map((a) => (/[\s"]/.test(a) ? `"${a}"` : a)).join(' ');
      return ['cmd.exe', ['/d', '/s', '/c', `""${vcvars}" >nul && cargo ${quoted}"`]];
    }
    console.warn('No Visual Studio 2022 C++ tools found; run from a VS developer prompt if the build fails to link.');
  }
  return ['cargo', cargoArgs];
}

const runCargo = (cargoArgs, cwd) => {
  const [command, commandArgs] = cargoCommand(cargoArgs);
  return spawnSync(command, commandArgs, { cwd, env, stdio: 'inherit', windowsVerbatimArguments: command === 'cmd.exe' });
};

// The libraries go to keylo-rn/android/src/main/jniLibs/<abi>, and Gradle packages every ABI there: a
// release for arm64-v8a alone would otherwise also ship the x86_64 library a debug build left behind.
if (platform === 'android' && targets) {
  const jniLibs = join(lib, 'android', 'src', 'main', 'jniLibs');
  const wanted = new Set(targets.split(','));
  for (const abi of existsSync(jniLibs) ? readdirSync(jniLibs) : []) {
    if (!wanted.has(abi)) rmSync(join(jniLibs, abi), { recursive: true, force: true });
  }
}

const r = runCargo(cargoArgs, lib);
if (r.status !== 0) process.exit(r.status ?? 1);

// --and-generate rewrites KeyloRnPackage.java with the deprecated ReactPackage version, which leaves
// the checkout with a change after every phone build. Put back the BaseReactPackage one we keep.
writeFileSync(join(lib, 'android', 'src', 'main', 'java', 'dev', 'keylo', 'rn', 'KeyloRnPackage.java'), `// Generated by uniffi-bindgen-react-native, then moved to BaseReactPackage (ReactPackage's
// createNativeModules is deprecated).
package dev.keylo.rn;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import com.facebook.react.BaseReactPackage;
import com.facebook.react.bridge.NativeModule;
import com.facebook.react.bridge.ReactApplicationContext;
import com.facebook.react.module.model.ReactModuleInfoProvider;
import java.util.Collections;

// Autolinking only includes a library whose sources define a ReactPackage.
// The player owns every native module, so this one is deliberately empty.
public class KeyloRnPackage extends BaseReactPackage {
  @Nullable
  @Override
  public NativeModule getModule(@NonNull String name, @NonNull ReactApplicationContext reactContext) {
    return null;
  }

  @NonNull
  @Override
  public ReactModuleInfoProvider getReactModuleInfoProvider() {
    return Collections::emptyMap;
  }
}
`);

// Fail the build here, not on the phone, if the bindings came out empty.
const index = join(lib, 'src', 'generated', 'index.ts');
if (!existsSync(index) || !readFileSync(index, 'utf8').includes("from './keylo_ffi'")) {
  console.error(`build-rust: ${index} does not export keylo_ffi; ubrn found no UniFFI metadata in the library (was it stripped?).`);
  process.exit(1);
}

// The Swift bindings the iPhone AutoFill extension compiles (targets/autofill/generated), from the
// library just built: the extension calls the same keylo_ffi framework the app embeds, so they must
// match it. UniFFI reads the library's metadata whatever platform it was built for.
const ffi = join(here, '..', '..', 'crates', 'keylo-ffi');
const abiTriple = { 'arm64-v8a': 'aarch64-linux-android', 'armeabi-v7a': 'armv7-linux-androideabi', x86_64: 'x86_64-linux-android', x86: 'i686-linux-android' };
const triples = platform === 'android'
  ? (targets ?? 'arm64-v8a,x86_64').split(',').map((abi) => abiTriple[abi] ?? abi)
  : ['aarch64-apple-ios', 'aarch64-apple-ios-sim', 'x86_64-apple-ios'];
const built = triples
  .flatMap((t) => ['libkeylo_ffi.so', 'libkeylo_ffi.dylib', 'libkeylo_ffi.a'].map((f) => join(ffi, 'target', t, release ? 'release' : 'debug', f)))
  .find(existsSync);
if (!built) {
  console.error('build-rust: found no built keylo_ffi library to generate the Swift bindings from.');
  process.exit(1);
}
const swiftOut = join(here, '..', 'targets', 'autofill', 'generated');
const bindgenTarget = env.KEYLO_BINDGEN_TARGET || join(homedir(), '.cache', 'keylo-build', 'bindgen');
const g = runCargo(['run', '--quiet', '--manifest-path', join(ffi, 'bindgen', 'Cargo.toml'), '--target-dir', bindgenTarget, '--',
  'generate', '--library', built, '--language', 'swift', '--out-dir', swiftOut], ffi);
if (g.status !== 0) process.exit(g.status ?? 1);
// The extension reads the C header through its bridging header, not a module map.
rmSync(join(swiftOut, 'keylo_ffiFFI.modulemap'), { force: true });
