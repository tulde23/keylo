/**
 * Keylo in iOS password AutoFill: adds the KeyloAutofill credential provider extension to the Xcode
 * project at prebuild (ios/ is generated, so the extension's sources live in targets/autofill).
 *
 * - The app and the extension share the App Group `group.dev.keylo.app` (the vault's folder; the app
 *   moves it there once, see modules/keylo-keys/ios/KeyloHardwareKey.swift) and the Keychain group
 *   `$(AppIdentifierPrefix)dev.keylo.app` (the app's own default group, so its existing key is shared
 *   as is). Both need the AutoFill credential provider entitlement.
 * - The extension's sources are copied into ios/KeyloAutofill: its own files, the generated Swift
 *   bindings of keylo-ffi (targets/autofill/generated, written by scripts/build-rust.mjs) and
 *   KeyloHardwareKey.swift from the keys module.
 * - It links keylo_ffi.xcframework (keylo-rn/ios, made by `build-rust.mjs ios`) without embedding it:
 *   at run time it loads the copy CocoaPods embeds in the app (../../Frameworks).
 */
const { withDangerousMod, withEntitlementsPlist, withInfoPlist, withXcodeProject } = require('expo/config-plugins');
const fs = require('fs');
const path = require('path');

const NAME = 'KeyloAutofill';
const APP_GROUP = 'group.dev.keylo.app';
const KEYCHAIN_GROUP = '$(AppIdentifierPrefix)dev.keylo.app';
const SOURCES = ['CredentialProviderViewController.swift', 'KeyloHardwareKey.swift', 'keylo_ffi.swift'];
const OTHER = ['keylo_ffiFFI.h', `${NAME}-Bridging-Header.h`, `${NAME}-Info.plist`, `${NAME}.entitlements`];

/** `value` first in the array at `key`, keeping what else is there. */
function first(obj, key, value) {
  const list = Array.isArray(obj[key]) ? obj[key].filter((v) => v !== value) : [];
  obj[key] = [value, ...list];
}

const withAppEntitlements = (config) =>
  withEntitlementsPlist(config, (c) => {
    c.modResults['com.apple.developer.authentication-services.autofill-credential-provider'] = true;
    first(c.modResults, 'com.apple.security.application-groups', APP_GROUP);
    // First: the app's default Keychain group, where its key already is.
    first(c.modResults, 'keychain-access-groups', KEYCHAIN_GROUP);
    return c;
  });

const withAppInfo = (config) =>
  withInfoPlist(config, (c) => {
    c.modResults.KeyloAppGroup = APP_GROUP;
    c.modResults.KeyloKeychainGroup = KEYCHAIN_GROUP;
    // iOS 26: another password manager's export sheet opens Keylo with this activity to hand over logins.
    const types = c.modResults.NSUserActivityTypes ?? [];
    if (!types.includes('ASCredentialExchangeActivity')) types.push('ASCredentialExchangeActivity');
    c.modResults.NSUserActivityTypes = types;
    return c;
  });

const withSources = (config) =>
  withDangerousMod(config, [
    'ios',
    (c) => {
      const root = c.modRequest.projectRoot;
      const from = path.join(root, 'targets', 'autofill');
      const to = path.join(c.modRequest.platformProjectRoot, NAME);
      fs.mkdirSync(to, { recursive: true });
      const copy = (src, name = path.basename(src)) => fs.copyFileSync(src, path.join(to, name));
      copy(path.join(from, 'CredentialProviderViewController.swift'));
      copy(path.join(from, `${NAME}-Bridging-Header.h`));
      // An extension's version must match its app's (App Store Connect refuses it otherwise).
      const plist = fs.readFileSync(path.join(from, 'Info.plist'), 'utf8')
        .replace('$(MARKETING_VERSION)', c.version ?? '1.0')
        .replace('$(CURRENT_PROJECT_VERSION)', c.ios?.buildNumber ?? '1');
      fs.writeFileSync(path.join(to, `${NAME}-Info.plist`), plist);
      copy(path.join(from, `${NAME}.entitlements`));
      copy(path.join(from, 'generated', 'keylo_ffi.swift'));
      copy(path.join(from, 'generated', 'keylo_ffiFFI.h'));
      copy(path.join(root, 'modules', 'keylo-keys', 'ios', 'KeyloHardwareKey.swift'));
      return c;
    },
  ]);

const withTarget = (config) =>
  withXcodeProject(config, (c) => {
    const proj = c.modResults;
    // Already there (a prebuild without --clean): the name may have been read back quoted.
    if (proj.pbxTargetByName(NAME) || proj.pbxTargetByName(`"${NAME}"`)) return c;
    const objects = proj.hash.project.objects;
    const app = proj.getFirstTarget();
    const bundleId = `${c.ios?.bundleIdentifier ?? 'dev.keylo.app'}.autofill`;

    // addTarget makes the app depend on the extension only if these sections exist; a fresh Expo
    // project has neither.
    objects.PBXTargetDependency ??= {};
    objects.PBXContainerItemProxy ??= {};
    const target = proj.addTarget(NAME, 'app_extension', NAME, bundleId);
    target.pbxNativeTarget.name = NAME;
    target.pbxNativeTarget.productName = NAME;
    // The product is the .appex: what the app's embed phase copies.
    const product = objects.PBXFileReference[target.pbxNativeTarget.productReference];
    product.path = `"${NAME}.appex"`;
    product.name = `"${NAME}.appex"`;

    const group = proj.addPbxGroup([...SOURCES, ...OTHER], NAME, NAME);
    proj.addToPbxGroup(group.uuid, proj.getFirstProject().firstProject.mainGroup);
    proj.addBuildPhase(SOURCES, 'PBXSourcesBuildPhase', 'Sources', target.uuid);
    proj.addBuildPhase([], 'PBXResourcesBuildPhase', 'Resources', target.uuid);
    const frameworks = proj.addBuildPhase([], 'PBXFrameworksBuildPhase', 'Frameworks', target.uuid);
    // addPbxGroup made a build file for every file; only the sources are built.
    for (const key of Object.keys(objects.PBXBuildFile)) {
      const file = objects.PBXBuildFile[key];
      if (typeof file === 'object' && OTHER.includes(String(objects.PBXFileReference[file.fileRef]?.name ?? '').replace(/"/g, ''))) {
        delete objects.PBXBuildFile[key];
        delete objects.PBXBuildFile[`${key}_comment`];
      }
    }
    // The xcode library writes unset properties as the word "undefined".
    for (const ref of Object.values(objects.PBXFileReference)) {
      if (typeof ref !== 'object') continue;
      for (const k of Object.keys(ref)) if (ref[k] === undefined) delete ref[k];
    }

    // keylo_ffi.xcframework, linked only (Xcode picks the device or simulator slice).
    const xcframework = path.relative(c.modRequest.platformProjectRoot, path.join(c.modRequest.projectRoot, 'keylo-rn', 'ios', 'keylo_ffi.xcframework')).split(path.sep).join('/');
    const fileRef = proj.generateUuid();
    const buildFile = proj.generateUuid();
    objects.PBXFileReference[fileRef] = {
      isa: 'PBXFileReference',
      lastKnownFileType: 'wrapper.xcframework',
      name: 'keylo_ffi.xcframework',
      path: `"${xcframework}"`,
      sourceTree: 'SOURCE_ROOT',
    };
    objects.PBXFileReference[`${fileRef}_comment`] = 'keylo_ffi.xcframework';
    objects.PBXBuildFile[buildFile] = { isa: 'PBXBuildFile', fileRef, fileRef_comment: 'keylo_ffi.xcframework' };
    objects.PBXBuildFile[`${buildFile}_comment`] = 'keylo_ffi.xcframework in Frameworks';
    frameworks.buildPhase.files.push({ value: buildFile, comment: 'keylo_ffi.xcframework in Frameworks' });
    objects.PBXGroup[group.uuid].children.push({ value: fileRef, comment: 'keylo_ffi.xcframework' });

    // Signing team and versions as the app has them (an extension's must match its app's).
    const appSettings = {};
    const appList = objects.XCConfigurationList[app.firstTarget.buildConfigurationList];
    for (const { value } of appList.buildConfigurations) Object.assign(appSettings, objects.XCBuildConfiguration[value].buildSettings);
    const list = objects.XCConfigurationList[target.pbxNativeTarget.buildConfigurationList];
    for (const { value } of list.buildConfigurations) {
      const s = objects.XCBuildConfiguration[value].buildSettings;
      Object.assign(s, {
        CODE_SIGN_ENTITLEMENTS: `${NAME}/${NAME}.entitlements`,
        CODE_SIGN_STYLE: 'Automatic',
        CLANG_ENABLE_MODULES: 'YES',
        CURRENT_PROJECT_VERSION: appSettings.CURRENT_PROJECT_VERSION ?? `"${c.ios?.buildNumber ?? '1'}"`,
        GENERATE_INFOPLIST_FILE: 'NO',
        INFOPLIST_FILE: `${NAME}/${NAME}-Info.plist`,
        IPHONEOS_DEPLOYMENT_TARGET: appSettings.IPHONEOS_DEPLOYMENT_TARGET ?? '16.4',
        MARKETING_VERSION: appSettings.MARKETING_VERSION ?? `"${c.version ?? '1.0'}"`,
        PRODUCT_NAME: `"${NAME}"`,
        // Not "KeyloAutofill": that's the module of the app's keylo-autofill pod, which Expo imports by
        // name. Two modules with one name make that import find the extension instead.
        PRODUCT_MODULE_NAME: 'KeyloAutofillExtension',
        SWIFT_OBJC_BRIDGING_HEADER: `"${NAME}/${NAME}-Bridging-Header.h"`,
        SWIFT_VERSION: '5.0',
        TARGETED_DEVICE_FAMILY: '"1,2"',
      });
      if (appSettings.DEVELOPMENT_TEAM) s.DEVELOPMENT_TEAM = appSettings.DEVELOPMENT_TEAM;
    }
    return c;
  });

module.exports = (config) => withTarget(withSources(withAppInfo(withAppEntitlements(config))));
