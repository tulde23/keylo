/** Phone or tablet: Keylo lays itself out by the window's width, not by the kind of device, so a
 *  tablet in a narrow split screen gets the phone layout and a wide window gets the desktop's. */
import { useWindowDimensions } from 'react-native';
import * as Application from 'expo-application';

/** At least this wide (points), Keylo uses the desktop's layout: folders, list and details side by side. */
export const WIDE_MIN = 700;
/** At least this wide, a secret's details sit beside the list; narrower, they slide over it. */
export const DOCK_MIN = 1000;

export function useLayout(): { wide: boolean; dock: boolean } {
  const { width } = useWindowDimensions();
  return { wide: width >= WIDE_MIN, dock: width >= DOCK_MIN };
}

/** "1.2.0 (19)": the version people see in the store, and the build number. */
export function versionText(): string {
  const version = Application.nativeApplicationVersion ?? '?';
  const build = Application.nativeBuildVersion;
  return build ? `${version} (${build})` : version;
}
