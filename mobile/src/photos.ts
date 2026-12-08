/**
 * Photos for Image fields (an ID card's front and back, a passport page): taken with the camera or
 * chosen from the phone's photos, then shrunk like the desktop does (PhotoCard.tsx's shrinkPhoto):
 * a JPEG no longer than 1600 px on its longest side, stored as a data: URL.
 */
import { ImageManipulator, SaveFormat } from 'expo-image-manipulator';
import * as ImagePicker from 'expo-image-picker';

import { Paths } from 'expo-file-system';

import { forget } from './files';

/** Whether `uri` is a file in Keylo's own cache, where the picker puts its copies. */
function inCache(uri: string): boolean {
  const cache = Paths.cache.uri.replace(/\/?$/, '/');
  return uri.startsWith(cache) || uri.startsWith(cache.replace(/^file:\/\//, 'file:/'));
}

/** Longest side of a stored photo: plenty to read an ID card, and small enough to keep several. */
const MAX_SIDE = 1600;

export type PhotoSource = 'camera' | 'library';

/** A photo as a JPEG data URL; undefined if the person cancels. Throws with words to show. */
export async function takePhoto(source: PhotoSource): Promise<string | undefined> {
  if (source === 'camera') {
    const p = await ImagePicker.requestCameraPermissionsAsync();
    if (!p.granted) throw new Error("Keylo can't use the camera. Allow it in your device's Settings, or choose a photo instead.");
  }
  const options: ImagePicker.ImagePickerOptions = { mediaTypes: ['images'], quality: 1, exif: false, allowsEditing: false };
  const r = source === 'camera' ? await ImagePicker.launchCameraAsync(options) : await ImagePicker.launchImageLibraryAsync(options);
  if (r.canceled || !r.assets?.length) return undefined;
  const a = r.assets[0];
  try {
    const big = Math.max(a.width, a.height);
    const ctx = ImageManipulator.manipulate(a.uri);
    if (big > MAX_SIDE) ctx.resize(a.width >= a.height ? { width: MAX_SIDE } : { height: MAX_SIDE });
    const image = await ctx.renderAsync();
    const saved = await image.saveAsync({ format: SaveFormat.JPEG, compress: 0.85, base64: true });
    forget(saved.uri);
    if (!saved.base64) throw new Error();
    return `data:image/jpeg;base64,${saved.base64}`;
  } catch {
    throw new Error("Couldn't read that picture. Try another one.");
  } finally {
    // The picker's copy (the camera's shot, or the copy of a chosen photo) sits in Keylo's cache: a
    // photo of an ID shouldn't stay there in the clear. Only a file in Keylo's own cache is removed,
    // never the original in the phone's photos.
    if (source === 'camera' || inCache(a.uri)) forget(a.uri);
  }
}
