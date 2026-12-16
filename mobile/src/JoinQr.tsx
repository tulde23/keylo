/**
 * A sync join code as a QR code, like the desktop's: the code as a keylo://sync/join link, which
 * Keylo's scanner reads and the phone's own camera opens in Keylo.
 */
import qrcode from 'qrcode-generator';
import React, { useMemo } from 'react';
import Svg, { Path, Rect } from 'react-native-svg';

/** What the QR code holds (the same link as the desktop's). */
export const joinLink = (code: string) => `keylo://sync/join?code=${encodeURIComponent(code)}`;

export function JoinQr({ code, size = 220 }: { code: string; size?: number }) {
  const { n, d } = useMemo(() => {
    const qr = qrcode(0, 'M');
    qr.addData(joinLink(code));
    qr.make();
    const count = qr.getModuleCount();
    let path = '';
    for (let y = 0; y < count; y++) for (let x = 0; x < count; x++) if (qr.isDark(y, x)) path += `M${x} ${y}h1v1h-1z`;
    return { n: count, d: path };
  }, [code]);
  // Four modules of quiet zone, dark on white whatever the theme: scanners need the contrast.
  return (
    <Svg width={size} height={size} viewBox={`-4 -4 ${n + 8} ${n + 8}`} accessibilityRole="image" accessibilityLabel="QR code of the join code">
      <Rect x={-4} y={-4} width={n + 8} height={n + 8} fill="#fff" />
      <Path d={d} fill="#000" />
    </Svg>
  );
}
