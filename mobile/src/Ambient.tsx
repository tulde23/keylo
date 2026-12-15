/** The desktop's background glow (app/src/styles.css, --ambient): light rising from the bottom
 *  corners of the screen, in the theme's accent on the left and the accent shifted cooler on the
 *  right, with a faint wash between them. Made from the theme's accent, so it follows the theme.
 *  Still: nothing redraws. Drawn behind each screen; cards and panels stay solid on top of it. */
import React, { useState } from 'react';
import { StyleSheet, View } from 'react-native';
import Svg, { Defs, Ellipse, RadialGradient, Stop } from 'react-native-svg';

import { useTheme } from './theme';

/** Halfway between two #RRGGBB colours, as CSS color-mix(… 50%, …). */
function mix(a: string, b: string): string {
  const n = (h: string, i: number) => parseInt(h.slice(1 + i * 2, 3 + i * 2), 16);
  const c = [0, 1, 2].map((i) => Math.round((n(a, i) + n(b, i)) / 2).toString(16).padStart(2, '0'));
  return `#${c.join('')}`;
}

export function Ambient() {
  const t = useTheme();
  const [size, setSize] = useState({ w: 0, h: 0 });
  const { w, h } = size;
  const accent = /^#[0-9a-f]{6}$/i.test(t.accent) ? t.accent : '#A78BFA';
  const cool = mix(accent, '#22D3EE');
  // A light theme needs a little more to show.
  const k = t.dark ? 1 : 1.4;
  const glow = (id: string, color: string, alpha: number) => (
    <RadialGradient id={id} cx="50%" cy="50%" r="50%">
      <Stop offset="0" stopColor={color} stopOpacity={alpha * k} />
      <Stop offset="1" stopColor={color} stopOpacity={0} />
    </RadialGradient>
  );
  return (
    <View pointerEvents="none" style={StyleSheet.absoluteFill} onLayout={(e) => setSize({ w: e.nativeEvent.layout.width, h: e.nativeEvent.layout.height })}>
      {w > 0 && (
        <Svg width={w} height={h}>
          <Defs>
            {glow('l', accent, 0.11)}
            {glow('r', cool, 0.09)}
            {glow('m', accent, 0.03)}
          </Defs>
          {/* ellipse 85% 75% at 0% 100%, and at 100% 100%; ellipse 120% 45% at 50% 100% */}
          <Ellipse cx={0} cy={h} rx={w * 0.85} ry={h * 0.75} fill="url(#l)" />
          <Ellipse cx={w} cy={h} rx={w * 0.85} ry={h * 0.75} fill="url(#r)" />
          <Ellipse cx={w / 2} cy={h} rx={w * 1.2} ry={h * 0.45} fill="url(#m)" />
        </Svg>
      )}
    </View>
  );
}
