/**
 * The cold-start intro: the native splash (a still of the mark on SPLASH_BG) hands over to this
 * animation, which plays once and then reveals the app (the lock screen) beneath it.
 *
 * The hand-off is invisible because the intro's first frame is the native splash: same colour (dark
 * or light, as the phone is), and the mark's 120 pt box centred in the window, as expo-splash-screen
 * draws it (app.json). The native splash stays up (preventAutoHideAsync in App.tsx) until that frame
 * is on screen. From there it takes the theme chosen in Settings: the background fades to the theme's,
 * and the aurora, glow and words use its colours. The mark itself stays violet: it's the logo.
 *
 * Timeline (seconds), after the approved prototype:
 *   0      aurora fades in and drifts, for 1.9 s
 *   0.12   the key eases out of the notch, turning, and clicks back in with an overshoot
 *   0.62   a violet glow blooms behind the mark
 *   0.66   the mark pulses to 1.06
 *   0.70   a light bar sweeps the lock piece; its facets brighten in turn
 *   0.90   "Keylo Vault" and the tagline rise in; out again at 1.5
 *   1.55   the mark lifts and shrinks onto the lock screen's mark
 *   1.75   the app fades in over it (done at 2.2)
 *
 * Reduce Motion: a short cross-fade from the still mark to the app. A tap skips it. The app learns
 * when the intro is over (useIntro().done), so the lock screen holds its biometric prompt until then.
 */
import * as SplashScreen from 'expo-splash-screen';
import { StatusBar } from 'expo-status-bar';
import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AccessibilityInfo, Animated, Easing, Pressable, StyleSheet, Text, useColorScheme, View, type LayoutChangeEvent } from 'react-native';
import Svg, { Defs, Ellipse, G, Line, Path, Pattern, RadialGradient, Rect, ClipPath, LinearGradient, Stop, Circle } from 'react-native-svg';

import { useTheme, type Theme } from '../theme';
import { brighten, FacetHighlight, KEY_PIVOT, KeyloMark, LOCK_FACETS, LOCK_OUTLINE, SPLASH_BG, SPLASH_BG_LIGHT, SPLASH_MARK_SIZE, useSvgId } from './KeyloMark';

/** Where a screen's own mark sits, in window coordinates: the intro's mark lands on it. */
export interface MarkFrame {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface IntroState {
  /** True once the intro has finished or been skipped (and on every later render of the app). */
  done: boolean;
  /** The app's screen reports its mark here, so the intro's lift lands on it. */
  setLandingMark(frame: MarkFrame | undefined): void;
}

const IntroContext = createContext<IntroState>({ done: true, setLandingMark: () => {} });

export function useIntro(): IntroState {
  return useContext(IntroContext);
}

// Plays once per JS runtime: not again on unlock, or when the app comes back from the background.
let played = false;

const S = SPLASH_MARK_SIZE;
const u = S / 256; // points per mark unit

// CSS's named easings.
const EASE_OUT = Easing.bezier(0, 0, 0.58, 1);
const EASE_IN = Easing.bezier(0.42, 0, 1, 1);
const EASE_IN_OUT = Easing.bezier(0.42, 0, 0.58, 1);
const KEY_EASE = Easing.bezier(0.3, 1.5, 0.5, 1);
const RISE_EASE = Easing.bezier(0.6, 0, 0.3, 1);

type Segment = [seconds: number, to: number, easing: (t: number) => number];

/** A CSS-style keyframe track: wait `start` seconds, then run each segment in turn. */
function track(value: Animated.Value, start: number, segments: Segment[], native = true): Animated.CompositeAnimation {
  return Animated.sequence([
    Animated.delay(start * 1000),
    ...segments.map(([s, toValue, easing]) => Animated.timing(value, { toValue, duration: s * 1000, easing, useNativeDriver: native })),
  ]);
}

export function IntroProvider({ children }: { children: React.ReactNode }) {
  const [done, setDone] = useState(played);
  const [showStage, setShowStage] = useState(!played);
  const landing = useRef<MarkFrame | undefined>(undefined);
  const setLandingMark = useCallback((f: MarkFrame | undefined) => {
    landing.current = f;
  }, []);

  // The app beneath the intro, faded in at the end.
  const appOpacity = useRef(new Animated.Value(played ? 1 : 0)).current;
  const appScale = useRef(new Animated.Value(1)).current;

  const finish = useCallback(() => {
    played = true;
    setDone(true);
  }, []);

  useEffect(() => {
    // Already played in this runtime (a remount): nothing to hand over to.
    if (played) void SplashScreen.hideAsync().catch(() => {});
  }, []);

  const value = useMemo(() => ({ done, setLandingMark }), [done, setLandingMark]);
  const t = useTheme();
  return (
    <IntroContext.Provider value={value}>
      <View style={[styles.fill, { backgroundColor: t.bg }]}>
        {showStage && (
          <Stage
            theme={t}
            landing={landing}
            appOpacity={appOpacity}
            appScale={appScale}
            onDone={finish}
            onGone={() => setShowStage(false)}
          />
        )}
        <Animated.View
          style={[styles.fill, { opacity: appOpacity, transform: [{ scale: appScale }] }]}
          pointerEvents={done ? 'auto' : 'none'}
          importantForAccessibility={done ? 'auto' : 'no-hide-descendants'}
          accessibilityElementsHidden={!done}
        >
          {children}
        </Animated.View>
      </View>
    </IntroContext.Provider>
  );
}

function Stage({
  theme: t,
  landing,
  appOpacity,
  appScale,
  onDone,
  onGone,
}: {
  theme: Theme;
  landing: React.RefObject<MarkFrame | undefined>;
  appOpacity: Animated.Value;
  appScale: Animated.Value;
  onDone(): void;
  onGone(): void;
}) {
  const [size, setSize] = useState<{ w: number; h: number }>();
  // The native splash's colour, as the phone's light or dark mode picked it.
  const nativeBg = useColorScheme() === 'dark' ? SPLASH_BG : SPLASH_BG_LIGHT;
  const [skippable, setSkippable] = useState(true);
  const root = useRef<View>(null);
  const running = useRef<Animated.CompositeAnimation | undefined>(undefined);
  const ended = useRef(false);

  const v = useRef({
    aurora: new Animated.Value(0), // opacity
    themed: new Animated.Value(0), // the theme's background over the native splash's
    drift: new Animated.Value(0), // 0..1: scale 1.1 -> 1, turn 0 -> 8 deg
    key: new Animated.Value(0), // 0..1 (overshooting): out of the notch and turned
    click: new Animated.Value(1), // the mark's pulse
    glow: new Animated.Value(0),
    glowScale: new Animated.Value(0.6),
    word: new Animated.Value(0), // 0 hidden below, 1 shown, 2 gone above
    rise: new Animated.Value(0),
    stage: new Animated.Value(1), // the whole stage, for skip and Reduce Motion
    facets: LOCK_FACETS.map(() => new Animated.Value(0)),
    sheenX: new Animated.Value(-180), // JS-driven: an SVG attribute
    sheenO: new Animated.Value(0),
  }).current;
  const [lift, setLift] = useState({ dx: 0, dy: -148, scale: 0.55 });

  const end = useCallback(() => {
    if (ended.current) return;
    ended.current = true;
    setSkippable(false);
    onDone();
  }, [onDone]);

  // Reveal the app: called at the end of the timeline, or sooner to skip.
  const reveal = useCallback(
    (ms: number) => {
      running.current?.stop();
      end();
      Animated.parallel([
        Animated.timing(appOpacity, { toValue: 1, duration: ms, easing: EASE_OUT, useNativeDriver: true }),
        Animated.timing(appScale, { toValue: 1, duration: ms, easing: EASE_OUT, useNativeDriver: true }),
        Animated.timing(v.stage, { toValue: 0, duration: ms, easing: EASE_OUT, useNativeDriver: true }),
      ]).start(() => onGone());
    },
    [appOpacity, appScale, end, onGone, v.stage],
  );

  const start = useCallback(
    async (w: number, h: number) => {
      let reduce = false;
      try {
        reduce = await AccessibilityInfo.isReduceMotionEnabled();
      } catch {
        // Not known: play it.
      }
      // Frame 1 is on screen (we were called from its layout, one frame later): drop the native splash.
      SplashScreen.hide();
      if (ended.current) return;
      if (reduce) {
        setSkippable(false);
        reveal(300);
        return;
      }

      // Where the lift lands: the lock screen's mark, else the prototype's spot.
      let target = { dx: 0, dy: -148, scale: 0.55 };
      const f = landing.current;
      const me = await new Promise<{ x: number; y: number } | undefined>((res) =>
        root.current ? root.current.measureInWindow((x, y) => res({ x, y })) : res(undefined),
      );
      if (f && me && f.width > 0) {
        target = {
          dx: f.x + f.width / 2 - (me.x + w / 2),
          dy: f.y + f.height / 2 - (me.y + h / 2),
          scale: f.width / S,
        };
      }
      setLift(target);
      // Let the lift's target reach the native side before the timeline starts.
      await new Promise((r) => requestAnimationFrame(r));
      if (ended.current) return;

      appScale.setValue(1.02);
      const anim = Animated.parallel([
        track(v.aurora, 0, [[0.76, 1, EASE_OUT], [1.14, 0.9, EASE_OUT]]),
        track(v.themed, 0, [[0.6, 1, EASE_OUT]]),
        track(v.drift, 0, [[1.9, 1, EASE_OUT]]),
        track(v.key, 0.12, [[0.217, 1, KEY_EASE], [0.403, 0, KEY_EASE]]),
        track(v.click, 0.66, [[0.136, 1.06, EASE_OUT], [0.204, 1, EASE_OUT]]),
        track(v.glow, 0.62, [[0.385, 1, EASE_OUT], [0.715, 0.35, EASE_OUT]]),
        track(v.glowScale, 0.62, [[0.385, 1.05, EASE_OUT], [0.715, 1, EASE_OUT]]),
        track(v.sheenX, 0.7, [[0.7, 200, EASE_IN_OUT]], false),
        track(v.sheenO, 0.7, [[0.14, 0.85, EASE_IN_OUT], [0.56, 0, EASE_IN_OUT]], false),
        ...v.facets.map((fv, i) => track(fv, 0.7 + i * 0.06, [[0.25, 1, EASE_OUT], [0.25, 0, EASE_OUT]])),
        track(v.word, 0.9, [[0.55, 1, EASE_OUT], [0.05, 1, Easing.linear], [0.3, 2, EASE_IN]]),
        track(v.rise, 1.55, [[0.5, 1, RISE_EASE]]),
        track(appOpacity, 1.75, [[0.45, 1, EASE_OUT]]),
        track(appScale, 1.75, [[0.45, 1, EASE_OUT]]),
      ]);
      running.current = anim;
      anim.start(({ finished }) => {
        if (finished) {
          end();
          onGone();
        }
      });
    },
    [appOpacity, appScale, end, landing, onGone, reveal, v],
  );

  const onLayout = useCallback(
    (e: LayoutChangeEvent) => {
      if (size) return;
      const { width: w, height: h } = e.nativeEvent.layout;
      setSize({ w, h });
      // Wait a frame so this first frame (identical to the native splash) has been drawn.
      requestAnimationFrame(() => void start(w, h));
    },
    [size, start],
  );

  // Never strand the app behind the splash, whatever happens above.
  useEffect(() => {
    const t = setTimeout(() => {
      SplashScreen.hide();
      if (!ended.current) reveal(200);
    }, 4000);
    return () => clearTimeout(t);
  }, [reveal]);

  const keyShift = (22 / 256) * S;
  const pivot = (KEY_PIVOT.x - 128) * u; // from the box's centre
  const turn = v.drift.interpolate({ inputRange: [0, 1], outputRange: ['0deg', '8deg'] });

  return (
    <Animated.View ref={root} style={[styles.fill, { opacity: v.stage, backgroundColor: nativeBg }]} onLayout={onLayout}>
      <StatusBar style={t.dark ? 'light' : 'dark'} />
      <Animated.View pointerEvents="none" style={[styles.fill, { backgroundColor: t.bg, opacity: v.themed }]} />
      {size && (
        <>
          <Animated.View
            pointerEvents="none"
            style={{
              position: 'absolute',
              left: -0.3 * size.w,
              top: -0.3 * size.h,
              width: 1.6 * size.w,
              height: 1.6 * size.h,
              opacity: v.aurora,
              transform: [{ scale: v.drift.interpolate({ inputRange: [0, 1], outputRange: [1.1, 1] }) }, { rotate: turn }],
            }}
          >
            <Aurora w={1.6 * size.w} h={1.6 * size.h} theme={t} />
          </Animated.View>
          <Animated.View pointerEvents="none" style={[styles.fill, { opacity: Animated.multiply(v.aurora, 0.5) }]}>
            <Grain w={size.w} h={size.h} color={t.dark ? '#fff' : '#000'} />
          </Animated.View>

          {/* The glow stays behind as the mark lifts away. */}
          <Animated.View
            pointerEvents="none"
            style={[
              styles.abs,
              { left: size.w / 2 - S, top: size.h / 2 - S, width: 2 * S, height: 2 * S, opacity: v.glow, transform: [{ scale: v.glowScale }] },
            ]}
          >
            <Glow size={2 * S} color={t.accent} />
          </Animated.View>

          <Animated.View
            pointerEvents="none"
            style={[
              styles.abs,
              {
                left: size.w / 2 - S / 2,
                top: size.h / 2 - S / 2,
                width: S,
                height: S,
                opacity: v.rise.interpolate({ inputRange: [0, 1], outputRange: [1, 0] }),
                transform: [
                  { translateX: v.rise.interpolate({ inputRange: [0, 1], outputRange: [0, lift.dx] }) },
                  { translateY: v.rise.interpolate({ inputRange: [0, 1], outputRange: [0, lift.dy] }) },
                  { scale: v.rise.interpolate({ inputRange: [0, 1], outputRange: [1, lift.scale] }) },
                ],
              },
            ]}
          >
            <Animated.View style={[styles.box, { transform: [{ scale: v.click }] }]}>
              <View style={styles.abs}>
                <KeyloMark size={S} part="lock" />
              </View>
              {LOCK_FACETS.map((_, i) => (
                <Animated.View key={i} style={[styles.abs, { opacity: v.facets[i] }]}>
                  <FacetHighlight size={S} index={i} brightness={1.35} />
                </Animated.View>
              ))}
              <View style={styles.abs}>
                <Sheen x={v.sheenX} opacity={v.sheenO} />
              </View>
              <Animated.View
                style={[
                  styles.abs,
                  {
                    width: S,
                    height: S,
                    transform: [
                      { translateX: v.key.interpolate({ inputRange: [0, 1], outputRange: [0, keyShift] }) },
                      { translateX: pivot },
                      { rotate: v.key.interpolate({ inputRange: [0, 1], outputRange: ['0deg', '6deg'] }) },
                      { translateX: -pivot },
                    ],
                  },
                ]}
              >
                <KeyloMark size={S} part="key" />
              </Animated.View>
            </Animated.View>
          </Animated.View>

          <Animated.View
            pointerEvents="none"
            style={[
              styles.word,
              {
                top: size.h / 2 + S / 2 + 26,
                opacity: v.word.interpolate({ inputRange: [0, 1, 2], outputRange: [0, 1, 0] }),
                transform: [{ translateY: v.word.interpolate({ inputRange: [0, 1, 2], outputRange: [10, 0, -8] }) }],
              },
            ]}
          >
            <Text style={[styles.title, { color: t.text }]} accessibilityRole="header">
              Keylo <Text style={[styles.vault, { color: t.accent }]}>Vault</Text>
            </Text>
            <Text style={[styles.tagline, { color: t.muted }]}>Your secrets, in hand.</Text>
          </Animated.View>

          {skippable && (
            <Pressable
              style={styles.fill}
              onPress={() => reveal(180)}
              accessibilityRole="button"
              accessibilityLabel="Skip intro"
              testID="intro-skip"
            />
          )}
        </>
      )}
      {!size && <View style={styles.fill} />}
    </Animated.View>
  );
}

/** Blurred glows in the theme's accent, approximated by soft radial gradients (no blur filter in RN without new native deps). */
function Aurora({ w, h, theme: t }: { w: number; h: number; theme: Theme }) {
  const id = useSvgId();
  // Softer on a light background, where full-strength colour would look muddy.
  const k = t.dark ? 1 : 0.55;
  const glows: [number, number, number, number, string, number][] = [
    [0.3, 0.38, 0.4, 0.32, t.accent, 0.55 * k],
    [0.72, 0.58, 0.36, 0.3, brighten(t.accent, 0.75), 0.5 * k],
    [0.5, 0.9, 0.5, 0.4, brighten(t.accent, 1.35), 0.25 * k],
  ];
  return (
    <Svg width={w} height={h}>
      <Defs>
        {glows.map(([, , , , c, o], i) => (
          <RadialGradient key={i} id={`${id}${i}`} cx="50%" cy="50%" r="50%">
            <Stop offset="0" stopColor={c} stopOpacity={o} />
            {/* The CSS blur softens the edge: let it fade a little past the gradient's 70% stop. */}
            <Stop offset="0.45" stopColor={c} stopOpacity={o * 0.45} />
            <Stop offset="0.8" stopColor={c} stopOpacity={0} />
          </RadialGradient>
        ))}
      </Defs>
      {glows.map(([x, y, rx, ry], i) => (
        <Ellipse key={i} cx={x * w} cy={y * h} rx={rx * w} ry={ry * h} fill={`url(#${id}${i})`} />
      ))}
    </Svg>
  );
}

/** The prototype's faint crossed-line texture. */
function Grain({ w, h, color }: { w: number; h: number; color: string }) {
  const id = useSvgId();
  // Lines 22 px apart, perpendicular to the CSS gradient angles of 60 and -60 degrees.
  const lines = (angle: number, pid: string) => (
    <Pattern id={pid} patternUnits="userSpaceOnUse" width={22} height={22} patternTransform={`rotate(${angle})`}>
      <Line x1={0.5} y1={0} x2={0.5} y2={22} stroke={color} strokeWidth={1} />
    </Pattern>
  );
  return (
    <Svg width={w} height={h}>
      <Defs>
        {lines(60, `${id}a`)}
        {lines(-60, `${id}b`)}
      </Defs>
      <G opacity={0.07}>
        <Rect width={w} height={h} fill={`url(#${id}a)`} />
        <Rect width={w} height={h} fill={`url(#${id}b)`} />
      </G>
    </Svg>
  );
}

function Glow({ size, color }: { size: number; color: string }) {
  const id = useSvgId();
  return (
    <Svg width={size} height={size}>
      <Defs>
        <RadialGradient id={id} cx="50%" cy="50%" r="50%">
          <Stop offset="0" stopColor={brighten(color, 1.15)} stopOpacity={0.55} />
          <Stop offset="0.6" stopColor={color} stopOpacity={0.15} />
          <Stop offset="1" stopColor={color} stopOpacity={0} />
        </RadialGradient>
      </Defs>
      <Circle cx={size / 2} cy={size / 2} r={size / 2} fill={`url(#${id})`} />
    </Svg>
  );
}

const AnimatedRect = Animated.createAnimatedComponent(Rect);

/** The light bar that sweeps the lock piece, clipped to it. JS-driven: it moves an SVG attribute. */
function Sheen({ x, opacity }: { x: Animated.Value; opacity: Animated.Value }) {
  const id = useSvgId();
  return (
    <Svg width={S} height={S} viewBox="0 0 256 256">
      <Defs>
        <LinearGradient id={`${id}g`} x1="0" y1="0" x2="1" y2="0">
          <Stop offset="0" stopColor="#fff" stopOpacity={0} />
          <Stop offset="0.5" stopColor="#fff" stopOpacity={0.75} />
          <Stop offset="1" stopColor="#fff" stopOpacity={0} />
        </LinearGradient>
        <ClipPath id={`${id}c`}>
          <Path d={LOCK_OUTLINE} />
        </ClipPath>
      </Defs>
      <G clipPath={`url(#${id}c)`}>
        <G transform="rotate(20 128 128)">
          <AnimatedRect x={Animated.add(x, 40)} y={-40} width={60} height={340} fill={`url(#${id}g)`} opacity={opacity} />
        </G>
      </G>
    </Svg>
  );
}

const styles = StyleSheet.create({
  fill: { position: 'absolute', left: 0, top: 0, right: 0, bottom: 0 },
  abs: { position: 'absolute', left: 0, top: 0 },
  box: { width: S, height: S },
  word: { position: 'absolute', left: 0, right: 0, alignItems: 'center' },
  title: { fontSize: 30, fontWeight: '600', letterSpacing: 0.5 },
  vault: { fontWeight: '500' },
  tagline: { fontSize: 13.5, letterSpacing: 0.2, marginTop: 6 },
});
