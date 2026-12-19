/**
 * A saved photo, full screen: pinch to zoom, drag to move it once it's zoomed, double-tap to zoom in
 * or back out. Close, Back, or a tap on Close leaves it. The picture is already in memory (it was
 * shown on the secret's page); nothing is read again.
 */
import React, { useRef, useState } from 'react';
import { Image, Modal, PanResponder, StyleSheet, Text, View, type GestureResponderEvent } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { IconButton } from './ui';

const MAX = 4;
const distance = (e: GestureResponderEvent) => {
  const [a, b] = e.nativeEvent.touches;
  return a && b ? Math.hypot(a.pageX - b.pageX, a.pageY - b.pageY) : 0;
};

export default function PhotoViewer({ uri, title, onClose }: { uri?: string; title: string; onClose: () => void }) {
  const insets = useSafeAreaInsets();
  const [view, setView] = useState({ scale: 1, x: 0, y: 0 });
  const start = useRef({ scale: 1, x: 0, y: 0, dist: 0 });
  const lastTap = useRef(0);
  const current = useRef(view);
  current.current = view;

  const responder = useRef(
    PanResponder.create({
      onStartShouldSetPanResponder: () => true,
      onMoveShouldSetPanResponder: () => true,
      onPanResponderGrant: (e) => {
        start.current = { ...current.current, dist: distance(e) };
        const now = Date.now();
        if (e.nativeEvent.touches.length === 1 && now - lastTap.current < 280) {
          setView(current.current.scale > 1 ? { scale: 1, x: 0, y: 0 } : { scale: 2.5, x: 0, y: 0 });
          lastTap.current = 0;
        } else {
          lastTap.current = now;
        }
      },
      onPanResponderMove: (e, g) => {
        const d = distance(e);
        if (d > 0) {
          if (!start.current.dist) start.current = { ...current.current, dist: d };
          const scale = Math.min(MAX, Math.max(1, (start.current.scale * d) / start.current.dist));
          setView({ ...current.current, scale });
        } else if (current.current.scale > 1) {
          setView({ scale: current.current.scale, x: start.current.x + g.dx, y: start.current.y + g.dy });
        }
      },
      onPanResponderRelease: () => {
        if (current.current.scale <= 1.02) setView({ scale: 1, x: 0, y: 0 });
      },
    }),
  ).current;

  const close = () => {
    setView({ scale: 1, x: 0, y: 0 });
    onClose();
  };

  return (
    <Modal visible={!!uri} animationType="fade" onRequestClose={close} statusBarTranslucent supportedOrientations={['portrait', 'landscape']}>
      <View style={styles.back} {...responder.panHandlers}>
        {uri && (
          <Image source={{ uri }} resizeMode="contain" accessibilityLabel={title} accessibilityIgnoresInvertColors
            style={[StyleSheet.absoluteFill, { transform: [{ translateX: view.x }, { translateY: view.y }, { scale: view.scale }] }]} />
        )}
      </View>
      <View style={[styles.bar, { paddingTop: insets.top + 4 }]}>
        <Text style={styles.title} numberOfLines={1} accessibilityRole="header">{title}</Text>
        <IconButton name="close" label="Close" color="#FFFFFF" onPress={close} />
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  back: { flex: 1, backgroundColor: '#000' },
  bar: { position: 'absolute', left: 0, right: 0, top: 0, flexDirection: 'row', alignItems: 'center', paddingLeft: 16, paddingRight: 8, backgroundColor: 'rgba(0,0,0,0.45)' },
  title: { flex: 1, color: '#FFFFFF', fontSize: 17, fontWeight: '600' },
});
