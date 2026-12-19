/**
 * The scroll view for every form: the field you're typing in stays above the keyboard, a tap on a
 * button doesn't just close the keyboard first, and it keeps the header's insets. On iOS the system
 * moves the content (automaticallyAdjustKeyboardInsets). In a sheet or modal on Android, which
 * doesn't resize for the keyboard, it adds the keyboard's height below the content instead.
 */
import React, { forwardRef, useEffect, useState } from 'react';
import { Keyboard, Platform, ScrollView, type ScrollViewProps } from 'react-native';

/** How tall the on-screen keyboard is now (0 when it's closed). */
export function useKeyboardHeight(): number {
  const [height, setHeight] = useState(0);
  useEffect(() => {
    const ios = Platform.OS === 'ios';
    const show = Keyboard.addListener(ios ? 'keyboardWillShow' : 'keyboardDidShow', (e) => setHeight(e.endCoordinates.height));
    const hide = Keyboard.addListener(ios ? 'keyboardWillHide' : 'keyboardDidHide', () => setHeight(0));
    return () => {
      show.remove();
      hide.remove();
    };
  }, []);
  return height;
}

export const FormScroll = forwardRef<ScrollView, ScrollViewProps & {
  /** It sits in a Modal or a sheet, where Android doesn't make room for the keyboard by itself. */
  inModal?: boolean;
}>(function FormScroll({ inModal, contentContainerStyle, children, ...rest }, ref) {
  const keyboard = useKeyboardHeight();
  const pad = inModal && Platform.OS === 'android' ? keyboard : 0;
  return (
    <ScrollView
      ref={ref}
      style={{ backgroundColor: 'transparent' }}
      contentInsetAdjustmentBehavior="automatic"
      automaticallyAdjustKeyboardInsets
      keyboardShouldPersistTaps="handled"
      keyboardDismissMode="interactive"
      {...rest}
      contentContainerStyle={[contentContainerStyle, pad ? { paddingBottom: pad + 24 } : null]}
    >
      {children}
    </ScrollView>
  );
});
