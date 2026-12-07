import { registerRootComponent } from 'expo';
import { AppRegistry } from 'react-native';

import App from './App';
import AutofillApp from './src/autofill/AutofillScreen';

// registerRootComponent calls AppRegistry.registerComponent('main', () => App);
// It also ensures that whether you load the app in Expo Go or in a native build,
// the environment is set up appropriately
registerRootComponent(App);

// Android's autofill opens Keylo's fill screen in its own activity (modules/keylo-autofill): a
// second root in the same JS runtime, so it shares the vault.
AppRegistry.registerComponent('autofill', () => AutofillApp);
