Pod::Spec.new do |s|
  s.name           = 'KeyloKeys'
  s.version        = '0.1.0'
  s.summary        = "Keylo's hardware key and clipboard on iOS"
  s.description    = 'Wraps the vault key with a Secure Enclave key (a Keychain key behind Face ID or the passcode where there is none), and copies values local-only with an expiry.'
  s.author         = ''
  s.homepage       = 'https://github.com/tulde23/keylo'
  s.platforms      = { :ios => '15.1' }
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'LocalAuthentication', 'Security', 'CryptoKit'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
  }

  s.source_files = "**/*.{h,m,mm,swift}"
end
