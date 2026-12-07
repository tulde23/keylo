Pod::Spec.new do |s|
  s.name           = 'KeyloAutofill'
  s.version        = '0.1.0'
  s.summary        = "Whether Keylo is turned on in iOS password AutoFill"
  s.description    = 'Tells the app whether Keylo is a password provider in AutoFill & Passwords, and opens that screen. The filling is the KeyloAutofill extension.'
  s.author         = ''
  s.homepage       = 'https://github.com/tulde23/keylo'
  s.platforms      = { :ios => '15.1' }
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'AuthenticationServices'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
  }

  s.source_files = "**/*.{h,m,mm,swift}"
end
