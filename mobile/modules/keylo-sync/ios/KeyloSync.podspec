Pod::Spec.new do |s|
  s.name           = 'KeyloSync'
  s.version        = '0.1.0'
  s.summary        = "Keylo's sync folder on iOS"
  s.description    = 'Picks a folder in the Files app (iCloud Drive, Google Drive or any other provider), keeps a security-scoped bookmark to it, and reads and writes its files with file coordination.'
  s.author         = ''
  s.homepage       = 'https://github.com/tulde23/keylo'
  s.platforms      = { :ios => '15.1' }
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'UIKit', 'UniformTypeIdentifiers'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
  }

  s.source_files = "**/*.{h,m,mm,swift}"
end
