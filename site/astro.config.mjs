// keylo.dev: the marketing pages (src/pages) and the docs (src/content/docs, built by Starlight).
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { readFileSync } from 'node:fs';

// Where a download started (see the file), on every docs page.
const downloadSource = readFileSync(new URL('./src/scripts/download-source.js', import.meta.url), 'utf8');

export default defineConfig({
  site: 'https://keylo.dev',
  trailingSlash: 'ignore',
  redirects: { '/docs/phone-app': '/docs/mobile-app/' },
  integrations: [
    starlight({
      title: 'Keylo',
      description:
        'Keylo: secrets for you, access for your agents. A password manager and locked-down vault whose AI agents use your secrets under rules only you can change, without ever seeing them.',
      logo: { src: './src/assets/keylo.svg', alt: 'Keylo' },
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/tulde23/keylo' }],
      editLink: { baseUrl: 'https://github.com/tulde23/keylo/edit/main/site/' },
      customCss: [
        '@fontsource/inter/400.css',
        '@fontsource/inter/500.css',
        '@fontsource/inter/600.css',
        '@fontsource/space-grotesk/600.css',
        '@fontsource/space-grotesk/700.css',
        '@fontsource/jetbrains-mono/400.css',
        './src/styles/docs.css',
      ],
      head: [
        { tag: 'meta', attrs: { property: 'og:image', content: 'https://keylo.dev/og.png' } },
        { tag: 'meta', attrs: { property: 'og:image:width', content: '1024' } },
        { tag: 'meta', attrs: { property: 'og:image:height', content: '500' } },
        { tag: 'meta', attrs: { name: 'twitter:card', content: 'summary_large_image' } },
        { tag: 'script', content: downloadSource },
      ],
      lastUpdated: false,
      sidebar: [
        { label: 'Start', items: ['docs', 'docs/install', 'docs/quick-start', 'docs/concepts'] },
        {
          label: 'AI agents and access control',
          items: [
            'docs/agents',
            'docs/connect-agents',
            'docs/access-keys',
            'docs/app-only',
            'docs/egress-and-command-rules',
            'docs/keylo-shell',
            'docs/launch-apps',
            'docs/fewer-prompts',
            'docs/mcp-tools',
            'docs/servers-and-containers',
          ],
        },
        {
          label: 'Security',
          items: [
            'docs/security',
            'docs/security/agent-access',
            'docs/security/command-isolation',
            'docs/security/signed-policy',
            'docs/security/unlocking',
            'docs/security/encryption',
            'docs/security/attack-vectors',
            'docs/security/testing',
            'docs/security/post-quantum',
          ],
        },
        {
          label: 'Your vault',
          items: [
            'docs/desktop-app',
            'docs/security-profile',
            'docs/mobile-app',
            'docs/browser-extension',
            'docs/sync',
            'docs/organize',
            'docs/one-time-codes',
            'docs/import-export-backup',
            'docs/doctor',
            'docs/panic-button',
            'docs/linked-vaults',
          ],
        },
        {
          label: 'Reference',
          items: [
            'docs/reference/cli',
            'docs/reference/configuration',
            'docs/reference/backup-format',
            'docs/reference/troubleshooting',
            'docs/reference/faq',
          ],
        },
      ],
    }),
  ],
});
