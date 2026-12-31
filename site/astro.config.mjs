// keylo.dev: the marketing pages (src/pages) and the docs (src/content/docs, built by Starlight).
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { readFileSync } from 'node:fs';

// Where a download started (see the file), on every docs page.
const downloadSource = readFileSync(new URL('./src/scripts/download-source.js', import.meta.url), 'utf8');

// A docs diagram wider than the screen scrolls sideways: give it keyboard focus and a name, and
// show a scroll cue (docs.css), only while it does.
const diagramScroll = `(() => {
  const mark = () => {
    for (const f of document.querySelectorAll('figure.diagram')) {
      const scrolls = f.scrollWidth > f.clientWidth + 1;
      f.classList.toggle('scrolls', scrolls);
      if (scrolls) {
        f.tabIndex = 0;
        f.setAttribute('role', 'region');
        f.setAttribute('aria-label', 'Diagram, scrolls sideways');
      } else {
        f.removeAttribute('tabindex');
        f.removeAttribute('role');
        f.removeAttribute('aria-label');
      }
    }
  };
  addEventListener('DOMContentLoaded', mark);
  addEventListener('resize', mark);
})();`;

export default defineConfig({
  site: 'https://keylo.dev',
  trailingSlash: 'ignore',
  redirects: { '/docs/phone-app': '/docs/mobile-app/' },
  integrations: [
    starlight({
      title: 'Keylo',
      description:
        'Keylo: secrets for you, access for your agents. A password manager and locked-down vault whose AI agents use your secrets under rules only you can change, without ever seeing them.',
      // The site title says "Keylo" right beside the logo.
      logo: { src: './src/assets/keylo.svg', alt: '' },
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/tulde23/keylo' }],
      editLink: { baseUrl: 'https://github.com/tulde23/keylo/edit/main/site/' },
      components: {
        // Preloads the main fonts.
        Head: './src/components/Head.astro',
        // A Download button in the header, beside GitHub.
        SocialIcons: './src/components/SocialIcons.astro',
      },
      // Latin only: the site is in English, and the other alphabets' @font-face rules held up the
      // first paint.
      customCss: [
        '@fontsource/inter/latin-400.css',
        '@fontsource/inter/latin-500.css',
        '@fontsource/inter/latin-600.css',
        '@fontsource/space-grotesk/latin-600.css',
        '@fontsource/space-grotesk/latin-700.css',
        '@fontsource/jetbrains-mono/latin-400.css',
        './src/styles/docs.css',
      ],
      head: [
        { tag: 'meta', attrs: { property: 'og:image', content: 'https://keylo.dev/og.png' } },
        { tag: 'meta', attrs: { property: 'og:image:width', content: '1024' } },
        { tag: 'meta', attrs: { property: 'og:image:height', content: '500' } },
        { tag: 'meta', attrs: { name: 'twitter:card', content: 'summary_large_image' } },
        { tag: 'script', content: downloadSource },
        { tag: 'script', content: diagramScroll },
      ],
      lastUpdated: false,
      sidebar: [
        { label: 'Start', items: ['docs', 'docs/install', 'docs/quick-start', 'docs/concepts'] },
        {
          label: 'Your vault',
          items: [
            'docs/desktop-app',
            'docs/security-profile',
            'docs/security-keys',
            { slug: 'docs/mobile-app', label: 'The mobile app' },
            'docs/browser-extension',
            'docs/ssh-agent',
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
            'docs/security/verify-a-release',
            'docs/security/post-quantum',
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
