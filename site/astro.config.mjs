// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { shellFreeSearch } from './scripts/search-integration.mjs';

export default defineConfig({
  site: 'https://bot-marshal.sh',
  trailingSlash: 'always',
  integrations: [
    shellFreeSearch(starlight({
      title: 'bot-marshal',
      description:
        'An egress firewall for AI agents: default-deny per-request policy, credentials injected at the boundary, and a complete audit trail.',
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/gregbacchus/bot-marshal' },
      ],
      customCss: ['./src/styles/theme.css'],
      components: { Head: './src/components/Head.astro' },
      editLink: { baseUrl: 'https://github.com/gregbacchus/bot-marshal/edit/main/' },
      lastUpdated: true,
      expressiveCode: { themes: ['github-dark-default', 'github-light'] },
      sidebar: [
        {
          label: 'Start here',
          items: [
            { slug: 'overview', label: 'Documentation index' },
            { slug: 'getting-started' },
            { slug: 'guides/read-only-github', label: 'Try read-only GitHub access' },
            { slug: 'concepts' },
          ],
        },
        {
          // Absolute URLs preserve section anchors through Starlight's path formatter.
          label: 'Explore features',
          items: [
            { label: 'Request rules', link: 'https://bot-marshal.sh/configuration/policy-layers/#rules' },
            { label: 'Secret injection', link: 'https://bot-marshal.sh/configuration/transforms/#secret-injection' },
            { slug: 'configuration/oauth2', label: 'OAuth login and renewal' },
            { slug: 'configuration/llm-routing', label: 'Model and provider routing' },
            { label: 'MCP tool controls', link: 'https://bot-marshal.sh/configuration/policy-layers/#mcp' },
            { label: 'Credential leak detection', link: 'https://bot-marshal.sh/configuration/policy-layers/#dlp' },
            { label: 'Agent identity and isolation', link: 'https://bot-marshal.sh/configuration/identity/' },
            { slug: 'configuration/decision-apis', label: 'Native decision APIs' },
            { slug: 'configuration/mail', label: 'Filtered mailbox access' },
            { slug: 'configuration/decision-models', label: 'Embedded decision models' },
            { label: 'AI request judge', link: 'https://bot-marshal.sh/configuration/policy-layers/#judge' },
            { label: 'Header rewriting', link: 'https://bot-marshal.sh/configuration/transforms/#header-transforms' },
            { label: 'Response size limits', link: 'https://bot-marshal.sh/configuration/transforms/#response-size-limits' },
            { label: 'Management API and reload', link: 'https://bot-marshal.sh/operations/' },
            { label: 'Audit trail', link: 'https://bot-marshal.sh/observability/#the-audit-log' },
          ],
        },
        {
          label: 'Configuration',
          items: [
            { slug: 'configuration' },
            { slug: 'configuration/profiles' },
            { slug: 'configuration/policy-layers' },
            { slug: 'configuration/bundles' },
            { slug: 'configuration/bind-groups' },
            { slug: 'configuration/transforms' },
            { slug: 'configuration/identity' },
            { slug: 'configuration/mail' },
            { slug: 'configuration/decision-models' },
            { slug: 'configuration/secret-injection-examples' },
          ],
        },
        {
          label: 'Running it',
          items: [
            { slug: 'cli' },
            { slug: 'capture' },
            { slug: 'observability' },
            { slug: 'operations' },
            { slug: 'production' },
            { slug: 'kubernetes' },
            { slug: 'troubleshooting' },
          ],
        },
        {
          label: 'Design',
          items: [
            { slug: 'roadmap' },
            { label: 'Architecture decisions', items: [{ autogenerate: { directory: 'adr' } }] },
          ],
        },
      ],
    })),
  ],
});
