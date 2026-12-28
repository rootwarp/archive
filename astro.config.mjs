import { defineConfig } from 'astro/config';
import { rehypeHeadingIds, unified } from '@astrojs/markdown-remark';
import remarkMath from 'remark-math';
import rehypeKatex from 'rehype-katex';
import { rehypeFigures, rehypeSections, remarkFormulas } from './plugins/markdown.mjs';
import { codeTheme } from './plugins/code-theme.mjs';

export default defineConfig({
  site: 'https://archive.rootwarp.xyz',
  trailingSlash: 'always',
  // Addresses the previous Hugo site served.
  redirects: {
    '/posts/': '/',
    '/tags/': '/#topics',
    '/categories/': '/#topics',
    '/categories/crypto/': '/tags/crypto/',
    '/categories/ethereum/': '/tags/ethereum/',
    '/authors/': '/about/',
    '/authors/rootwarp/': '/about/',
    '/series/': '/',
  },
  markdown: {
    processor: unified({
      remarkPlugins: [remarkMath, remarkFormulas],
      remarkRehype: { footnoteLabel: 'Notes', footnoteLabelProperties: {} },
      rehypePlugins: [
        rehypeHeadingIds,
        [rehypeKatex, { output: 'mathml' }],
        rehypeFigures,
        rehypeSections,
      ],
    }),
    shikiConfig: {
      themes: { light: codeTheme('light'), dark: codeTheme('dark') },
      langAlias: { golang: 'go' },
    },
  },
});
