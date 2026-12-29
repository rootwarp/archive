import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { glob } from 'astro/loaders';

const posts = defineCollection({
  loader: glob({
    base: './src/content/posts',
    pattern: '*.md',
    // The file name is the address, as it was on the previous site.
    generateId: ({ entry }) => entry.replace(/\.md$/, ''),
  }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    date: z.coerce.date(),
    tags: z.array(z.string()).default([]),
    draft: z.boolean().default(false),
  }),
});

// One file for each topic of a day: 2026-12-29-security.toml is /news/2026-12-29-security/.
const news = defineCollection({
  loader: glob({ base: './src/content/news', pattern: '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]-*.toml' }),
  schema: z.strictObject({
    topic: z.string().min(1),
    summary: z.string(),
    /** A remark under the stories. */
    note: z.string().optional(),
    items: z
      .array(
        z.strictObject({
          title: z.string(),
          text: z.string(),
          sources: z.array(z.strictObject({ name: z.string(), url: z.url({ protocol: /^https?$/ }) })).min(1),
        }),
      )
      .min(1),
  }),
});

export const collections = { posts, news };
