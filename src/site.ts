import { getCollection, type CollectionEntry } from 'astro:content';

export type Post = CollectionEntry<'posts'>;
export type News = CollectionEntry<'news'>;

export const site = {
  title: 'archive @rootwarp',
  author: 'rootwarp',
  role: 'Software engineer',
  worksOn: 'Go, backend, Kubernetes, validators',
  description:
    'Technical archive of rootwarp, a software engineer working on Go, backend, Kubernetes and validators.',
  since: 2024,
  github: 'https://github.com/rootwarp/',
  x: 'https://x.com/rootwarp/',
  /** Google Analytics Measurement ID, 'G-…'. While empty, no page loads Google Analytics. */
  analyticsId: 'G-S6MDRNXMKD',
};

/** Published posts, newest first. Drafts show only while previewing. */
export async function getPosts(): Promise<Post[]> {
  const posts = await getCollection('posts', ({ data }) => import.meta.env.DEV || !data.draft);
  return posts.sort((a, b) => b.data.date.getTime() - a.data.date.getTime());
}

/** News posts, newest first. The id is the date and the topic. */
export async function getNews(): Promise<News[]> {
  return (await getCollection('news')).sort((a, b) => b.id.localeCompare(a.id));
}

/** Topics with their posts, the most used first. */
export function groupByTag(posts: Post[]): [string, Post[]][] {
  const tags = new Map<string, Post[]>();
  for (const post of posts) {
    for (const tag of post.data.tags) tags.set(tag, [...(tags.get(tag) ?? []), post]);
  }
  return [...tags].sort(([a, x], [b, y]) => y.length - x.length || a.localeCompare(b));
}

export const postUrl = (post: Post) => `/posts/${post.id}/`;
export const newsDay = (news: News) => news.id.slice(0, 10);
export const newsUrl = (news: News) => `/news/${news.id}/`;
export const tagUrl = (tag: string) => `/tags/${tag}/`;

/** The calendar day in Seoul, where the posts are written: 2026-10-18. */
export const day = (date: Date) => date.toLocaleDateString('sv-SE', { timeZone: 'Asia/Seoul' });

/** Whole minutes at 220 words a minute, code included. */
export const minutes = (post: Post) =>
  Math.max(1, Math.round((post.body ?? '').split(/\s+/).length / 220));
