import type { APIContext } from 'astro';
import { getPosts, groupByTag, postUrl, tagUrl } from '../site';

export async function GET({ site }: APIContext) {
  const posts = await getPosts();
  const paths = ['/', '/about/', ...posts.map(postUrl), ...groupByTag(posts).map(([tag]) => tagUrl(tag))];
  const urls = paths.map((path) => `<url><loc>${new URL(path, site)}</loc></url>`).join('');
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls}</urlset>`,
    { headers: { 'Content-Type': 'application/xml' } },
  );
}
