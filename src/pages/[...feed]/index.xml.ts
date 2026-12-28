import rss from '@astrojs/rss';
import type { APIContext } from 'astro';
import { getPosts, groupByTag, postUrl, site, type Post } from '../../site';

// /index.xml, plus the per-section feeds the previous site served.
export async function getStaticPaths() {
  const posts = await getPosts();
  const byTag = groupByTag(posts);
  return [
    { params: { feed: undefined }, props: { posts } },
    { params: { feed: 'posts' }, props: { posts } },
    ...byTag.map(([tag, tagged]) => ({ params: { feed: `tags/${tag}` }, props: { posts: tagged } })),
    ...byTag
      .filter(([tag]) => ['crypto', 'ethereum'].includes(tag))
      .map(([tag, tagged]) => ({ params: { feed: `categories/${tag}` }, props: { posts: tagged } })),
  ];
}

export function GET({ props, site: origin }: APIContext<{ posts: Post[] }>) {
  return rss({
    title: site.title,
    description: site.description,
    site: origin!,
    items: props.posts.map((post) => ({
      title: post.data.title,
      description: post.data.description,
      link: postUrl(post),
      pubDate: post.data.date,
    })),
    customData: '<language>en</language>',
  });
}
