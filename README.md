# archive

Archiving knowledges. Published at <https://archive.rootwarp.xyz>, built with [Astro](https://astro.build).

## Preview

Needs Node 22.23.4 or newer.

```sh
npm ci
npm run dev      # preview while writing, drafts included
npm run build    # the site as it is published, in dist/
```

A push to `main` builds and publishes the site.

## Add a post

Create `src/content/posts/2026-0002-a_short_name.md`. The file name becomes the address, so don't rename it after publishing.

```md
+++
title = "Title"
description = "One sentence, shown in the index and the feed."
date = 2026-12-29T09:00:00+09:00
tags = ["ethereum"]
draft = true
+++

## First section
```

- **Sections** (`##`) are numbered by the design, and listed under Contents.
- **Formulas** go between `$…$` in a sentence, or `$$…$$` on their own.
- **Pictures** go in `public/img/`. Write `![what it shows](/img/name.png "caption")`.
- **Drawings** that use the page's font and colours go in `src/figures/name.html`. Write `![what it shows](figure:name "caption")`. Restart the preview to see a changed drawing.
