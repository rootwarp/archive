import { existsSync, readFileSync } from 'node:fs';

/**
 * Sets `$$…$$` standing alone as a display formula, also when it is written on
 * one line, which remark-math would otherwise treat as part of the text.
 */
export function remarkFormulas() {
  return (tree) => {
    tree.children = tree.children.map((node) => {
      const only = node.type === 'paragraph' && node.children.length === 1 && node.children[0];
      const math = node.type === 'math' ? node : only?.type === 'inlineMath' ? only : undefined;
      if (!math) return node;
      return {
        type: 'paragraph',
        data: { hProperties: { className: ['formula'] } },
        children: [
          {
            type: 'inlineMath',
            value: math.value,
            data: {
              hName: 'code',
              hProperties: { className: ['language-math', 'math-display'] },
              hChildren: [{ type: 'text', value: math.value }],
            },
          },
        ],
      };
    });
  };
}

const el = (tagName, properties, children) => ({
  type: 'element',
  tagName,
  properties,
  children,
});

const isBlank = (node) => node.type === 'text' && !node.value.trim();

/**
 * A paragraph holding only an image becomes a <figure>, with the image's title
 * as the caption. `![alt](figure:name "caption")` draws src/figures/name.html
 * in place, so the drawing uses the page's own font and colours.
 */
export function rehypeFigures() {
  return (tree) => {
    tree.children = tree.children.map((node) => {
      if (node.tagName !== 'p') return node;
      const [img, ...rest] = node.children.filter((child) => !isBlank(child));
      if (img?.tagName !== 'img' || rest.length) return node;

      const { src, alt, title } = img.properties;
      let picture;
      if (src.startsWith('figure:')) {
        const file = new URL(`../src/figures/${src.slice(7)}.html`, import.meta.url);
        if (!existsSync(file)) throw new Error(`No drawing at ${file.pathname}`);
        picture = el('div', { className: ['drawing'], role: 'group', ariaLabel: alt }, [
          { type: 'raw', value: readFileSync(file, 'utf8') },
        ]);
      } else {
        delete img.properties.title;
        // Screenshots are unreadable at column width, so they open full size.
        picture = el('a', { href: src }, [img]);
      }
      const caption = title && el('figcaption', {}, [{ type: 'text', value: title }]);
      return el('figure', {}, caption ? [picture, caption] : [picture]);
    });
  };
}

/**
 * Hides a number typed in front of a heading, as the design adds its own. It
 * stays in the heading's id, so old links to `#1-why-separate…` still work.
 */
export const withoutNumber = (text) => text.replace(/^\d+\.\s+/, '');

/** Wraps each h2 and what follows it in a section, numbered in the margin. */
export function rehypeSections() {
  return (tree) => {
    const sections = [];
    let number = 0;
    const open = (label) => {
      const body = el('div', { className: ['body'] }, []);
      const margin = el('div', { className: ['number'], ariaHidden: 'true' }, [
        { type: 'text', value: label },
      ]);
      sections.push(el('section', { className: ['numbered'] }, [margin, body]));
      return body;
    };

    let body;
    for (const node of tree.children) {
      if (node.tagName === 'section' && 'dataFootnotes' in node.properties) {
        open('').children.push(node);
        body = undefined;
        continue;
      }
      if (node.tagName === 'h2') {
        body = open(String(++number));
        const [first] = node.children;
        if (first?.type === 'text') first.value = withoutNumber(first.value);
      } else if (!body) {
        if (isBlank(node)) continue;
        body = open('');
      }
      body.children.push(node);
    }
    tree.children = sections;
  };
}
