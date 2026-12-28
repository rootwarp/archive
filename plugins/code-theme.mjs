// Code is set in the page's own ink: keywords are bold, comments are grey.
const colors = {
  light: { ink: '#111111', muted: '#50504d' },
  dark: { ink: '#deded9', muted: '#a3a39e' },
};

export function codeTheme(type) {
  const { ink, muted } = colors[type];
  return {
    name: `spec-${type}`,
    type,
    colors: { 'editor.foreground': ink, 'editor.background': '#00000000' },
    tokenColors: [
      { settings: { foreground: ink } },
      {
        scope: ['keyword', 'storage', 'constant.language'],
        settings: { foreground: ink, fontStyle: 'bold' },
      },
      { scope: ['keyword.operator'], settings: { foreground: ink, fontStyle: '' } },
      {
        scope: ['comment', 'punctuation.definition.comment', 'string.quoted.docstring'],
        settings: { foreground: muted },
      },
    ],
  };
}
