// NVD text and RSS titles carry HTML entities (&quot;, &#8216;) that React would show as typed.
const ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '–',
  mdash: '—',
  hellip: '…',
};
const MAX_CODE_POINT = 0x10ffff;
const entityText = (entity: string, name: string): string => {
  if (!name.startsWith('#')) {
    return ENTITIES[name.toLowerCase()] ?? entity;
  }
  const isHex = name[1] === 'x' || name[1] === 'X';
  const code = isHex ? parseInt(name.slice(2), 16) : Number(name.slice(1));
  // Postgres text cannot hold a NUL byte.
  return code > 0 && code <= MAX_CODE_POINT ? String.fromCodePoint(code) : entity;
};
export const decodeEntities = (text: string): string =>
  text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, entityText);
