/**
 * What one person writes is printed for the others: to a terminal, or to an agent that acts on it.
 * So no text may act there by itself, or show other words than it holds. That is what the control
 * and the format characters of Unicode do (Cc and Cf: escape codes, a carriage return, the marks
 * that turn or hide a text), and its two line ends of its own. They do not go into the base, and
 * from the rows that hold one all the same they are not printed.
 */
const NOT_PLAIN = '\\p{Cc}\\p{Cf}\\u2028\\u2029';
const IN_A_TEXT = new RegExp(`(?![\\n\\t])[${NOT_PLAIN}]`, 'gu');
const BREAKS = /[\t\n\v\f\r\u0085\u2028\u2029]+/g;

/** A text without them; its line breaks and its tabs stay. */
export const printable = (text: string): string => text.replace(IN_A_TEXT, '');

/** JSON with each of them as an escape, so that a program still gets every character. */
export const printableJson = (json: string): string =>
  json.replace(IN_A_TEXT, (found) => Array.from({ length: found.length }, (_, i) => `\\u${found.charCodeAt(i).toString(16).padStart(4, '0')}`).join(''));

/** A name, or other words that stand in one line of the output: a line break in it cannot make a line of its own. */
export const inOneLine = (text: string): string => text.replace(BREAKS, ' ');

/** What is wrong with a text that somebody wants to write, in words, or null. */
export function notPlain(text: string, lines: 'one line' | 'more lines'): string | null {
  // A file from another system can end its lines with both characters.
  const looked = lines === 'one line' ? text.trim() : text.replaceAll('\r\n', '\n');
  if (lines === 'one line' && /[\n\r\u2028\u2029]/.test(looked)) return 'must be one line: take the line breaks out';
  const at = looked.search(IN_A_TEXT);
  if (at < 0) return null;
  const code = looked.codePointAt(at)!.toString(16).toUpperCase().padStart(4, '0');
  const where = lines === 'one line' ? '' : `, in line ${looked.slice(0, at).split('\n').length}`;
  return `has a character that does not show (U+${code}${where}): take it out`;
}
