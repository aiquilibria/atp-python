// A small, safe Markdown renderer for the agent's answers.
//
// It builds a plain tree of {tag, attrs, children} (children: nodes or
// strings) and never produces an element that loads or navigates: links
// and images are shown as text (the link's text, then its address, muted).
// Raw HTML is text. The work is linear in the input: every search for a
// closing marker moves forward only, and nesting is bounded.
//
// A text that is still being written is rendered the same way (parseOpen,
// stream): what its end leaves unfinished is shown as it will most likely
// be read once it is finished, and never as raw markers that then vanish.

export function h(tag, attrs, children) {
  const list = [];
  const add = (c) => {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else if (typeof c === 'object') list.push(c);
    else if (list.length && typeof list[list.length - 1] === 'string') list[list.length - 1] += String(c);
    else list.push(String(c));
  };
  add(children);
  return { tag, attrs: attrs || {}, children: list };
}

const ALLOWED = new Set(['div', 'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'strong', 'em', 'code', 'pre', 'ul', 'ol',
  'li', 'blockquote', 'hr', 'br', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'span']);

const MAX_DEPTH = 4;

// finder returns next(needle, from): the first position of needle at or
// after from, or -1. Positions are kept, so that a pass that only moves
// forward scans the text once for each needle.
function finder(s) {
  const kept = new Map();
  return (needle, from) => {
    const k = kept.get(needle);
    if (k !== undefined && (k === -1 || k >= from)) return k;
    const at = s.indexOf(needle, from);
    kept.set(needle, at);
    return at;
  };
}

// With open set, s reaches the end of a text that is still being written:
// a marker that is opened and not closed yet is closed there, and a marker
// alone at the very end is held back until what follows says what it is.
function inline(s, depth = 0, open = false) {
  const out = [];
  let text = '';
  const flush = () => { if (text) { out.push(text); text = ''; } };
  if (depth > MAX_DEPTH) return [s];
  const next = finder(s);
  let i = 0;
  const n = s.length;
  while (i < n) {
    const c = s[i];
    if (c === '\\' && i + 1 < n && /[\\`*_[\]()!#>|~-]/.test(s[i + 1])) {
      text += s[i + 1]; i += 2; continue;
    }
    if (open && c === '\\' && i + 1 === n) { i++; continue; }
    if (c === '\n') { flush(); out.push(h('br')); i++; continue; }
    if (c === '`') {
      let ticks = 1;
      while (s[i + ticks] === '`') ticks++;
      const fence = '`'.repeat(ticks);
      const end = next(fence, i + ticks);
      if (end > 0) {
        flush();
        out.push(h('code', null, s.slice(i + ticks, end).trim() || ' '));
        i = end + ticks; continue;
      }
      if (open) {
        // Code so far; backticks at its end are the closing run, begun.
        const sofar = s.slice(i + ticks).replace(/`+$/, '').trim();
        flush();
        if (sofar) out.push(h('code', null, sofar));
        i = n; continue;
      }
      text += fence; i += ticks; continue;
    }
    if ((c === '*' || c === '_') && s[i + 1] === c) {
      const end = next(c + c, i + 2);
      if (end > i + 2) {
        flush();
        out.push(h('strong', null, inline(s.slice(i + 2, end), depth + 1)));
        i = end + 2; continue;
      }
      if (open && end < 0 && !/\s/.test(s[i + 2] || '') && !/[A-Za-z0-9]/.test(s[i - 1] || '')) {
        // Strong so far; one marker at its end is half of the closing pair.
        let sofar = s.slice(i + 2);
        if (sofar.endsWith(c)) sofar = sofar.slice(0, -1);
        flush();
        if (sofar) out.push(h('strong', null, inline(sofar, depth + 1, true)));
        i = n; continue;
      }
      text += c + c; i += 2; continue;
    }
    if (c === '*' || c === '_') {
      const wordy = (ch) => ch !== undefined && /[A-Za-z0-9]/.test(ch);
      // An underscore inside a word is a letter (snake_case).
      const opens = s[i + 1] !== undefined && !/\s/.test(s[i + 1]) && !(c === '_' && wordy(s[i - 1]));
      let end = opens ? next(c, i + 1) : -1;
      while (end > 0 && (s[end + 1] === c || /\s/.test(s[end - 1]) || (c === '_' && wordy(s[end + 1])))) {
        end = s[end + 1] === c ? next(c, end + 2) : next(c, end + 1);
      }
      if (end > i + 1) {
        flush();
        out.push(h('em', null, inline(s.slice(i + 1, end), depth + 1)));
        i = end + 1; continue;
      }
      if (open && !(end > 0) && !wordy(s[i - 1]) && (opens || i + 1 === n)) {
        flush();
        if (i + 1 < n) out.push(h('em', null, inline(s.slice(i + 1), depth + 1, true)));
        i = n; continue;
      }
      text += c; i++; continue;
    }
    if (c === '[' || (c === '!' && s[i + 1] === '[')) {
      const open_ = c === '!' ? i + 1 : i;
      const close = next(']', open_ + 1);
      if (close > 0 && s[close + 1] === '(') {
        const end = next(')', close + 2);
        if (end > 0) {
          flush();
          const label = s.slice(open_ + 1, close);
          const address = s.slice(close + 2, end).trim().split(/\s+/)[0] || '';
          // Shown, never followed or loaded.
          out.push(...(label ? inline(label, depth + 1) : []));
          if (address && address !== label) {
            out.push(' ', h('span', { class: 'md-address' }, '(' + address + ')'));
          }
          i = end + 1; continue;
        }
        if (open) {
          // A link whose address is still being written.
          flush();
          const label = s.slice(open_ + 1, close);
          const address = s.slice(close + 2).trim().split(/\s+/)[0] || '';
          out.push(...(label ? inline(label, depth + 1) : []));
          if (address && address !== label) out.push(' ', h('span', { class: 'md-address' }, '(' + address + ')'));
          i = n; continue;
        }
      }
      if (open && close > 0 && close + 1 === n && close > open_ + 2 && !/[A-Za-z0-9]/.test(s[i - 1] || '')) {
        // A link's text, whole, at the very end: its address may follow.
        // (A box of a task list, [ ] or [x], is too short to be one.)
        flush();
        out.push(...inline(s.slice(open_ + 1, close), depth + 1));
        i = n; continue;
      }
      if (open && close < 0 && !/[A-Za-z0-9]/.test(s[i - 1] || '')) {
        // A link whose text is still being written.
        flush();
        out.push(...inline(s.slice(open_ + 1), depth + 1, true));
        i = n; continue;
      }
      text += c; i++; continue;
    }
    text += c; i++;
  }
  flush();
  return out;
}

const RE_FENCE = /^ {0,3}(```+|~~~+)(.*)$/;
const RE_HEADING = /^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const RE_HR = /^ {0,3}([-*_])(?:\s*\1){2,}\s*$/;
const RE_ITEM = /^(\s*)(?:([-*+])|(\d{1,9})[.)])\s+(.*)$/;
const RE_QUOTE = /^ {0,3}>\s?(.*)$/;
const RE_TABLE_RULE = /^\s*\|?\s*:?-{1,}:?\s*(?:\|\s*:?-{1,}:?\s*)*\|?\s*$/;

function cells(line) {
  let t = line.trim();
  if (t.startsWith('|')) t = t.slice(1);
  if (t.endsWith('|') && !t.endsWith('\\|')) t = t.slice(0, -1);
  return t.split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));
}

// What a last line may be while it is still one or two characters of a
// list item, a rule, a heading, or a fence: held back until it is one.
const RE_HELD = /^\s*(?:[-*_]{1,2}|\+|#{1,6}|`{1,2}|~{1,2})$/;
// The number of an item of an ordered list, begun.
const RE_NUMBER_BEGUN = /^\s*\d{1,9}[.)]?$/;
// What the line under a table's head may be while it is being written.
const RE_RULE_BEGUN = /^[\s|:-]*$/;

// blocks parses lines into block elements. With open set, the lines reach
// the end of a text that is still being written. starts, when given,
// receives the index of the first line of each block made.
function blocks(lines, depth, open = false, starts = null) {
  const out = [];
  let i = 0;
  const n = lines.length;
  let para = [];
  let paraAt = 0;
  const push = (node, at) => { out.push(node); if (starts) starts.push(at); };
  // ends: nothing but the line being written follows line k - 1.
  const ends = (k) => open && (k >= n || (k === n - 1 && !lines[k].trim()));
  const flush = (unfinished = false) => {
    if (!para.length) return;
    const made = inline(para.join('\n'), 0, unfinished);
    if (made.length || !unfinished) push(h('p', null, made), paraAt);
    para = [];
  };
  while (i < n) {
    const line = lines[i];
    if (!line.trim()) { flush(ends(i)); i++; continue; }
    if (open && i === n - 1 && (RE_HELD.test(line) || (RE_NUMBER_BEGUN.test(line)
      && (/[.)]$/.test(line) || (out.length > 0 && out[out.length - 1].tag === 'ol'))))) { i++; continue; }
    let m = RE_FENCE.exec(line);
    const at = i;
    if (m) {
      flush();
      const mark = m[1][0];
      const size = m[1].length;
      const body = [];
      i++;
      while (i < n) {
        const t = lines[i].trim();
        if (t.length >= size && t === mark.repeat(t.length)) { i++; break; }
        body.push(lines[i]); i++;
      }
      push(h('pre', null, h('code', null, body.join('\n'))), at);
      continue;
    }
    m = RE_HEADING.exec(line);
    if (m) { flush(); push(h('h' + m[1].length, null, inline(m[2], 0, open && i === n - 1)), at); i++; continue; }
    if (RE_HR.test(line)) { flush(); push(h('hr'), at); i++; continue; }
    m = RE_QUOTE.exec(line);
    if (m) {
      flush();
      const inner = [];
      while (i < n && (m = RE_QUOTE.exec(lines[i]))) { inner.push(m[1]); i++; }
      push(h('blockquote', null, depth < MAX_DEPTH ? blocks(inner, depth + 1, open && i >= n) : inner.join('\n')), at);
      continue;
    }
    if (line.includes('|') && i + 1 < n && lines[i + 1].includes('-') && RE_TABLE_RULE.test(lines[i + 1])
      && (lines[i + 1].includes('|') || line.trim().startsWith('|'))) {
      flush();
      const head = cells(line);
      i += 2;
      const rows = [];
      while (i < n && lines[i].trim() && lines[i].includes('|')) { rows.push(cells(lines[i])); i++; }
      // The cell being written: the last one of a row the text ends in.
      const writing = open && i >= n && rows.length && !lines[n - 1].trim().endsWith('|') ? rows.length - 1 : -1;
      push(h('table', null, [
        h('thead', null, h('tr', null, head.map((c) => h('th', null, inline(c))))),
        h('tbody', null, rows.map((r, j) => h('tr', null, head.map((_, k) => h('td', null,
          inline(r[k] || '', 0, j === writing && k === Math.min(r.length, head.length) - 1)))))),
      ]), at);
      continue;
    }
    if (open && line.includes('|') && ((line.trim().startsWith('|') && (i === n - 1 || (i === n - 2 && RE_RULE_BEGUN.test(lines[n - 1]))))
      || (i === n - 2 && lines[n - 1].includes('-') && RE_RULE_BEGUN.test(lines[n - 1])))) {
      // A table of which only the head is written so far.
      flush();
      const last = i === n - 1 && !line.trim().endsWith('|');
      const head = cells(line);
      push(h('table', null, [
        h('thead', null, h('tr', null, head.map((c, k) => h('th', null, inline(c, 0, last && k === head.length - 1))))),
        h('tbody', null, []),
      ]), at);
      i = n;
      continue;
    }
    m = RE_ITEM.exec(line);
    if (m && m[1].length < 4) {
      flush();
      const ordered = m[3] !== undefined;
      const base = m[1].length;
      const items = [];
      while (i < n) {
        const it = RE_ITEM.exec(lines[i]);
        if (it && it[1].length <= base + 1 && (it[3] !== undefined) === ordered) {
          items.push({ text: [it[4]], sub: [], subOrdered: false });
          i++; continue;
        }
        if (it && items.length && it[1].length > base + 1) {
          const last = items[items.length - 1];
          if (!last.sub.length) last.subOrdered = it[3] !== undefined;
          last.sub.push(it[4]);
          i++; continue;
        }
        if (lines[i].trim() && /^\s{2,}/.test(lines[i]) && items.length) {
          const last = items[items.length - 1];
          if (last.sub.length) last.sub[last.sub.length - 1] += '\n' + lines[i].trim();
          else last.text.push(lines[i].trim());
          i++; continue;
        }
        // A blank line between items keeps the list going.
        if (!lines[i].trim() && i + 1 < n) {
          const after = RE_ITEM.exec(lines[i + 1]);
          if (after && (after[3] !== undefined) === ordered && after[1].length <= base + 1) { i++; continue; }
        }
        break;
      }
      const attrs = ordered && m[3] !== '1' ? { start: String(Number(m[3])) } : null;
      // The item being written: the last one, when the text ends in it.
      const writing = ends(i) ? items.length - 1 : -1;
      push(h(ordered ? 'ol' : 'ul', attrs, items.map((it, j) => h('li', null, [
        inline(it.text.join('\n'), 0, j === writing && !it.sub.length),
        it.sub.length ? h(it.subOrdered ? 'ol' : 'ul', null, it.sub.map((s, k) => h('li', null,
          inline(s, 0, j === writing && k === it.sub.length - 1)))) : null,
      ]))), at);
      continue;
    }
    if (!para.length) paraAt = i;
    para.push(line.replace(/^ {1,3}/, ''));
    i++;
  }
  flush(open);
  return out;
}

const clean = (text) => String(text === null || text === undefined ? '' : text).replace(/\r\n?/g, '\n').replace(/\u0000/g, '\uFFFD');

// parse returns the tree of a text: a div of class "md".
export function parse(text) {
  return h('div', { class: 'md' }, blocks(clean(text).split('\n'), 0));
}

// parseOpen returns the tree of a text that is still being written. A
// fence not closed yet is a code block so far; emphasis, code, or a link
// not closed yet at the very end is shown as if it were; a table of which
// the head alone is written is a table; a marker alone on the last line is
// held back. A text that leaves nothing unfinished reads as parse reads it.
export function parseOpen(text) {
  return h('div', { class: 'md' }, blocks(clean(text).split('\n'), 0, true));
}

// stream returns a function that reads a text as parseOpen does, for a
// text that grows: what it made of the blocks that can no longer change is
// kept, and only the rest is read again, so that a long answer costs each
// time what its last blocks cost. A block can no longer change once the
// block after it begins at least two whole lines before the line being
// written: no block looks further ahead than the line after the one it
// stops at. A text that does not continue the one before is read anew.
export function stream() {
  let kept = '';   // the text of the blocks that are kept, as it was given
  let nodes = [];  // those blocks
  return (text) => {
    const source = String(text === null || text === undefined ? '' : text);
    if (!source.startsWith(kept)) { kept = ''; nodes = []; }
    const rest = source.slice(kept.length);
    const lines = clean(rest).split('\n');
    const starts = [];
    const made = blocks(lines, 0, true, starts);
    const tree = h('div', { class: 'md' }, nodes.concat(made));
    // Positions in the text as given are those of the lines only when no
    // line ending was rewritten.
    if (!rest.includes('\r')) {
      let cut = 0;
      for (let j = 1; j < starts.length && starts[j] <= lines.length - 3; j++) cut = j;
      if (cut > 0) {
        let offset = starts[cut];
        for (let k = 0; k < starts[cut]; k++) offset += lines[k].length;
        kept += rest.slice(0, offset);
        nodes = nodes.concat(made.slice(0, cut));
      }
    }
    return tree;
  };
}

export function escape(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// toHTML writes a tree made by parse as HTML. Everything that is not one
// of the few elements parse makes is refused.
export function toHTML(node) {
  if (typeof node === 'string') return escape(node);
  if (!ALLOWED.has(node.tag)) throw new Error('markdown: an element that is not allowed: ' + node.tag);
  let attrs = '';
  for (const [k, v] of Object.entries(node.attrs || {})) {
    if (k !== 'class' && k !== 'start') throw new Error('markdown: an attribute that is not allowed: ' + k);
    attrs += ` ${k}="${escape(v)}"`;
  }
  if (node.tag === 'hr' || node.tag === 'br') return `<${node.tag}${attrs}>`;
  return `<${node.tag}${attrs}>${node.children.map(toHTML).join('')}</${node.tag}>`;
}

// render returns the HTML of a text, as a string.
export function render(text) { return toHTML(parse(text)); }

// build makes the DOM of a text with the document given: elements and
// text nodes only, never markup read from a string.
export function build(text, doc) {
  const make = (node) => {
    if (typeof node === 'string') return doc.createTextNode(node);
    if (!ALLOWED.has(node.tag)) throw new Error('markdown: an element that is not allowed: ' + node.tag);
    const el = doc.createElement(node.tag);
    for (const [k, v] of Object.entries(node.attrs || {})) {
      if (k === 'class' || k === 'start') el.setAttribute(k, v);
    }
    for (const c of node.children) el.appendChild(make(c));
    return el;
  };
  return make(parse(text));
}
