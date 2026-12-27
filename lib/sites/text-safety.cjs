'use strict';

// Which characters can a value hold, and can such a value change the SQL text around it?
// A set of characters is a BigInt mask: bit 0-127 for ASCII, bit 128 for every character above ASCII.

const HIGH = 1n << 128n;
const ALL = (1n << 129n) - 1n;

function charsOf(text) {
  let mask = 0n;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    mask |= code < 128 ? 1n << BigInt(code) : HIGH;
  }
  return mask;
}

function range(from, to) {
  let mask = 0n;
  for (let c = from; c <= Math.min(to, 127); c++) mask |= 1n << BigInt(c);
  return to > 127 ? mask | HIGH : mask;
}

const DIGIT = range(48, 57);
const LOWER = range(97, 122);
const UPPER = range(65, 90);
const LETTER = LOWER | UPPER;
const WORD = LETTER | DIGIT | charsOf('_');
const SPACE = charsOf(' \t\n\r\v\f');
const SPACE_JS = SPACE | HIGH; // \s also matches U+00A0, U+FEFF and others
const NUMBER = DIGIT | charsOf('+-.eExXabcdefABCDEFoOInfinityNa _'); // what String(Number(x)) and accepted numeric strings hold
const HEX = DIGIT | charsOf('abcdefABCDEF');
const NEWLINE = charsOf('\n\r') | HIGH;
// A class that keeps letters and spaces lets a sender write several words.
const wordsIn = (mask) => ((mask & SPACE) !== 0n && (mask & LETTER) !== 0n ? Infinity : 1);

// The characters of \p{name}. Node.js knows them; above ASCII one bit stands for all. null: there is no such name.
const PROPERTIES = new Map();
function ofProperty(name) {
  if (!PROPERTIES.has(name)) {
    let re;
    try {
      re = new RegExp(`\\p{${name}}`, 'u');
    } catch {
      return null;
    }
    let mask = HIGH;
    for (let i = 0; i < 128; i++) if (re.test(String.fromCharCode(i))) mask |= 1n << BigInt(i);
    PROPERTIES.set(name, mask);
  }
  return PROPERTIES.get(name);
}

const has = (mask, char) => (mask & (1n << BigInt(char.charCodeAt(0)))) !== 0n;
const within = (mask, allowed) => (mask & ~allowed) === 0n;

function swapCase(mask) {
  const low = (mask >> 97n) & ((1n << 26n) - 1n);
  const up = (mask >> 65n) & ((1n << 26n) - 1n);
  return mask | (low << 65n) | (up << 97n);
}

// ---------------------------------------------------------------------------------------------------------
// Regular expressions. Only two questions are answered: which characters and how many free words can the
// whole text hold when the pattern matches, and which characters are impossible when it does not match.

const MAX_PATTERN = 2000;

function parsePattern(source, flags) {
  if (source.length > MAX_PATTERN) return null;
  const fold = flags.includes('i');
  let i = 0;
  let depth = 0;
  const set = (mask, literal, loose = false) => ({ type: 'set', mask: fold ? swapCase(mask) : mask, literal, loose, min: 1, max: 1 });

  // loose: the mask holds more than what is meant.
  function escape(inClass) {
    const c = source[i++];
    switch (c) {
      case 'd': return { mask: DIGIT, literal: false };
      case 'D': return { mask: ALL & ~DIGIT, literal: false };
      case 'w': return { mask: WORD, literal: false };
      case 'W': return { mask: ALL & ~WORD, literal: false };
      case 's': return { mask: SPACE_JS, literal: false };
      case 'S': return { mask: ALL & ~SPACE, literal: false };
      case 'n': return { mask: charsOf('\n'), literal: true };
      case 'r': return { mask: charsOf('\r'), literal: true };
      case 't': return { mask: charsOf('\t'), literal: true };
      case 'v': return { mask: charsOf('\v'), literal: true };
      case 'f': return { mask: charsOf('\f'), literal: true };
      case '0': return { mask: 1n, literal: true };
      case 'x': {
        const m = /^[0-9a-fA-F]{2}/.exec(source.slice(i, i + 2));
        if (!m) return { mask: charsOf('x'), literal: true };
        i += 2;
        return { mask: charsOf(String.fromCharCode(parseInt(m[0], 16))), literal: true };
      }
      case 'u': {
        const m = /^(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4}))/.exec(source.slice(i, i + 9));
        if (!m) return { mask: charsOf('u'), literal: true };
        i += m[0].length;
        const code = parseInt(m[1] || m[2], 16);
        return { mask: code < 128 ? 1n << BigInt(code) : HIGH, literal: true };
      }
      case 'p':
      case 'P': {
        // Without the u flag it is a letter.
        const m = /[uv]/.test(flags) ? /^\{([^}]{1,40})\}/.exec(source.slice(i, i + 42)) : null;
        if (!m) return { mask: charsOf(c), literal: true };
        i += m[0].length;
        const mask = ofProperty(m[1]);
        return mask === null ? { mask: ALL, literal: false, loose: true } : { mask: c === 'p' ? mask : (ALL & ~mask) | HIGH, literal: false };
      }
      case 'b':
        if (inClass) return { mask: charsOf('\b'), literal: true };
        return { zero: true };
      case 'B':
        return inClass ? { mask: charsOf('B'), literal: true } : { zero: true };
      case 'k': {
        const m = /^<[^>]{1,60}>/.exec(source.slice(i, i + 62));
        if (m) i += m[0].length;
        return { mask: ALL, literal: false, loose: true };
      }
      default:
        if (c === undefined) return { mask: ALL, literal: false, loose: true };
        if (!inClass && c >= '1' && c <= '9') {
          while (source[i] >= '0' && source[i] <= '9') i++;
          return { mask: ALL, literal: false, loose: true };
        }
        return { mask: charsOf(c), literal: true };
    }
  }

  function charClass() {
    const negated = source[i] === '^';
    if (negated) i++;
    let mask = 0n;
    let count = 0;
    let loose = false;
    while (i < source.length && source[i] !== ']') {
      let item;
      if (source[i] === '\\') {
        i++;
        item = escape(true);
      } else item = { mask: charsOf(source[i++]), literal: true };
      if (item.literal && source[i] === '-' && source[i + 1] !== undefined && source[i + 1] !== ']') {
        const save = i;
        i++;
        let end;
        if (source[i] === '\\') {
          i++;
          end = escape(true);
        } else end = { mask: charsOf(source[i++]), literal: true };
        if (end.literal && item.mask !== HIGH) {
          const from = item.mask.toString(2).length - 1;
          const to = end.mask === HIGH ? 200 : end.mask.toString(2).length - 1;
          mask |= range(from, to);
          count += Math.max(1, to - from + 1);
          continue;
        }
        i = save;
        if (item.mask === HIGH) {
          i++;
          if (source[i] === '\\') {
            i++;
            escape(true);
          } else i++;
        }
      }
      if (item.loose) loose = true;
      if (!item.loose || !negated) mask |= item.mask;
      count++;
    }
    i++;
    if (fold) mask = swapCase(mask);
    return { type: 'set', mask: negated ? ALL & ~mask : mask, literal: !negated && count === 1, loose, min: 1, max: 1, isClass: true };
  }

  function quantifier(atom) {
    const c = source[i];
    if (c === '*') {
      atom.min = 0;
      atom.max = Infinity;
      i++;
    } else if (c === '+') {
      atom.max = Infinity;
      i++;
    } else if (c === '?') {
      atom.min = 0;
      i++;
    } else if (c === '{') {
      const m = /^\{(\d{1,9})(?:(,)(\d{0,9}))?\}/.exec(source.slice(i, i + 24));
      if (!m) return atom;
      i += m[0].length;
      atom.min = Number(m[1]);
      atom.max = m[2] ? (m[3] ? Number(m[3]) : Infinity) : Number(m[1]);
    } else return atom;
    if (source[i] === '?') {
      atom.lazy = true;
      i++;
    }
    return atom;
  }

  function alternatives() {
    if (++depth > 60) throw new RangeError('nesting');
    const alts = [];
    let seq = [];
    while (i < source.length && source[i] !== ')') {
      const c = source[i];
      if (c === '|') {
        alts.push(seq);
        seq = [];
        i++;
      } else if (c === '^' || c === '$') {
        seq.push({ type: c });
        i++;
      } else if (c === '(') {
        i++;
        let zero = false;
        const m = /^\?(?:[:]|[=!]|<[=!]|<[A-Za-z_$][\w$]*>|[a-z]*(?:-[a-z]+)?:)/.exec(source.slice(i, i + 80));
        if (m) {
          i += m[0].length;
          zero = /^\?<?[=!]$/.test(m[0]);
        }
        const inner = alternatives();
        i++;
        const atom = quantifier({ type: 'group', alts: inner, min: 1, max: 1 });
        if (!zero) seq.push(atom);
        // -(?=[a-z]) or -(?!-): the pattern looks at what stands behind the minus sign.
        else if (seq.length && m[0][1] !== '<') (seq[seq.length - 1].ahead ??= []).push({ not: m[0][1] === '!', alts: inner });
        else {
          seq.asksMore = true; // than its parts say
          if (m[0][1] === '<') (seq.behind ??= []).push({ at: seq.length, not: m[0][2] === '!', alts: inner });
        }
      } else if (c === '[') {
        i++;
        seq.push(quantifier(charClass()));
      } else if (c === '.') {
        i++;
        seq.push(quantifier(set(flags.includes('s') ? ALL : ALL & ~charsOf('\n\r'), false)));
      } else if (c === '\\') {
        i++;
        const e = escape(false);
        if (e.zero) seq.asksMore = true;
        else seq.push(quantifier(set(e.mask, e.literal, e.loose)));
      } else {
        i++;
        seq.push(quantifier(set(charsOf(c), true)));
      }
    }
    alts.push(seq);
    depth--;
    return alts;
  }
  try {
    const alts = alternatives();
    return i >= source.length ? alts : null;
  } catch (error) {
    if (error instanceof RangeError) return null;
    throw error;
  }
}

function unwrap(alts) {
  // ^(?:a|b)$ keeps its anchors outside; (?:^a$|^b$) has them inside.
  while (alts.length === 1 && alts[0].length === 1 && alts[0][0].type === 'group' && alts[0][0].max === 1 && alts[0][0].min === 1) {
    const [seq] = alts;
    alts = seq[0].alts;
    if (seq.asksMore || seq[0].ahead) for (const inner of alts) inner.asksMore = true;
  }
  return alts;
}

function maskOf(alts) {
  let mask = 0n;
  for (const seq of alts)
    for (const atom of seq) {
      if (atom.type === 'set' && atom.max > 0) mask |= atom.mask;
      else if (atom.type === 'group' && atom.max > 0) mask |= maskOf(atom.alts);
    }
  return mask;
}

// The characters that a pattern finds wherever they stand. null when it asks for anything else: (?<!\\)' lets \' pass.
const foundAlone = (alts) => (alts.every((s) => s.length === 1 && !s.asksMore && s[0].type === 'set' && s[0].min === 1 && !s[0].loose && !s[0].ahead) ? maskOf(alts) : null);

// Free words: runs of letters that the sender chooses, separated by white space. "id desc" needs two. With
// any number of them a sender writes "1 UNION SELECT ..." without a single quote.
function freeWords(alts) {
  const spaced = (mask) => (mask & SPACE) !== 0n;
  function walk(list) {
    let best = { words: 0, space: false };
    for (const seq of list) {
      let words = 0;
      let inWord = false;
      let space = false;
      for (const atom of seq) {
        if (atom.type === '^' || atom.type === '$' || atom.max === 0) continue;
        if (atom.type === 'set') {
          const letters = !atom.literal && (atom.mask & LETTER) !== 0n;
          const gap = spaced(atom.mask);
          if (letters && gap && atom.max > 1) words = Infinity;
          if (gap) {
            space = true;
            inWord = false;
          } else if (letters && !inWord) {
            words++;
            inWord = true;
          }
        } else {
          const inner = walk(atom.alts);
          if (inner.words && inner.space && atom.max > 3) words = Infinity;
          else words += inner.words * (inner.space ? Math.min(atom.max, 3) : 1);
          space = space || inner.space;
          inWord = inner.words > 0 && !inner.space;
        }
      }
      best = { words: Math.max(best.words, words), space: best.space || space };
    }
    return best;
  }
  return walk(alts);
}

// How many minus signs side by side are enough for a match, whatever stands around them. Infinity when no number is.
function signsNeeded(alts) {
  const ofAtom = (atom) => {
    if (atom.ahead || atom.type === '^' || atom.type === '$') return Infinity;
    if (atom.min === 0) return 0;
    return atom.min * (atom.type === 'group' ? signsNeeded(atom.alts) : has(atom.mask, '-') && !atom.loose ? 1 : Infinity);
  };
  return Math.min(...alts.map((seq) => (seq.asksMore ? Infinity : seq.reduce((n, atom) => n + ofAtom(atom), 0))));
}

// Whether a pattern finds every place where two minus signs stand side by side.
function findsPairs(source, flags) {
  const alts = flags.includes('y') ? null : parsePattern(source, flags);
  return alts !== null && signsNeeded(alts) <= 2;
}

// ^(?!.*--): the pattern refuses a text of its characters in which two minus signs stand side by side.
function refusesPairs(seq) {
  const mask = maskOf([seq]);
  const covers = (atom) => atom.type === 'set' && !atom.loose && !atom.ahead && atom.min === 0 && atom.max === Infinity && within(mask, atom.mask) && (atom.mask === ALL || !(mask & HIGH));
  return Boolean(seq[0]?.type === '^' && seq[0].ahead?.some(({ not, alts }) => not && unwrap(alts).some((s) => s.length && !s.asksMore && covers(s[0]) && signsNeeded([s.slice(1)]) <= 2)));
}

// A pattern that finds this text.
const escaped = (text) => text.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&');

// What replace(pattern, by) or split(pattern).join(by) leaves of the minus signs in a text of these characters.
// apart: no two of them stand side by side, because the pattern takes a run as a whole (-+, \D+) or leaves one sign of
// it (--). one: there is one at most, because the pattern takes all but the first character: (?!^)-
const NOT_FIRST = /^\(\?(?:!\^|<!\^|<=(\.))\)/;
function signsLeft(source, flags, by, mask) {
  const rest = NOT_FIRST.exec(source);
  const [seq, more] = unwrap(parsePattern(source.slice(rest?.[0].length ?? 0), flags) ?? [[]]);
  const takesSigns = flags.includes('g') && !flags.includes('y') && !more && seq.length > 0 && !seq.asksMore
    && seq.every((x) => x.type === 'set' && x.mask === seq[0].mask && has(x.mask, '-') && !x.loose && !x.ahead);
  if (!takesSigns) return { apart: false, one: false };
  const min = seq.reduce((n, x) => n + x.min, 0);
  if (rest) {
    const apart = min === 1 && !by.includes('-');
    // Behind a line break the sign stays as well: for ^ with the m flag, and where the dot does not stand for it.
    return { apart, one: apart && (!(mask & NEWLINE) || !(flags.includes('m') || (rest[1] && !flags.includes('s')))) };
  }
  // A pattern that takes less than the whole run can write its text twice, side by side.
  const isWhole = seq.some((x) => x.max === Infinity) && !seq.some((x) => x.lazy);
  return { apart: (min === 1 || min === 2) && (!by.includes('-') || (isWhole && !by.includes('--'))), one: false };
}

// Whether a pattern matches at the start or the end of a text only: what it takes away brings nothing together.
function onlyAtEnds(source, flags) {
  const alts = parsePattern(source, flags);
  return alts !== null && unwrap(alts).every((seq) => seq[0]?.type === '^' || seq[seq.length - 1]?.type === '$');
}

// Whether a part of a pattern matches at the end of every text: $ or a*. A condition that the parser leaves out can fail.
const holdsAtEnd = (alts) => alts.some((seq) => !seq.asksMore && seq.every((x) => !x.ahead && (x.type === '$' || x.min === 0 || (x.type === 'group' && holdsAtEnd(x.alts)))));

// The minus signs of a match. dash: two of them can stand side by side, which starts a comment; lastDash: one can stand
// at the end; single: there is one at most, so that nothing can bring two together; full: the match is never empty.
// isPart: more of the text can stand behind the match, and what a look-ahead finds there does not belong to it.
function minusSigns(alts, isPart = false) {
  // What a look-around lets stand beside it: another minus sign, the end of the match.
  const lets = ({ not, alts: next }, side = 'first') => {
    if (not) return { sign: !next.some((s) => has(foundAlone([s]) ?? 0n, '-')), end: !holdsAtEnd(next) };
    const beside = walk(next);
    return { sign: beside[side] || beside.empty, end: beside.empty };
  };
  const walk = (list) => {
    let all = null;
    for (const seq of list) {
      let now = { count: 0, first: false, last: false, end: false, dash: false, empty: true };
      for (const [i, atom] of seq.entries()) {
        if (atom.type === '^' || atom.type === '$' || atom.max === 0) continue;
        const sign = atom.type === 'set' && has(atom.mask, '-');
        const one = atom.type === 'set' ? { count: sign ? 1 : 0, first: sign, last: sign, end: sign, dash: false, empty: false } : walk(atom.alts);
        const empty = one.empty || atom.min === 0;
        const ahead = (atom.ahead ?? []).map((x) => lets(x));
        // (?<!-)- does not begin with a sign that can follow another one.
        const first = one.first && (seq.behind ?? []).every((x) => x.at !== i || lets(x, 'last').sign);
        now = {
          count: now.count + (one.count && one.count * atom.max),
          first: now.first || (now.empty && first),
          last: (one.last || (empty && now.last)) && ahead.every((x) => x.sign),
          end: (one.end || (empty && now.end)) && (isPart || ahead.every((x) => x.end)),
          dash: now.dash || one.dash || (now.last && first) || (atom.max > 1 && one.first && one.last),
          empty: now.empty && empty,
        };
      }
      if (now.dash && refusesPairs(seq)) now.dash = false;
      all = all ? { count: Math.max(all.count, now.count), first: all.first || now.first, last: all.last || now.last, end: all.end || now.end, dash: all.dash || now.dash, empty: all.empty || now.empty } : now;
    }
    return all;
  };
  const { dash, end, count, empty } = walk(alts);
  return { dash, lastDash: end, single: count <= 1, full: !empty };
}

const anchoredBoth = (seq) => seq.length >= 2 && seq[0].type === '^' && seq[seq.length - 1].type === '$' && !seq.slice(1, -1).some((a) => a.type === '^' || a.type === '$');

// Whether a pattern can match somewhere in a short text. It answers yes when it is not sure: look-arounds and word
// boundaries are passed over, and so is a pattern that takes too many steps. The pattern itself is never run, because
// it comes from the code that is analysed.
function couldMatch(source, flags, text) {
  const alts = parsePattern(source, flags);
  if (!alts || text.length > 100 || flags.includes('y')) return true;
  let left = 1_000;
  const step = (atom, from) => {
    const out = new Set();
    if ((left -= from.size + 1) < 0) return out;
    if (atom.type === 'group') for (const seq of atom.alts) for (const i of through(seq, from)) out.add(i);
    else for (const i of from) {
      if (atom.type === '^' ? i === 0 : atom.type === '$' ? i === text.length : i < text.length && (atom.mask & charsOf(text[i])) !== 0n) out.add(atom.type === 'set' ? i + 1 : i);
    }
    return out;
  };
  const through = (seq, from) => {
    let at = from;
    for (const atom of seq) {
      if (atom.type === '^' || atom.type === '$') {
        at = step(atom, at);
        continue;
      }
      const out = atom.min ? new Set() : new Set(at);
      let next = at;
      for (let n = 1; next.size && n <= Math.min(atom.max, text.length + 1) && left > 0; n++) {
        const reached = step(atom, next);
        next = new Set(n < atom.min ? reached : [...reached].filter((i) => !out.has(i)));
        if (n >= Math.min(atom.min, text.length + 1)) for (const i of next) out.add(i);
      }
      at = out;
    }
    return at;
  };
  const starts = new Set(Array.from({ length: text.length + 1 }, (_, i) => i));
  return alts.some((seq) => through(seq, starts).size > 0) || left <= 0;
}

// What a regular expression says about the whole text that it is tested on.
//   match: { mask, words, dash, lastDash, single, full } when it matches, or null when it says nothing about the whole text
//   none:  { mask, dash } of the text when it does not match, or null
//   weak:  why a match says nothing (for the reader of the report)
function describePattern(source, flags = '') {
  const alts = parsePattern(source, flags);
  if (!alts) return { match: null, none: null, weak: 'the pattern could not be read' };
  const list = unwrap(alts);
  // With the y flag only the place where the pattern stands is looked at, so the rest of the text can hold anything.
  const found = flags.includes('y') ? null : foundAlone(list);
  const pairs = !findsPairs(source, flags);
  const none = found === null && pairs ? null : { mask: ALL & ~(found ?? 0n), dash: pairs };
  if (!list.every(anchoredBoth)) {
    const starts = list.every((s) => s[0]?.type === '^');
    const ends = list.every((s) => s[s.length - 1]?.type === '$');
    return { match: null, none, weak: starts ? 'has no end anchor' : ends ? 'has no start anchor' : 'does not cover the whole value' };
  }
  if (flags.includes('m')) return { match: null, none, weak: 'has the m flag, so one clean line is enough' };
  return { match: { mask: maskOf(list), ...freeWords(list), ...minusSigns(list) }, none, weak: null };
}

// What replace(pattern, constant) removes when the pattern is one class or one character with the g flag.
function removedByReplace(source, flags) {
  const alts = flags.includes('g') && !flags.includes('y') ? parsePattern(source, flags) : null;
  return alts && foundAlone(unwrap(alts));
}

// The part of a text that a pattern matches holds only characters of the pattern, whatever stands around it.
function matchedPart(source, flags = '') {
  const alts = parsePattern(source, flags);
  return alts ? { mask: maskOf(alts), ...freeWords(alts), ...minusSigns(alts, true) } : null;
}

// What is known about a text in which this mark was not found: one character, or two minus signs. null for other marks.
function without(mark) {
  if (mark !== '--' && !/^[\0-\x7f]$/.test(mark)) return null;
  return { mask: mark === '--' ? ALL : ALL & ~charsOf(mark), words: Infinity, dash: mark !== '--', lastDash: true };
}

// ---------------------------------------------------------------------------------------------------------
// Where in the SQL text is a value placed?

// state: { quote: null | "'" | "E'" | '"' | '$tag$' | '--' | '/*', tail: text outside quotes before the place,
//          next: the fixed text behind the place, more: a library writes text behind it,
//          minus: the value directly in front of the place can end with a minus sign }
function startState() {
  return { quote: null, tail: '' };
}

function advance(state, text) {
  let { quote, tail } = state;
  let from = 0;
  let i = 0;
  const n = text.length;
  while (i < n) {
    if (quote === null) {
      const c = text[i];
      if (c === "'") {
        const before = i > 0 ? text[i - 1] : tail[tail.length - 1];
        const before2 = i > 1 ? text[i - 2] : i === 1 ? tail[tail.length - 1] : tail[tail.length - 2];
        quote = /^[eE]$/.test(before || '') && !/[A-Za-z0-9_$]/.test(before2 || '') ? "E'" : "'";
        tail += text.slice(from, i);
        i++;
      } else if (c === '"') {
        quote = '"';
        tail += text.slice(from, i);
        i++;
      } else if (c === '-' && text[i + 1] === '-') {
        quote = '--';
        tail += text.slice(from, i);
        i += 2;
      } else if (c === '/' && text[i + 1] === '*') {
        quote = '/*';
        tail += text.slice(from, i);
        i += 2;
      } else if (c === '$') {
        const m = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(text.slice(i, i + 66));
        if (m) {
          quote = m[0];
          tail += text.slice(from, i);
          i += m[0].length;
        } else i++;
      } else i++;
      if (quote !== null) from = i;
    } else if (quote === "'" || quote === '"') {
      const mark = quote;
      const end = text.indexOf(mark, i);
      if (end === -1) {
        i = n;
        from = n;
      } else if (text[end + 1] === mark) i = end + 2;
      else {
        quote = null;
        tail += mark === '"' ? '"x"' : "''";
        i = end + 1;
        from = i;
      }
    } else if (quote === "E'") {
      if (text[i] === '\\') i += 2;
      else if (text[i] === "'") {
        if (text[i + 1] === "'") i += 2;
        else {
          quote = null;
          tail += "''";
          i++;
          from = i;
        }
      } else i++;
    } else if (quote === '--') {
      const end = text.slice(i).search(/[\r\n]/);
      if (end === -1) {
        i = n;
        from = n;
      } else {
        quote = null;
        i += end;
        from = i;
      }
    } else if (quote === '/*') {
      const end = text.indexOf('*/', i);
      if (end === -1) {
        i = n;
        from = n;
      } else {
        quote = null;
        i = end + 2;
        from = i;
      }
    } else {
      const end = text.indexOf(quote, i);
      if (end === -1) {
        i = n;
        from = n;
      } else {
        i = end + quote.length;
        quote = null;
        tail += "''";
        from = i;
      }
    }
  }
  if (quote === null) tail += text.slice(from, n);
  return { quote, tail: tail.length > 400 ? tail.slice(-400) : tail };
}

// The fixed text behind the part before number i of a text: 80 characters at most, with \0 for another value.
function following(parts, i, after = '', left = { parts: 60 }) {
  let out = '';
  for (; i < parts.length && out.length < 80 && --left.parts > 0; i++) {
    const p = parts[i];
    if (typeof p === 'string') out += p.slice(0, 80);
    else if (p?.alt) {
      for (const a of p.alt) {
        const text = following(a, 0, '', left);
        if (text === '' && left.parts > 0) continue;
        out += text;
        break;
      }
    } else out += p?.value?.k === 'text' ? following(p.value.parts, 0, '', left) : '\0';
  }
  return (i < parts.length ? out : out + after).slice(0, 80);
}

const SQL_TOKEN = /''|(?:"x"|[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*)(?: ?\. ?(?:"x"|[A-Za-z_$\u0080-\uffff][\w$\u0080-\uffff]*|\*))*\.?|\d[\w.]*|::|[<>=!~@#&|?^+\-*/%]+|\S/g;
const COMPARING = /^(?:LIKE|ILIKE|IN|ANY|ALL|SOME|SIMILAR|TO|ESCAPE|OVERLAPS|SYMMETRIC)$/;
const CALCULATING = /^(?:->>?|#>>?|\|\||[-+*/%^&|#]+)$/;

// What a condition expects at its end: 'start' the left side of a comparison or a whole condition, 'left' an
// operator, 'right' a value, 'done' AND or OR, 'is' NULL and its like, 'sub' a statement, 'select' and 'from' their
// lists. before: what was expected in front of the last word.
function slotOf(text) {
  const outer = [];
  const level = (first, call = false) => ({ slot: first, first, call, between: false });
  let now = level('start');
  let before = 'start';
  let type = false;
  let named = false;
  // An operand was read, here or in a bracket that ends.
  const operand = (whole = false) => {
    if (now.slot === 'start') now.slot = whole ? 'done' : 'left';
    else if (now.slot === 'right' || now.slot === 'exists') now.slot = 'done';
    else if (now.slot === 'calc') now.slot = 'left';
  };
  for (const [token] of text.matchAll(SQL_TOKEN)) {
    const word = token.toUpperCase();
    const call = named;
    named = false;
    before = now.slot;
    if (token === '(' || token === '[') {
      const first = call ? (now.slot === 'left' ? 'start' : 'right') : now.slot === 'exists' ? 'sub' : now.slot === 'start' ? 'start' : 'right';
      outer.push(now);
      now = level(first, call);
    } else if (token === ')' || token === ']' || word === 'END') {
      const inner = now;
      now = outer.pop() ?? level('done');
      if (!inner.call) operand(inner.slot === 'done');
    } else if (word === 'CASE') {
      outer.push(now);
      now = level('start');
    } else if (word === 'WHERE' || word === 'ON' || word === 'HAVING' || word === 'WHEN' || word === 'OR') now.slot = 'start';
    else if (word === 'SELECT') now.slot = 'select';
    else if ((word === 'FROM' && now.slot !== 'is') || word === 'JOIN') now.slot = 'from';
    else if (now.slot === 'select' || now.slot === 'from') continue;
    else if (type && /^[A-Z"]/.test(word)) type = false;
    else if (token === '::') type = true;
    else if (token === ',') now.slot = now.call ? 'right' : now.first;
    else if (word === 'AND') {
      now.slot = now.between ? 'right' : 'start';
      now.between = false;
    } else if (word === 'NOT') now.slot = now.slot === 'left' || now.slot === 'is' ? now.slot : 'start';
    else if (word === 'IS') now.slot = 'is';
    else if (now.slot === 'is') now.slot = word === 'FROM' ? 'right' : word === 'DISTINCT' ? 'is' : 'done';
    else if (word === 'THEN' || word === 'ELSE' || COMPARING.test(word)) now.slot = 'right';
    else if (word === 'BETWEEN') {
      now.slot = 'right';
      now.between = true;
    } else if (word === 'EXISTS') now.slot = 'exists';
    else if (/^[<>=!~@#&|?^+\-*/%]/.test(token)) {
      if (token === '?' && now.slot !== 'left' && now.slot !== 'done') operand();
      else if (CALCULATING.test(token)) now.slot = now.slot === 'left' ? 'calc' : now.slot === 'done' ? 'right' : now.slot;
      else now.slot = token.length > 1 && token.endsWith('?') ? 'done' : 'right';
    } else if (/^[\w$"'\u0080-\uffff]/.test(token)) {
      operand();
      named = /^[A-Za-z_"\u0080-\uffff]/.test(token);
    }
  }
  return { slot: now.slot, call: now.call, before };
}

const NAME_IN_CONDITION = 'a column name in a condition';
const OPERATOR_IN_CONDITION = 'an operator in a condition';
const WHOLE_CONDITION = 'a whole condition';
const ENDS_CONDITION = /^\s*(?:$|[;)]|(?:AND|OR|ORDER|GROUP|LIMIT|OFFSET|RETURNING|UNION|EXCEPT|INTERSECT|FOR|HAVING|WINDOW|FETCH|ON|WHERE|JOIN|LEFT|RIGHT|INNER|CROSS|FULL|THEN|ELSE|END)\b)/i;
const COMPARISON = /^\s*(?:[=<>!~#&|+*/%^,-]|@(?!\w)|::|(?:NOT\s+)?(?:LIKE|ILIKE|IN|BETWEEN|SIMILAR|REGEXP)\b|(?:IS|COLLATE)\b|\0\s*(?:\$\d|\?|:\w|['"\d(\0]))/i;

// A value in a condition can be bound. A column, an operator or a whole condition cannot, so they have places of
// their own. The text on both sides tells them apart.
function conditionPlace(tail, next) {
  if (/\bON CONFLICT ?\([^()]*$/i.test(tail) || (/\bINDEX\b/i.test(tail) && !/\bWHERE\b/i.test(tail) && /\bON [\w."]+ ?(?:USING \w+ ?)?\([^()]*$/i.test(tail))) return 'a column name';
  let from = -1;
  for (const m of tail.matchAll(/\b(?:WHERE|HAVING|ON)\b|;/gi)) from = m.index + m[0].length;
  if (from < 0) from = Math.max(0, tail.search(/\b(?:AND|OR|NOT)\b/i));
  if (/(?:::|[._])$/.test(tail)) return NAME_IN_CONDITION;
  if (/[$:@]$/.test(tail)) return 'a condition'; // the number or the name of a placeholder
  const { slot, call, before } = slotOf(tail.slice(from));
  // Directly behind or in front of a part of a name: the rest of it.
  const goesOn = /^[\w."\u0080-\uffff]/.test(next);
  if (/[\w$"]$/.test(tail) && before === 'start' && (goesOn || COMPARISON.test(next))) return NAME_IN_CONDITION;
  switch (slot) {
    case 'select': return 'a select list';
    case 'from': return 'a table or schema name';
    case 'is': return OPERATOR_IN_CONDITION;
    case 'sub': return WHOLE_CONDITION;
    case 'start':
      if (goesOn || next.startsWith('(')) return NAME_IN_CONDITION;
      // The first argument of a function whose result is compared: lower(${name}) = $1
      if (call) return COMPARISON.test(next.replace(/^[^()]*(?:\([^()]*\)[^()]*)?\)/, '')) && /^\s*[,)]/.test(next) ? NAME_IN_CONDITION : 'a condition';
      return COMPARISON.test(next) || /^\s*\)\s*(?:[=<>!]|(?:NOT\s+)?IN\b)/i.test(next) ? NAME_IN_CONDITION : WHOLE_CONDITION;
    case 'left': return ENDS_CONDITION.test(next) || COMPARISON.test(next) ? WHOLE_CONDITION : OPERATOR_IN_CONDITION;
    case 'done': return ENDS_CONDITION.test(next) || COMPARISON.test(next) || /^\s*\0/.test(next) ? WHOLE_CONDITION : OPERATOR_IN_CONDITION;
    default: return /^[A-Za-z_.(\u0080-\uffff]/.test(next) ? NAME_IN_CONDITION : 'a condition';
  }
}

// The part of a SET list behind its last comma.
function lastOfSet(tail) {
  let from = 0;
  for (const m of tail.matchAll(/\bSET /gi)) from = m.index + m[0].length;
  let depth = 0;
  for (let i = from; i < tail.length; i++) {
    if (tail[i] === '(') depth++;
    else if (tail[i] === ')') depth--;
    else if (tail[i] === ',' && depth === 0) from = i + 1;
  }
  return tail.slice(from);
}

function placeName(state) {
  const { quote, next = '' } = state;
  const tail = state.tail.replace(/\s+/g, ' ');
  if (quote === "'" || quote === "E'") return /\bI?LIKE $/i.test(tail) ? 'a LIKE pattern between quotes' : /\bINTERVAL $/i.test(tail) ? 'an interval between quotes' : 'a value between quotes';
  if (quote === '"') return 'a quoted name';
  if (quote === '--' || quote === '/*') return 'a comment';
  if (quote) return 'a dollar-quoted text';
  if (/^\s*$/.test(tail)) return 'the start of the statement';
  if (/\bORDER BY\b(?:(?!\bLIMIT\b|\bOFFSET\b|\)).)*$/i.test(tail)) return 'ORDER BY';
  if (/\bGROUP BY\b(?:(?!\bHAVING\b|\bLIMIT\b|\)).)*$/i.test(tail)) return 'GROUP BY';
  if (/\bLIMIT ?\(?$/i.test(tail)) return 'LIMIT';
  if (/\bOFFSET ?\(?$/i.test(tail)) return 'OFFSET';
  if (/\b(?:IN|ANY|ALL) ?\((?! ?SELECT\b)[^()]*$/i.test(tail)) return 'an IN list';
  if (/\b(?:(?<!\bDISTINCT )FROM|JOIN|INTO|UPDATE|TABLE|ONLY|VIEW|SCHEMA|INDEX|DATABASE|COPY|TRUNCATE|IF (?:NOT )?EXISTS) [\w."]*$/i.test(tail)) return 'a table or schema name';
  if (/\bVALUES\b(?:(?!\bON CONFLICT\b|\bRETURNING\b)[^;])*$/i.test(tail)) return 'a VALUES list';
  // SET ROLE, SET search_path: a statement of its own, which takes no parameters.
  if (/(?:^|;) ?SET [^;]*$/i.test(tail)) return 'a setting';
  if (/\bSET [^;]*$/i.test(tail) && !/\bWHERE\b/i.test(tail)) return !lastOfSet(tail).includes('=') && (/^\s*\)?\s*=|^[\w$."]/.test(next) || /[._]$/.test(tail)) ? 'a column name in a SET list' : 'a SET list';
  if (/\b(?:WHERE|AND|OR|ON|HAVING|NOT)\b[^;]*$/i.test(tail)) return conditionPlace(tail, next);
  if (/\b(?:SELECT|RETURNING)\b[^;]*$/i.test(tail)) return 'a select list';
  return 'the statement text';
}

// Behind these words follows the name of a table, also in a list and behind its schema. The report calls some of these
// places by another name: FROM $1:name.x is read as a select list, and CREATE INDEX i ON x as a condition.
const TABLE_FOLLOWS = /\b(?:(?:(?<!\bDISTINCT )FROM|TABLE|TRUNCATE|VACUUM|ANALYZE) (?:[\w$."]+(?: (?:AS )?\w+)?, ?)*|(?:JOIN|INTO|UPDATE|REFERENCES|PARTITION OF|RENAME TO|(?:GRANT|REVOKE|(?:CREATE|DROP) (?:\w+ )?(?:INDEX|TRIGGER|POLICY)) [^;]*? ON) )(?:[^\s'"(),;]+\.|"[^"]*"\.)?"?$/i;

// Whether a table or a schema is named here, also between double quotes: FROM x, SET search_path TO x, x.f(1)
function namesTable(state) {
  const place = placeName({ ...state, quote: null });
  if ((state.quote !== null && state.quote !== '"') || place === 'ORDER BY') return false;
  return place === 'a table or schema name' || TABLE_FOLLOWS.test(state.tail.replace(/\s+/g, ' ')) || (place === 'a setting' && /\bsearch_path\b[^;]*$/i.test(state.tail)) || /^"?\s*\./.test(state.next ?? '');
}

// Whether a word without quotes would be read as a column here: WHERE id = id is true for every row.
function expectsValue(state) {
  if (state.quote !== null) return false;
  const place = placeName(state);
  return place === 'a condition' || place === 'an IN list' || (place === 'a SET list' && lastOfSet(state.tail.replace(/\s+/g, ' ')).includes('='));
}

// b-${n} with n = -1 gives b--1, and -- starts a comment.
const BEHIND_MINUS = 'can be negative, and a second minus sign directly behind the first one starts a comment';
const behindMinus = (state, mask = ALL) => state.quote === null && (state.minus || state.tail.endsWith('-')) && has(mask, '-');

// 5-- makes a comment of the rest of its line. Digits and signs can do no more than that, so they do no harm where
// nothing of the statement follows on the line. When the text behind the place is not known, something can follow.
const COMMENT_SIGN = 'can hold a comment sign (--)';
const ENDS_LINE = `${COMMENT_SIGN}, though nothing stands behind it on this line`;
const lineGoesOn = ({ next, more }) => Boolean(more) || next === undefined || /^(?:[^\S\r\n]|;)*[^\s;]/.test(next);

const BARE = LETTER | DIGIT | charsOf('_.$,:+') | HIGH;
// The signs that compare two values, and words such as LIKE. Without a minus sign, a slash and a star they begin no comment.
const COMPARING_SIGNS = LETTER | charsOf('=<>!');
// Can a value with these properties leave its place? null means it cannot; otherwise a short reason.
// own: the value was made by the code itself, so that nobody chooses its words.
function escapes(state, { mask = ALL, words = 1, dash = false, lastDash = false, doubled = '', shape = null, own = false }) {
  const { quote } = state;
  if (shape === 'literal' || shape === 'identifier') {
    // Already quoted by a function that knows PostgreSQL; between other quotes it would break out again.
    if (quote === null) return null;
    return quote === '--' || quote === '/*' ? 'is placed in a comment' : quote.endsWith('$') ? 'can end the dollar quote' : 'is quoted twice';
  }
  if (quote === null && words <= 1 && within(mask, COMPARING_SIGNS) && placeName(state) === OPERATOR_IN_CONDITION) return null;
  if (quote === "'") {
    return !has(mask, "'") || doubled.includes("'") ? null : 'can hold a quote';
  }
  if (quote === "E'") {
    if (has(mask, '\\') && !doubled.includes('\\')) return doubled.includes("'") ? 'can hold a backslash inside E\'...\'' : 'can hold a quote or a backslash';
    return !has(mask, "'") || doubled.includes("'") ? null : 'can hold a quote';
  }
  if (quote === '"') return !has(mask, '"') || doubled.includes('"') ? null : 'can hold a double quote';
  if (quote === '--') return (mask & NEWLINE) === 0n ? null : 'can hold a line break';
  if (quote === '/*') return has(mask, '*') && has(mask, '/') ? 'can end the comment' : null;
  if (quote) return has(mask, '$') ? 'can end the dollar quote' : null;
  const allowed = BARE | charsOf('-') | SPACE;
  if (!within(mask, allowed)) return 'is not limited to a name or a number';
  if ((mask & SPACE) !== 0n && words > 2) return 'can hold several words';
  // Single characters that are joined again: each can be a minus sign. In ${n}-1 the sign at the end meets the next one.
  if ((dash || (lastDash && (state.minus || state.next?.startsWith('-')))) && has(mask, '-')) return (mask & LETTER) !== 0n || lineGoesOn(state) ? COMMENT_SIGN : ENDS_LINE;
  if (words > 0 && !own && (mask & LETTER) !== 0n && expectsValue(state)) return 'can be the name of a column, which is true for every row in a comparison with itself';
  return null;
}

module.exports = {
  ALL, HIGH, DIGIT, LETTER, WORD, SPACE, NUMBER, HEX,
  charsOf, has, within, swapCase, wordsIn, describePattern, couldMatch, matchedPart, removedByReplace, findsPairs, escaped, signsLeft, onlyAtEnds, without,
  startState, advance, following, placeName, namesTable, escapes, lineGoesOn, ENDS_LINE, behindMinus, BEHIND_MINUS,
};
