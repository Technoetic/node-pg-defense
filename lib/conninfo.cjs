'use strict';

// Whether a libpq connection between two PostgreSQL servers can run without TLS. Subscriptions, standbys,
// dblink and postgres_fdw all connect through libpq, which reads "key = value" strings and URIs. The text
// of a connection string never leaves this module. Every reader makes one pass over the string.

const URI_RE = /^postgres(?:ql)?:\/\//i;
const WEAK_MODES = new Set(['disable', 'allow', 'prefer']);
const LOOPBACK_RE = /^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|\[::1\])$/i;
// Template engines fill these in before the string is used; the blanks inside belong to the value.
const TEMPLATES = [
  ['{{', '}}'],
  ['{%', '%}'],
  ['<%', '%>'],
  ['${', '}'],
];

const isSpace = (ch) => ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v';

function skipSpaces(s, i) {
  while (i < s.length && isSpace(s[i])) i++;
  return i;
}

// The end of the template that starts at i, or i when none starts there. missing holds the closers that
// an earlier search did not find, so an unclosed opener is searched for once and not at every opener.
function templateEnd(s, i, missing) {
  for (const [open, close] of TEMPLATES) {
    if (!s.startsWith(open, i) || missing.has(close)) continue;
    const at = s.indexOf(close, i + open.length);
    if (at !== -1) return at + close.length;
    missing.add(close);
  }
  return i;
}

// "key = value" pairs as libpq reads them: a later value replaces an earlier one, a quoted value runs to
// its closing quote, and a backslash keeps the next character.
function readPairs(s) {
  const params = new Map();
  const missing = new Set();
  let i = skipSpaces(s, 0);
  while (i < s.length) {
    let end = templateEnd(s, i, missing);
    if (end !== i) {
      i = skipSpaces(s, end);
      continue;
    }
    const from = i;
    while (i < s.length && s[i] !== '=' && !isSpace(s[i])) i++;
    const key = s.slice(from, i);
    i = skipSpaces(s, i);
    // libpq refuses a word without '='; it can be what is left of a template, so the reading goes on.
    if (s[i] !== '=') continue;
    i = skipSpaces(s, i + 1);
    const parts = [];
    let run = i;
    if (s[i] === "'") {
      run = ++i;
      while (i < s.length && s[i] !== "'") {
        if (s[i] === '\\') {
          parts.push(s.slice(run, i));
          run = ++i;
        }
        i++;
      }
      parts.push(s.slice(run, i));
      i++;
    } else {
      while (i < s.length && !isSpace(s[i])) {
        end = templateEnd(s, i, missing);
        if (end !== i) {
          i = end;
          continue;
        }
        if (s[i] === '\\') {
          parts.push(s.slice(run, i));
          run = ++i;
        }
        i++;
      }
      parts.push(s.slice(run, i));
    }
    params.set(key, parts.join(''));
    i = skipSpaces(s, i);
  }
  return params;
}

function decode(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function readUri(s) {
  const params = new Map();
  let start = s.indexOf('://') + 3;
  // libpq takes what stands before the first '@' as user and password, unless a '/' comes earlier.
  const at = s.indexOf('@', start);
  const slash = s.indexOf('/', start);
  if (at !== -1 && (slash === -1 || at < slash)) start = at + 1;
  const question = s.indexOf('?', start);
  const hosts = s
    .slice(start, question === -1 ? s.length : question)
    .split('/', 1)[0]
    .split(',')
    .map((part) => decode(part[0] === '[' ? part.slice(0, part.indexOf(']') + 1) : part.split(':', 1)[0]));
  if (hosts.some(Boolean)) params.set('host', hosts.join(','));
  if (question === -1) return params;
  for (const pair of s.slice(question + 1).split('&')) {
    const eq = pair.indexOf('=');
    if (eq === -1) continue;
    const key = decode(pair.slice(0, eq));
    const value = decode(pair.slice(eq + 1));
    // libpq takes ssl=true of JDBC addresses as sslmode=require.
    if (key === 'ssl' && value === 'true') params.set('sslmode', 'require');
    else params.set(key, value);
  }
  return params;
}

const readConninfo = (text) => {
  const s = String(text).trim();
  return URI_RE.test(s) ? readUri(s) : readPairs(s);
};

// A Unix socket (a path, or '@' and a name) or the loopback interface: nothing leaves the machine, and
// libpq ignores sslmode on a socket. '@@NAME@@' is a placeholder that a script fills in.
const staysLocal = (host) => !host || host[0] === '/' || /^@[^@]/.test(host) || LOOPBACK_RE.test(host);

function staysOnMachine(params) {
  // The host then stands in the service file.
  if (params.has('service') && !params.has('host') && !params.has('hostaddr')) return false;
  const hosts = (params.get('host') || '').split(',');
  const addresses = (params.get('hostaddr') || '').split(',');
  // libpq connects to the address of an entry, and to its host when it has no address.
  const targets = addresses.length > hosts.length ? addresses : hosts;
  return targets.every((_, k) => staysLocal((addresses[k] || hosts[k] || '').trim()));
}

// True when the sslmode that is written lets the connection to another machine run without TLS. A string
// without sslmode is not reported: libpq then uses prefer unless PGSSLMODE says otherwise, and nearly
// every public example leaves it out (docs/measurements.md).
function allowsPlaintext(params) {
  if (!WEAK_MODES.has(params.get('sslmode')) || staysOnMachine(params)) return false;
  // libpq refuses to connect, or to log in, without encryption when one of these is set.
  return !(
    params.get('gssencmode') === 'require' ||
    params.get('channel_binding') === 'require' ||
    params.get('sslnegotiation') === 'direct' ||
    params.get('sslcertmode') === 'require' ||
    params.get('sslrootcert') === 'system'
  );
}

module.exports = { allowsPlaintext, readConninfo };
