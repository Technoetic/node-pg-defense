'use strict';

// Places where a TLS setting names a final hybrid group of RFC 10024. The name alone is no setting: it also
// stands in comments, documents and test data, and none of those changes what a server negotiates.

const { stripInvisibleUnicode } = require('./unicode.cjs');
const { stripJsComments } = require('./js-scan.cjs');
const { stripConfigComment } = require('./config-scan.cjs');
const { stripSqlLineComments } = require('./sql-scan.cjs');

const HYBRID_GROUP = /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b/i;
const POSTGRESQL_KEY = /\bssl_groups\b\s*(?:=|:|\bTO\b)?(.*)/i;
const OTHER_KEY =
  /\b(?:ecdhCurve|sslGroups|ssl_ecdh_curve|ecdh_curves|curves|Groups)\b['"]?\s*[=:]?(.*)/i;
// The former name of the PostgreSQL setting. Version 18 still accepts it.
const OLD_POSTGRESQL_KEY = /^\s*ssl_ecdh_curve\s*=?(.*)/i;

function codeLines(text, file) {
  const clean = stripInvisibleUnicode(text);
  if (/\.(?:[cm]?[jt]sx?)$/i.test(file)) return stripJsComments(clean).split(/\r\n|\r|\n/);
  const lines = clean.split(/\r\n|\r|\n/);
  if (/\.sql$/i.test(file)) return lines.map(stripSqlLineComments);
  return lines.map((line) => stripConfigComment(line, /\.ini$/i.test(file)));
}

function hybridGroupSettings(files) {
  const found = [];
  for (const f of files) {
    if (!f || typeof f.text !== 'string' || typeof f.path !== 'string' || !HYBRID_GROUP.test(f.text)) continue;
    const serverFile = /(?:^|\/)postgresql[\w.-]*\.conf$/i.test(f.path);
    let listOpen = false;
    for (const [i, line] of codeLines(f.text, f.path).entries()) {
      const server = POSTGRESQL_KEY.exec(line) || (serverFile && OLD_POSTGRESQL_KEY.exec(line));
      const other = server ? null : OTHER_KEY.exec(line);
      const value = (server || other)?.[1];
      // Envoy writes its groups as a YAML list below the key.
      const item = listOpen && /^\s*-\s/.test(line);
      if ((value && HYBRID_GROUP.test(value)) || (item && HYBRID_GROUP.test(line)))
        found.push({ file: f.path, line: i + 1, scope: server ? 'postgresql' : 'other' });
      listOpen = item || (other !== null && /^\s*$/.test(value));
    }
  }
  return found;
}

module.exports = { hybridGroupSettings };
