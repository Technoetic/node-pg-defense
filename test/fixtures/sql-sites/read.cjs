'use strict';
// Reads the packages of this folder. A package begins with "=== name", a file of it with "--- path".
const fs = require('node:fs');
const path = require('node:path');

const APP = "const app = require('express')(); const pool = new (require('pg').Pool)();";
const MANIFEST = {
  path: 'package.json',
  text: JSON.stringify({
    name: 'fixture',
    dependencies: { pg: '8.23.1', express: '5.3.0', postgres: '4.3.0', fastify: '5.0.0', koa: '3.0.0', '@koa/router': '14.0.0', next: '16.0.0', '@nestjs/common': '11.0.0', 'some-cleaner': '1.0.0' },
  }),
};

const place = (file, line, text) => {
  const [level, value, where] = text.split(' | ').map((x) => x.trim());
  return [file, line, level, value, where];
};
const sorted = (list) => list.sort((a, b) => a[0].localeCompare(b[0]) || a[1] - b[1] || a[3].localeCompare(b[3]));

function readPackages(group) {
  const text = fs.readFileSync(path.join(__dirname, `${group}.txt`), 'utf8').replaceAll('\r\n', '\n');
  return text.split(/^=== /m).slice(1).map((part) => {
    const [head, ...rest] = part.split(/^--- /m);
    const expected = [];
    const files = rest.map((block) => {
      const [file, ...lines] = block.trimEnd().split('\n');
      const kept = [];
      for (const line of lines) {
        const far = /^> (\S+):(\d+) (.*)$/.exec(line);
        if (far) {
          expected.push(place(far[1], Number(far[2]), far[3]));
          continue;
        }
        // The analysis does not see the comment.
        const [code, note] = line.split(/ *\/\/> /);
        kept.push(code === '%app' ? APP : code);
        if (note) for (const one of note.split(' ;; ')) expected.push(place(file, kept.length, one));
      }
      return { path: file, text: kept.join('\n') + '\n' };
    });
    return { name: head.trim(), files: [MANIFEST, ...files], expected: sorted(expected) };
  });
}

const placesIn = ({ sites }) => sorted(sites.map((s) => [s.file, s.line, s.level, s.value, s.place]));

module.exports = { MANIFEST, APP, readPackages, placesIn };
