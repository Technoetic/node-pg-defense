'use strict';

const fs = require('node:fs');
const LIMIT = 2 * 1024 * 1024;

// Never include a user-supplied value, key, path or JSON parser diagnostic.
function requireValid(ok, where = 'evidence') {
  if (!ok) {
    const error = Error('Invalid ' + where + '. See docs/operations.md for the input format.');
    error.code = 'INVALID_REPORT';
    throw error;
  }
}

function record(row, required, optional = [], where) {
  requireValid(row && typeof row === 'object' && !Array.isArray(row), where);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(row)) requireValid(allowed.has(key), where);
  for (const key of required) requireValid(Object.hasOwn(row, key), where);
}

const uint = n => Number.isSafeInteger(n) && n >= 0;
const id = n => uint(n) && n > 0 && n <= 1000000000;
const bool = b => typeof b === 'boolean';

// JSON.parse validates the grammar but drops earlier copies of a field. Inspect the
// original names as well, comparing decoded strings, including Unicode escapes.
function uniqueNames(raw) {
  const objects = [];
  for (let i = 0; i < raw.length; i++) {
    const token = raw[i];
    if (token === '{' || token === '[') {
      requireValid(objects.length < 12, 'evidence nesting');
      objects.push(token === '{' ? new Set() : null);
    } else if (token === '}' || token === ']') {
      objects.pop();
    } else if (token === '"') {
      const start = i;
      while (++i < raw.length && raw[i] !== '"') if (raw[i] === '\\') i++;
      let next = i + 1;
      while (next < raw.length && /\s/.test(raw[next])) next++;
      if (raw[next] !== ':') continue;
      const name = JSON.parse(raw.slice(start, i + 1));
      const current = objects.at(-1);
      requireValid(current && !current.has(name), 'repeated evidence field');
      current.add(name);
    }
  }
}

// The detached verifier must check and assess the same bytes, without reopening the path.
function readEvidenceBytes(file, limit = LIMIT) {
  let fd;
  try {
    requireValid(uint(limit) && limit <= LIMIT);
    requireValid(typeof file === 'string' && file.length > 0);
    // Match the workspace reader on Windows where a path stat may omit the volume ID.
    const { sameFileIdentity } = require('./workspace.cjs');
    const before = fs.lstatSync(file, { bigint: true });
    requireValid(before.isFile() && before.size > 0n && before.size <= BigInt(limit));
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const stat = fs.fstatSync(fd, { bigint: true });
    requireValid(stat.isFile() && sameFileIdentity(stat, before) && stat.size === before.size);
    const buffer = Buffer.alloc(Number(stat.size) + 1);
    let used = 0;
    while (used < buffer.length) {
      const n = fs.readSync(fd, buffer, used, buffer.length - used, null);
      if (!n) break;
      used += n;
    }
    const after = fs.lstatSync(file, { bigint: true });
    requireValid(used === Number(stat.size) && after.isFile() && sameFileIdentity(stat, after) &&
      after.size === stat.size && after.mtimeNs === before.mtimeNs && stat.mtimeNs === before.mtimeNs);
    return buffer.subarray(0, used);
  } catch {
    requireValid(false, 'evidence file (expected a bounded regular file)');
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function parseEvidence(bytes) {
  try {
    requireValid(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMIT);
    const raw = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const data = JSON.parse(raw);
    uniqueNames(raw);
    return data;
  } catch {
    requireValid(false, 'evidence file (unique fields, regular UTF-8 JSON, up to 2 MiB)');
  }
}

function readEvidence(file, limit) {
  return parseEvidence(readEvidenceBytes(file, limit));
}

module.exports = { record, requireValid, uint, id, bool, readEvidence, readEvidenceBytes, parseEvidence, LIMIT };
