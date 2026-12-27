'use strict';

const { parse, isParseLimit } = require('./js-parse.cjs');

function syntaxTree(source, filename) {
  const options = { ecmaVersion: 'latest', locations: true, allowHashBang: true };
  if (/\.cjs$/i.test(filename)) return parse(source, { ...options, sourceType: 'script' });
  if (/\.mjs$/i.test(filename)) return parse(source, { ...options, sourceType: 'module' });
  try {
    return parse(source, { ...options, sourceType: 'module' });
  } catch (error) {
    // A limit or the stack ended the parse: no edit is planned from the other reading.
    if (isParseLimit(error)) throw error;
    return parse(source, { ...options, sourceType: 'script' });
  }
}

function indexTree(root) {
  const nodes = [];
  const parent = new Map();
  const stack = [root];
  while (stack.length) {
    const node = stack.pop();
    nodes.push(node);
    for (const value of Object.values(node)) {
      for (const child of Array.isArray(value) ? value : [value]) {
        if (!child || typeof child.type !== 'string') continue;
        parent.set(child, node);
        stack.push(child);
      }
    }
  }
  return { root, nodes, parent };
}

function boundNames(pattern, bind) {
  if (!pattern) return;
  switch (pattern.type) {
    case 'Identifier':
      bind(pattern);
      break;
    case 'AssignmentPattern':
      boundNames(pattern.left, bind);
      break;
    case 'RestElement':
      boundNames(pattern.argument, bind);
      break;
    case 'ArrayPattern':
      for (const el of pattern.elements) boundNames(el, bind);
      break;
    case 'ObjectPattern':
      for (const prop of pattern.properties)
        boundNames(prop.type === 'RestElement' ? prop.argument : prop.value, bind);
      break;
  }
}

// Requiring a unique declaration in the whole file deliberately gives up when names
// are reused across scopes. A method named "query" alone never proves provenance.
function symbols({ nodes, parent }) {
  const declarations = new Map();
  const bindingNodes = new Set();
  function bind(node) {
    bindingNodes.add(node);
    declarations.set(node.name, (declarations.get(node.name) || 0) + 1);
  }
  for (const n of nodes) {
    if (n.type === 'VariableDeclarator') boundNames(n.id, bind);
    if (/^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)) {
      if (n.id) bind(n.id);
      for (const p of n.params) boundNames(p, bind);
    }
    if ((n.type === 'ClassDeclaration' || n.type === 'ClassExpression') && n.id) bind(n.id);
    if (n.type === 'CatchClause') boundNames(n.param, bind);
    if (/^Import(?:Default|Namespace)?Specifier$/.test(n.type)) bind(n.local);
  }
  const uses = new Map();
  for (const n of nodes) {
    if (n.type !== 'Identifier' || bindingNodes.has(n)) continue;
    const owner = parent.get(n);
    if (owner.type === 'MemberExpression' && owner.property === n && !owner.computed) continue;
    if (
      owner.type === 'Property' &&
      owner.key === n &&
      !owner.computed &&
      (!owner.shorthand || parent.get(owner).type === 'ObjectPattern')
    )
      continue;
    if (owner.type === 'ImportSpecifier' && owner.imported === n) continue;
    const list = uses.get(n.name) || [];
    list.push(n);
    uses.set(n.name, list);
  }
  return { declarations, uses };
}

function member(node, names) {
  return (
    node?.type === 'MemberExpression' &&
    !node.computed &&
    !node.optional &&
    node.property.type === 'Identifier' &&
    names.includes(node.property.name)
  );
}

function requirePg(node) {
  return (
    node?.type === 'CallExpression' &&
    !node.optional &&
    node.callee.type === 'Identifier' &&
    node.callee.name === 'require' &&
    node.arguments.length === 1 &&
    node.arguments[0].type === 'Literal' &&
    node.arguments[0].value === 'pg'
  );
}

const connectionKeys = new Set([
  'host',
  'port',
  'database',
  'user',
  'password',
  'ssl',
  'connectionString',
  'application_name',
  'connectionTimeoutMillis',
  'idleTimeoutMillis',
  'max',
  'min',
  'allowExitOnIdle',
  'maxLifetimeSeconds',
  'keepAlive',
  'keepAliveInitialDelayMillis',
  'statement_timeout',
  'query_timeout',
  'lock_timeout',
  'idle_in_transaction_session_timeout',
]);

function knownOptions(args) {
  if (!args.length) return true;
  if (args.length !== 1 || args[0].type !== 'ObjectExpression') return false;
  return args[0].properties.every(
    (p) =>
      p.type === 'Property' &&
      !p.computed &&
      !p.method &&
      p.kind === 'init' &&
      connectionKeys.has(p.key.name ?? p.key.value) &&
      (p.value.type === 'Literal' || simpleValue(p.value)),
  );
}

function hasQuotingEvidence(nodes) {
  // Without interprocedural data flow, a detached replacement function or an
  // unrelated join cannot safely be distinguished from a pre-escaped value.
  return nodes.some((n) => {
    if (n.type === 'Identifier' && /escape|quot(?:e|ing)|saniti[sz]e/i.test(n.name)) return true;
    if (n.type === 'Literal' && typeof n.value === 'string' && /%(?:\d+\$)?L/.test(n.value))
      return true;
    if (n.type !== 'MemberExpression') return false;
    const key = n.computed ? n.property.value : n.property.name;
    return (
      typeof key === 'string' &&
      (/escape|quot(?:e|ing)|saniti[sz]e/i.test(key) ||
        ['replace', 'replaceAll', 'split', 'join'].includes(key))
    );
  });
}

function pgReceivers(tree) {
  const { nodes, parent, root } = tree;
  const { declarations, uses } = symbols(tree);
  const drivers = new Set();
  const constructors = new Set();
  const receiverNames = new Set();
  const recognizedRequires = new Set();
  const types = ['Client', 'Pool'];
  const top = root.body
    .filter((n) => n.type === 'VariableDeclaration' && n.kind === 'const')
    .flatMap((n) => n.declarations);
  function ownBinding(set, node) {
    if (node?.type === 'Identifier' && declarations.get(node.name) === 1) set.add(node.name);
  }
  for (const n of root.body) {
    if (n.type !== 'ImportDeclaration' || n.source.value !== 'pg') continue;
    for (const spec of n.specifiers) {
      if (spec.type === 'ImportDefaultSpecifier' || spec.type === 'ImportNamespaceSpecifier')
        ownBinding(drivers, spec.local);
      else if (types.includes(spec.imported.name)) ownBinding(constructors, spec.local);
    }
  }
  for (const d of top) {
    if (declarations.has('require')) continue;
    if (requirePg(d.init)) {
      recognizedRequires.add(d.init);
      if (d.id.type === 'Identifier') ownBinding(drivers, d.id);
      else if (d.id.type === 'ObjectPattern') {
        for (const prop of d.id.properties) {
          if (prop.type === 'Property' && !prop.computed && types.includes(prop.key.name))
            ownBinding(constructors, prop.value);
        }
      }
    } else if (member(d.init, types) && requirePg(d.init.object)) {
      recognizedRequires.add(d.init.object);
      ownBinding(constructors, d.id);
    }
  }

  const localInitializers = new Set(
    top
      .filter((d) => d.id.type === 'Identifier' && declarations.get(d.id.name) === 1)
      .map((d) => d.init),
  );
  const constructed = (node) => {
    const owner = parent.get(node);
    return (
      owner?.type === 'NewExpression' &&
      owner.callee === node &&
      localInitializers.has(owner) &&
      knownOptions(owner.arguments)
    );
  };
  const refs = (name) => uses.get(name) || [];
  // Reject direct constructor/prototype changes and aliases that could change
  // the method being called. Dynamic bindings and additional pg loads are ambiguous.
  if (
    nodes.some(
      (n) =>
        n.type === 'WithStatement' ||
        (n.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === 'eval') ||
        (requirePg(n) && !recognizedRequires.has(n)),
    )
  )
    return receiverNames;
  if (
    refs('require').some((n) => parent.get(n).type !== 'CallExpression' || parent.get(n).callee !== n)
  )
    return receiverNames;
  for (const driver of drivers) {
    if (
      !refs(driver).every((n) => {
        const p = parent.get(n);
        return member(p, types) && p.object === n && constructed(p);
      })
    )
      return receiverNames;
  }
  for (const ctor of constructors) {
    if (!refs(ctor).every(constructed)) return receiverNames;
  }

  for (const d of top) {
    if (
      d.id.type !== 'Identifier' ||
      declarations.get(d.id.name) !== 1 ||
      d.init?.type !== 'NewExpression'
    )
      continue;
    const ctor = d.init.callee;
    const known =
      ctor.type === 'Identifier'
        ? constructors.has(ctor.name)
        : member(ctor, types) && ctor.object.type === 'Identifier' && drivers.has(ctor.object.name);
    if (!known) continue;
    const confined = refs(d.id.name).every((n) => {
      const accessed = parent.get(n);
      const call = parent.get(accessed);
      return (
        member(accessed, ['query', 'connect', 'end']) &&
        accessed.object === n &&
        call?.type === 'CallExpression' &&
        call.callee === accessed &&
        !call.optional
      );
    });
    if (!confined) return new Set();
    receiverNames.add(d.id.name);
  }
  return receiverNames;
}

const hole = '\u0001';
const identifier = '[A-Za-z_][A-Za-z_0-9]*';
const part = identifier + '(?:\\.' + identifier + '){0,2}';
const ws = '[ \\t\\n\\r\\f]';
const column = '(?:\\*|' + part + '(?:\\.\\*)?)';
const comparison = part + ws + '*=' + ws + "*'" + hole + "'";
// This accepts a deliberately closed SQL grammar. In particular there is no
// rule for arbitrary expressions, comments, strings, dollar quoting or casts.
const staticSelect = new RegExp(
  '^' +
    ws +
    '*SELECT' +
    ws +
    '+' +
    column +
    '(?:' +
    ws +
    '*,' +
    ws +
    '*' +
    column +
    ')*' +
    ws +
    '+FROM' +
    ws +
    '+' +
    part +
    '(?:' +
    ws +
    '+AS' +
    ws +
    '+' +
    identifier +
    ')?' +
    ws +
    '+WHERE' +
    ws +
    '+' +
    comparison +
    '(?:' +
    ws +
    '+AND' +
    ws +
    '+' +
    comparison +
    ')*' +
    ws +
    '*;?' +
    ws +
    '*$',
  'i',
);

function simpleValue(node) {
  while (node.type === 'MemberExpression' && !node.computed && !node.optional) node = node.object;
  return node.type === 'Identifier';
}

function replacementFor(template, source) {
  if (!template.expressions.length || !template.expressions.every(simpleValue)) return null;
  const pieces = template.quasis.map((q) => q.value.cooked);
  if (
    pieces.some(
      (text, i) =>
        typeof text !== 'string' || text.includes(hole) || template.quasis[i].value.raw.includes('\\'),
    )
  )
    return null;
  const sql = pieces.join(hole);
  if (!staticSelect.test(sql)) return null;
  let number = 0;
  const bound = sql.replaceAll("'" + hole + "'", () => '$' + ++number);
  const values = template.expressions.map((_, i) => {
    // Reuse the original untagged JS interpolation, including comments and
    // parentheses. Its ToString conversions differ from String() and pg's native
    // null/array/object serialization. Each original expression runs exactly once.
    const original = source.slice(template.quasis[i].end, template.quasis[i + 1].start);
    return '`' + original + '`';
  });
  return JSON.stringify(bound) + ', [' + values.join(', ') + ']';
}

function isFixedText(node) {
  if (!node) return false;
  return node.type === 'Literal'
    ? typeof node.value === 'string'
    : node.type === 'TemplateLiteral' && node.expressions.length === 0;
}

function hasFixedQueryText(arg) {
  if (isFixedText(arg)) return true;
  if (arg?.type !== 'ObjectExpression') return false;
  if (arg.properties.some((p) => p.type !== 'Property' || p.computed || p.kind !== 'init'))
    return false;
  const textKeys = arg.properties.filter((p) => (p.key.name || p.key.value) === 'text');
  return textKeys.length === 1 && isFixedText(textKeys[0].value);
}

const UNFIXED_TEXT = Object.freeze({
  unknownClient: 'The SQL text of this query is not fixed, and the tool cannot tell which database client runs it. Check where every part of the text comes from.',
  escapedByHand: 'The SQL text of this query is not fixed, and this file also escapes quotes by hand. Find the original value before you bind it.',
  otherForm: 'The SQL text of this query is not fixed, and apply cannot edit this form. Check where every part of the text comes from; bind values and choose names from a fixed list.',
});

function analyzeSource(source, filename = 'source.js') {
  const edits = [];
  const findings = [];
  const review = (line, message, kind = 'review') => findings.push({ control: '01', line, kind, message });
  // A notice says what this analysis did not do. It is no warning about the code.
  if (/\.(?:[cm]?ts|[jt]sx)$/i.test(filename)) {
    review(1, 'TypeScript and JSX require a project-aware review.', 'notice');
    return { edits, findings };
  }
  let ast;
  try {
    ast = syntaxTree(source, filename);
  } catch (error) {
    review(error.loc?.line || 1, 'The JavaScript source could not be parsed; review it manually.', 'notice');
    // parseLimit: a limit, the step budget or the stack ended the parse (lib/js-parse.cjs).
    return { edits, findings, parseFailed: true, ...(isParseLimit(error) ? { parseLimit: true } : {}) };
  }
  const tree = indexTree(ast);
  const receivers = pgReceivers(tree);
  const possiblyPrequoted = hasQuotingEvidence(tree.nodes);
  // The list of SQL places knows lines only: with a second call beside the edited one on the line, it cannot tell whose value it has.
  const calls = Map.groupBy(tree.nodes.filter((n) => n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && n.arguments.length), (n) => n.loc.start.line);
  for (const n of tree.nodes) {
    if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression' || !n.arguments.length)
      continue;
    const prop = n.callee.property;
    if ((n.callee.computed ? prop.value : prop.name) !== 'query') continue;
    const arg = n.arguments[0];
    if (hasFixedQueryText(arg)) continue;
    const line = n.loc.start.line;
    if (
      !member(n.callee, ['query']) ||
      n.optional ||
      n.callee.object.type !== 'Identifier' ||
      !receivers.has(n.callee.object.name)
    ) {
      review(
        line,
        UNFIXED_TEXT.unknownClient,
      );
      continue;
    }
    if (possiblyPrequoted) {
      review(
        line,
        UNFIXED_TEXT.escapedByHand,
      );
      continue;
    }
    const replacement =
      arg.type === 'TemplateLiteral' && n.arguments.length === 1 ? replacementFor(arg, source) : null;
    if (replacement === null) {
      review(
        line,
        UNFIXED_TEXT.otherForm,
      );
      continue;
    }
    edits.push({ start: arg.start, end: arg.end, replacement, line, values: arg.expressions.length, alone: calls.get(line).every((c) => c.start <= n.start && c.end >= n.end), control: '01' });
  }
  edits.sort((a, b) => a.start - b.start);
  findings.sort((a, b) => a.line - b.line);
  return { edits, findings };
}

module.exports = { analyzeSource, UNFIXED_TEXT };
