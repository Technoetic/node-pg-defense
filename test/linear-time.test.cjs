'use strict';
// Shared by the tests that guard against patterns whose work explodes on long input.
//
// A limit in milliseconds fails on a busy or slow machine although the code is fine. assertLinear
// runs the same work on a quarter of the input and on the whole input, on the same machine, and
// compares the two: linear work takes about 4 times as long, quadratic work about 16 times.
const test = require('node:test');
const assert = require('node:assert/strict');
const v8 = require('node:v8');
const vm = require('node:vm');

const PARTS = 4;
// Between 4 and 16, at the same factor from both.
const GROWTH_LIMIT = 8;
// Shorter work is not compared: the CPU clock of Windows moves in steps of about 16 ms, and the
// inputs of these tests make quadratic work take seconds.
const SHORT_MS = 300;
// Growth is measured again, because a pause can look like it: first as it is, then with the garbage
// collected before every piece of work. Without that, what earlier pieces left behind can be
// collected during the same piece in every round.
const ROUNDS = 3;
const COLLECTED_ROUNDS = 3;
// When the whole input takes this long, one look is enough, and the failing test ends early.
const CLEAR_MS = 5000;
// For work that is far too slow whatever its growth. The inputs of these tests take less than a
// second; a quarter that takes this long would take a minute on the whole input if it is quadratic.
const STOP_MS = 60000;
const PART_STOP_MS = STOP_MS / PARTS ** 2;
// Ends a program under test that hangs. It is no limit on speed.
const HANG_STOP_MS = 120000;

// Each clock alone also counts something that is not the work: the wall clock the time that other
// programs take, the CPU time of the process the threads that collect garbage. The smaller of the
// two is used.
function clocks() {
  const { user, system } = process.cpuUsage();
  return [performance.now(), (user + system) / 1000];
}

// node --test does not offer gc(); this makes it available when it is needed.
let gc;
function collectGarbage() {
  if (!gc) {
    v8.setFlagsFromString('--expose-gc');
    gc = vm.runInNewContext('gc');
  }
  gc();
}

const between = (start, end) => Math.min(...end.map((ms, i) => ms - start[i]));

const grows = (piece) => piece.whole >= SHORT_MS && piece.whole >= GROWTH_LIMIT * piece.part;

function reportGrowth(pieces) {
  const describe = (p) =>
    p.label + ' took ' + Math.round(p.whole) + ' ms, and ' + Math.round(p.part) + ' ms for a quarter of the input';
  assert.fail('The work grows faster than its input: ' + pieces.map(describe).join('; '));
}

// body(size, measure) builds its inputs for the given size and puts each piece of work into
// measure(label, work), which returns the result of work. The pieces and their order must be the
// same for every size; every other check in body runs for every size too.
function assertLinear(size, body, clock = clocks, collect = collectGarbage) {
  const pieces = [];
  const pass = (key, n, stopMs, collected) => {
    let next = 0;
    body(n, (label, work) => {
      if (collected) collect();
      const started = clock();
      const result = work();
      const ms = between(started, clock());
      const piece = (pieces[next++] ??= { label, part: Infinity, whole: Infinity });
      piece[key] = Math.min(piece[key], ms);
      assert.ok(ms < stopMs, label + ' took ' + Math.round(ms) + ' ms at size ' + n);
      if (ms >= CLEAR_MS && grows(piece)) reportGrowth([piece]);
      return result;
    });
  };
  const part = Math.ceil(size / PARTS);
  let growing = [];
  // One run more than needed: the first one includes compiling the code, which would hide growth.
  pass('part', part, PART_STOP_MS);
  for (let round = 0; round < ROUNDS + COLLECTED_ROUNDS; round++) {
    // The part goes first, so that work that explodes does not run on the whole input.
    pass('part', part, PART_STOP_MS, round >= ROUNDS);
    pass('whole', size, STOP_MS, round >= ROUNDS);
    growing = pieces.filter(grows);
    if (!growing.length) return;
  }
  reportGrowth(growing);
}

const testLinear = (name, size, body) => test(name, () => assertLinear(size, body));

// Fails when work takes more than factor times as long as base, plus a few milliseconds that only
// matter for very short work. Both run in turns, so a busy machine slows both alike, and one quiet
// round out of ten is enough to pass.
function assertNoSlower(label, work, base, factor, slackMs = 50, clock = () => performance.now()) {
  const best = [Infinity, Infinity];
  for (let round = 0; round < 10; round++) {
    [work, base].forEach((fn, i) => {
      const started = clock();
      fn();
      best[i] = Math.min(best[i], clock() - started);
    });
    if (best[0] < factor * best[1] + slackMs) return;
  }
  assert.fail(label + ' took ' + Math.round(best[0]) + ' ms against ' + Math.round(best[1]) + ' ms');
}

module.exports = { testLinear, assertLinear, assertNoSlower, HANG_STOP_MS };

if (require.main === module) {
  // The clock is a counter here, so these results do not depend on the machine.
  const run = (cost) => {
    let now = 0;
    let calls = 0;
    const body = (size, measure) => measure('work', () => (now += cost(size, ++calls)));
    assertLinear(1000, body, () => [now]);
  };

  test('work that grows with the square of its input is reported', () => {
    assert.throws(() => run((n) => (n * n) / 1000), /work took 1000 ms, and 63 ms for a quarter/);
    assert.throws(() => run((n) => 2 ** (n / 80)), /grows faster/);
  });

  test('slow work that grows in step with its input is accepted', () => {
    run((n) => n);
    run((n) => 14 * n);
    run((n) => n * Math.log2(n));
    run((n) => 200 + (n * n) / 1e5); // too short to compare
  });

  test('the time that the first run needs to compile the code does not hide growth', () => {
    assert.throws(() => run((n, call) => (n * n) / 1000 + (call === 1 ? 500 : 0)), /and 63 ms for a quarter/);
  });

  test('neither other programs nor garbage collection are taken for growth', () => {
    const runBeside = (waiting, collecting) => {
      const now = [0, 0];
      const work = (n) => {
        now[0] += n + (n === 1000 ? waiting : 0);
        now[1] += n + (n === 1000 ? collecting : 0);
      };
      assertLinear(1000, (n, measure) => measure('work', () => work(n)), () => [...now]);
    };
    runBeside(20000, 0);
    runBeside(0, 20000);
    assert.throws(() => runBeside(20000, 20000), /grows faster/);
  });

  test('one pause during a run is not taken for growth', () => {
    run((n, call) => n + (call === 3 ? 3000 : 0));
  });

  test('the garbage of earlier work is collected before growth is reported', () => {
    // Every run on the whole input pays for garbage, until it is collected before the run.
    const runWithGarbage = (cost) => {
      let now = 0;
      let garbage = 0;
      let collections = 0;
      const body = (size, measure) => {
        garbage = 9000;
        measure('work', () => (now += cost(size) + (size === 1000 ? garbage : 0)));
      };
      const collect = () => {
        garbage = 0;
        collections++;
      };
      try {
        assertLinear(1000, body, () => [now / 10], collect);
      } finally {
        assert.ok(collections > 0);
      }
    };
    runWithGarbage((n) => n);
    assert.throws(() => runWithGarbage((n) => (n * n) / 100), /work took 1000 ms, and 63 ms for a quarter/);
    collectGarbage();
    assert.equal(typeof gc, 'function');
  });

  test('growth that takes many seconds is reported without a second round', () => {
    let calls = 0;
    const cost = (n, call) => {
      calls = call;
      return (n * n) / 100;
    };
    assert.throws(() => run(cost), /work took 10000 ms, and 625 ms for a quarter/);
    assert.equal(calls, 3);
  });

  test('work that takes minutes is stopped by the smaller input or by the limit', () => {
    assert.throws(() => run((n) => n * n), /took 62500 ms at size 250/);
    assert.throws(() => run((n) => (n < 1000 ? 1 : 60000)), /at size 1000/);
  });

  test('a comparison of two pieces of work needs one quiet round and reports a real difference', () => {
    const compare = (work, base) => {
      let now = 0;
      let round = 0;
      assertNoSlower(
        'work',
        () => (now += work(++round)),
        () => (now += base),
        2.5,
        50,
        () => now,
      );
    };
    compare((round) => (round < 7 ? 5000 : 1000), 900);
    assert.throws(() => compare(() => 5000, 900), /work took 5000 ms against 900 ms/);
  });
}
