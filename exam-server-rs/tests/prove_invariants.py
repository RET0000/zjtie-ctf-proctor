"""Run with Python + z3-solver. These are proofs of models, not of compiled Rust/JS.

Each proof asks for a counterexample with unconstrained symbolic inputs. Fail on
unknown, a vacuous precondition, a failed proof or a disappearing negative control.
See INVARIANTS.md for assumptions and corresponding implementation tests.
"""
from z3 import And, Bool, Bools, If, Implies, Ints, Not, Or, Solver, sat, unsat


def check(name, assumptions, claim, *, counterexample=False):
    s = Solver()
    s.set(timeout=5000)
    s.add(assumptions)
    if s.check() != sat:
        raise AssertionError(f'{name}: inconsistent or undecided assumptions')
    s.add(Not(claim))
    result = s.check()
    if result != (sat if counterexample else unsat):
        raise AssertionError((name, result, s.model() if result == sat else s.reason_unknown()))
    print(('WITNESS ' if counterexample else 'PROVED  ') + name,
          str(s.model()).replace('\n', ' ') if counterexample else '')


def bit(b):
    return If(b, 1, 0)


def grouping():
    # Represent each distinct non-null text value by its rank in SQLite BINARY order.
    # A group has multiple values iff at least one element differs from its first.
    lo, hi, first, x = Ints('lo hi first x')
    many = Bool('many')
    inv = lambda l, h, m: And(l <= first, first <= h, m == (l != h))
    check('one-row group', True, inv(first, first, False))
    check('MIN != MAX iff multiple distinct values: append step', inv(lo, hi, many),
          inv(If(x < lo, x, lo), If(x > hi, x, hi), Or(many, x != first)))
    # A row may belong to either target group without belonging to both.
    user, device, u, d = Ints('user device u d')
    check('one combined filter would preserve both groups', And(user == u, device != d),
          And(user == u, device == d), counterexample=True)


def history():
    # One arbitrary projection (events or screenshots). Histories are abstract
    # values; equal versions imply equal contents, not the converse.
    cached, before, written, cached_v, old_v, next_v = Ints('cached before written cached_v old_v next_v')
    hit, commit, touched = Bools('hit commit touched')
    valid = And(Implies(And(hit, cached_v == old_v), cached == before),
                Implies(touched, And(next_v != old_v, next_v != cached_v)))
    after = If(And(commit, touched), written, before)
    version = If(And(commit, touched), next_v, old_v)
    merged = If(And(hit, cached_v == version), cached, after)
    check('unchanged, invalidated, missing and rolled-back history merge exactly', valid, merged == after)
    # Replacing one screenshot can preserve both sequence and row count.
    seq, count = Ints('seq count')
    check('equal count and latest sequence suffice for reusing history',
          And(seq == 1, count == 1, cached == before, written != before), cached == written,
          counterexample=True)


def counters():
    # Fix an arbitrary session and one of the seven 0/1 counters. Separate the
    # row under mutation from the multiset of all other rows in this session.
    n, hits = Ints('other_rows other_hits')
    old, new, was_hit, is_hit, commit = Bools('old new was_hit is_hit commit')
    valid = And(n >= 0, hits >= 0, hits <= n)
    total, count = n + bit(old), hits + bit(And(old, was_hit))
    # SQL remove deletes the summary row at zero. UPSERT then either creates a
    # singleton or increments the old row. Ignored inserts are a no-op like rollback.
    left = total - bit(old)
    kept = If(left == 0, 0, count - bit(And(old, was_hit)))
    after_n = If(commit, left + bit(new), total)
    after_hits = If(commit, If(new, If(left == 0, bit(is_hit), kept + bit(is_hit)), kept), count)
    member, flagged = If(commit, new, old), If(commit, is_hit, was_hit)
    check('insert/delete/move/update/no-op preserve exact counts', valid,
          And(after_n == n + bit(member), after_hits == hits + bit(And(member, flagged)),
              after_hits >= 0, after_hits <= after_n, (after_n == 0) == And(n == 0, Not(member))))


def queues():
    n, size, head, cap, budget, extra = Ints('n size head cap budget extra')
    fits = lambda k, b: And(k <= cap, Or(k <= 1, b <= budget))
    trim = And(n > 0, cap >= 0, budget >= 0, head > 0, size >= head, Not(fits(n, size)))
    check('trim decreases length, preserves nonnegative bytes', trim,
          And(n - 1 >= 0, n - 1 < n, size - head >= 0))
    check('no longer suffix than a rejected suffix can fit', And(trim, extra > 0),
          Not(fits(n + 1, size + extra)))
    check('strict byte budget even for newest record',
          And(n == 1, cap == 1, budget == 10, size > 0, fits(n, size)), size <= budget,
          counterexample=True)
    waiting, in_flight = Ints('waiting in_flight')
    allocated = Bool('allocated')
    ready = And(waiting > 0, in_flight == 0)
    # Promotion to in-flight is the only allowed removal at this step.
    check('pop before allocation conserves jobs', And(ready, Not(allocated)),
          waiting - 1 + bit(allocated) == waiting + in_flight, counterexample=True)
    check('promote only after allocation conserves jobs', ready,
          If(allocated, waiting - 1, waiting) + bit(allocated) == waiting + in_flight)


def outbox():
    # Atomic operations on a connected channel, abstracting away frame contents.
    # The FIFO has one marker per reserved closing slot, not one per disconnect.
    live, closing, markers, op = Ints('live closing markers op')
    inv = lambda l, c, m: And(l >= 0, l <= 1, c >= 0, c <= 1, m == c, l + c <= 2)
    check('empty outbox', True, inv(0, 0, 0))
    # 0=publish, 1=finish, 2=read marker, 3=read live, 4=ordinary control
    enabled = And(0 <= op, op <= 4, Implies(op == 2, markers > 0),
                  Implies(op == 3, And(live > 0, markers == 0)))
    reserve = And(op == 1, live == 1, closing == 0)
    l = If(op == 0, 1, If(Or(op == 1, op == 3), 0, live))
    c = If(op == 2, 0, If(reserve, 1, closing))
    m = markers + bit(reserve) - bit(op == 2)
    check('one marker per reserved frame; at most two pending images',
          And(inv(live, closing, markers), enabled), inv(l, c, m))
    check('every finish preserves the latest picture under backpressure',
          And(inv(live, closing, markers), op == 1, live == 1), c + l == closing + live,
          counterexample=True)


def archive_lookahead():
    # The unread stream starts with N previews, then an ordered message.
    # Count frames read from the wire separately from dispatched previews.
    n, read, forwarded = Ints('prefix read forwarded')
    ready, available = Bools('save_ready frame_available')
    scanning = And(0 <= read, read <= n, read == forwarded)
    poll = And(Not(ready), available)
    consumed = read + bit(poll)
    passed = forwarded + bit(And(poll, read < n))
    held = bit(And(poll, read == n))
    check('lookahead preserves the first ordered message and consumes only the preview prefix',
          scanning, And(passed <= n, consumed - held == passed, Implies(held == 1, passed == n),
                        Implies(And(ready, available), consumed == read)))
    check('discarding a non-preview after reading ahead would preserve the cursor',
          And(scanning, available, Not(ready)), consumed == passed, counterexample=True)


def deadline():
    now, last, interval = Ints('now last interval')
    dedup = Bool('dedup')
    valid = And(now >= -(2**63), last >= -(2**63), now < 2**63, last < 2**63,
                interval >= 0, interval < 2**64)
    elapsed = now - last
    seconds = If(interval == 0, 15, interval)
    threshold = 1000 * If(And(dedup, 3 * seconds < 150), 150, 3 * seconds)
    check('signed 64-bit subtraction always fits', And(valid, now == 0),
          And(elapsed >= -(2**63), elapsed < 2**63), counterexample=True)
    check('widened deadline arithmetic fits i128 and respects both thresholds', valid,
          And(elapsed >= -(2**127), elapsed < 2**127, threshold >= 0, threshold < 2**127,
              (elapsed > threshold) == And(now > last + 3000 * seconds,
                                          Implies(dedup, now > last + 150000))))


if __name__ == '__main__':
    grouping()
    history()
    counters()
    queues()
    outbox()
    archive_lookahead()
    deadline()
