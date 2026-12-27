"""Compare full detail responses under sparse, skewed and long session histories."""
import argparse
import json
import sqlite3
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from benchmark_overview import server


CASES = {
    'sparse': (200, 10_000, 100_000),
    'account': (100_000,),
    'device': (100_000,),
    'repeat': (100_000,),
    'history': (200,),
}


def seed(folder, size, case):
    events, shots = (50_000, 12_000) if case == 'history' else (50, 12)
    db = sqlite3.connect(Path(folder) / 'proctor.db')
    try:
        with db:
            db.execute('''WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i < ?)
                INSERT INTO sessions(id, token_hash, username, installation_id, created_at, ended_at)
                SELECT 's'||i, 'stub', 'candidate'||i, 'device'||i, i, i+1 FROM ids''', (size,))
            if case in ('sparse', 'history'):
                db.execute("UPDATE sessions SET username='candidate1' WHERE id IN ('s2','s4')")
                db.execute("UPDATE sessions SET installation_id='device1' WHERE id='s3'")
                db.execute("UPDATE sessions SET installation_id=NULL WHERE id='s4'")
                flagged = 4  # s4 still inherits the username risk
            else:
                if case in ('account', 'repeat'):
                    db.execute("UPDATE sessions SET username='candidate1'")
                if case in ('device', 'repeat'):
                    db.execute("UPDATE sessions SET installation_id='device1'")
                flagged = 0 if case == 'repeat' else 5
            db.execute('''UPDATE sessions SET ended_at=NULL, device_json='{"displays":[1]}',
                assigned_proctor_id='p',assigned_proctor_name='Teacher' WHERE id='s1' ''')
            db.execute('''WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<?)
                INSERT INTO events(id, session_id, at, type, level, detail, received_at)
                SELECT 'e'||i, 's1', i/3, CASE i%3 WHEN 1 THEN 'screen_switch' ELSE 'info' END,
                       CASE i%3 WHEN 1 THEN 'warning' ELSE 'info' END, '演示 / hello', i+1 FROM ids''', (events,))
            db.execute('''WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<?1)
                INSERT INTO screenshots(session_id, seq, captured_at, file, bytes, received_at)
                SELECT 's1', ?1+1-i, i, 'stub.jpg', 1234, i+1 FROM ids''', (shots,))
            return events, shots, flagged
    finally:
        db.close()


def timed(get, expected, **headers):
    samples = []
    for _ in range(21):
        start = perf_counter_ns()
        body = get('sessions/s1', **headers)
        samples.append((perf_counter_ns() - start) / 1e6)
        assert json.loads(body) == expected
    return median(samples), sorted(samples)[19], len(body)


def measure(exe, folder, events, shots, flagged, conditional=False):
    with server(exe.resolve(), folder) as get:
        detail = [json.loads(get(f'sessions/s{i}')) for i in range(1, 6)]
        assert len(detail[0]['events']) == events and len(detail[0]['screenshots']) == shots
        assert all(e['id'] == f'e{i}' for i, e in enumerate(detail[0]['events'], 1))
        assert all(s['seq'] == i for i, s in enumerate(detail[0]['screenshots'], 1))
        for i, item in enumerate(detail):
            assert any(r['code'] == 'cross_device_or_account' for r in item['session']['risks']) == (i < flagged)
        full = timed(get, detail[0])
        refresh = None
        if conditional:
            initial = json.loads(get('sessions/s1', **{'X-History-Version': 'initial'}))
            version = initial.pop('historyVersion')
            assert initial == detail[0]
            expected = {'session': initial['session'], 'historyVersion': version}
            refresh = timed(get, expected, **{'X-History-Version': version})
        return detail, full, refresh


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--cases', nargs='+', choices=CASES, default=list(CASES))
    parser.add_argument('--refresh', action='store_true', help='also measure opt-in, unchanged refreshes on after')
    args = parser.parse_args()
    for case, n in ((case, n) for case in args.cases for n in CASES[case]):
        with TemporaryDirectory() as tmp:
            with server(args.before.resolve(), tmp):
                pass
            expected = seed(tmp, n, case)
            before, (old, p95_old, _), _ = measure(args.before, tmp, *expected)
            after, (new, p95_new, size), refresh = measure(args.after, tmp, *expected, conditional=args.refresh)
            assert before == after, 'Session detail JSON changed'
            print(f'{case:7} {n:>6} sessions | median {old:.3f} -> {new:.3f} ms ({old/new:.1f}x) | '
                  f'p95 {p95_old:.3f} -> {p95_new:.3f} ms | identical JSON', flush=True)
            if refresh:
                hot, p95_hot, small = refresh
                print(f'  after: unchanged refresh {hot:.3f} ms (p95 {p95_hot:.3f}) | '
                      f'{new/hot:.1f}x vs after full | {size} -> {small} bytes', flush=True)
