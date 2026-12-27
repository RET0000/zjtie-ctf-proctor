"""Compare two server executables against the same disposable SQLite fixture.

Run with Python 3, passing the original executable and then the new executable.
No existing server or exam data is used. Times include local HTTP and JSON transfer.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import statistics
import subprocess
import tempfile
import time
from contextlib import contextmanager


@contextmanager
def server(executable, folder):
    password = secrets.token_hex(16)
    with socket.socket() as bind:
        bind.bind(("127.0.0.1", 0))
        port = bind.getsockname()[1]
    env = dict(os.environ, HOST="127.0.0.1", PUBLIC_HOST="127.0.0.1",
               HTTP_PORT=str(port), WS_PORT="0", DATA_DIR=folder, ADMIN_PASSWORD=password)
    proc = subprocess.Popen([executable], env=env, cwd=folder, stdout=subprocess.DEVNULL,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                client.connect()
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        client.request("POST", "/admin/api/login", json.dumps({"password": password}),
                       {"Content-Type": "application/json"})
        login = client.getresponse()
        assert login.status == 200, login.read()
        cookie = login.getheader("Set-Cookie").split(";")[0]
        login.read()

        def request(endpoint, **headers):
            client.request("GET", "/admin/api/" + endpoint, headers={"Cookie": cookie, **headers})
            response = client.getresponse()
            assert response.status == 200, response.read()
            return response.read()

        yield request
    finally:
        client.close()
        proc.terminate()
        proc.wait(timeout=10)


def seed(folder):
    db = sqlite3.connect(Path(folder) / "proctor.db")
    with db:
        db.executescript("""
            WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<200)
            INSERT INTO sessions(id,token_hash,username,created_at)
            SELECT 's'||n,'test','candidate'||n,n FROM ids;

            WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<500)
            INSERT INTO events(id,session_id,at,type,level,received_at)
            SELECT id||'-'||n,id,n,CASE n%100 WHEN 1 THEN 'ai_window' WHEN 2 THEN 'screen_switch'
              WHEN 3 THEN 'stealth_window' ELSE 'info' END,
              CASE n%100 WHEN 1 THEN 'warning' ELSE 'info' END,n FROM sessions,ids;

            WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<500)
            INSERT INTO screenshots(session_id,seq,captured_at,file,bytes,received_at)
            SELECT id,501-n,n,'stub.jpg',1234,n FROM sessions,ids;
        """)
    db.close()


def benchmark(exe, folder):
    results = {}
    with server(exe, folder) as request:
        for endpoint in ("sessions", "alerts"):
            results[endpoint] = json.loads(request(endpoint))
            times = []
            for _ in range(15):
                start = time.perf_counter()
                request(endpoint)
                times.append((time.perf_counter() - start) * 1000)
            print(f"{exe.name} {endpoint}: median {statistics.median(times):.2f} ms")
    rows = results["sessions"]["sessions"]
    assert len(rows) == 200 and len(results["alerts"]["alerts"]) == 50
    assert all(r["eventCount"] == 500 and r["lastScreenshot"]["seq"] == 500 for r in rows)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        with server(args.before.resolve(), temp):
            pass
        seed(temp)
        baseline = benchmark(args.before.resolve(), temp)
        updated = benchmark(args.after.resolve(), temp)
        assert baseline == updated, "Overview results changed"
        print("200 sessions, 100,000 events and 100,000 screenshot records. Identical JSON.")
