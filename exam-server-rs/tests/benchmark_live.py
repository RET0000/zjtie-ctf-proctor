"""Run an isolated, loopback-only proctor load test against a local release executable.

Requires Python 3.11+, aiohttp, Pillow and psutil. Uses only disposable test records.
One normal viewer per watched candidate. Optional extra viewers stop consuming for
part of the run to model congested links. All timings include loopback and driver.
"""
import argparse
import asyncio
import hashlib
import io
import json
import math
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from contextlib import contextmanager

import aiohttp
from PIL import Image, ImageDraw, ImageFont
import psutil

clock = time.perf_counter
CLIENT = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
HEADER = struct.Struct(">4shHq")
CAPS = ["binary_live_frame", "dedup_shot", "violation_warning"]
ADMIN = "/admin/api"


def screen(quality):
    """Deterministic 1080p mock workspace, no access to the real desktop."""
    img = Image.new("RGB", (1920, 1080), "#151f2b")
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=19)
    draw.rectangle((0, 0, 1919, 64), fill="#303f57")
    draw.text((45, 20), "Exam workspace   /   Question 03   /   Test data", font=font)
    for i in range(31):
        y = 95 + 30 * i
        draw.text((42, y), f"{i:02}    sample_{i:04}.txt", font=font, fill="#a1b5cd")
        draw.text((310, y), f" {i+1:3}    values[{i}] = data.get('example_{i:03}', {i*4 + 12})",
                  font=font, fill=("#b6eaff" if i % 4 else "#f7c79c"))
    draw.rectangle((1110, 95, 1850, 665), fill="#e7ecf3")
    for i in range(15):
        draw.text((1150, 130 + 34*i), f"Case {i:02}      {i**3:05}        0.{i*25:03} seconds       OK",
                  font=font, fill="#2d406a")
    for i in range(58):
        draw.rectangle((1130+12*i, 1000 - (97*i) % 260, 1138+12*i, 1000), fill="#628fea")
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    return buf.getvalue()


def labeled(jpeg, i):
    # A JPEG comment identifies the source. Check the entire body at the viewer.
    return jpeg[:2] + struct.pack(">HHI", 0xfffe, 6, i) + jpeg[2:]


def stats(vals):
    if not vals:
        return {"n": 0}
    ordered = sorted(vals)
    return dict(n=len(vals), **{
        name: round(ordered[math.ceil(len(vals)*p)-1], 3)
        for name, p in [("p50", .5), ("p95", .95), ("p99", .99), ("max", 1)]
    })


@contextmanager
def server(exe, root, trace=False):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    password = secrets.token_urlsafe(24)
    env = dict(os.environ, HOST="127.0.0.1", PUBLIC_HOST="127.0.0.1", HTTP_PORT=str(port),
               WS_PORT="0", DATA_DIR=str(root), ADMIN_PASSWORD=password,
               EXAM_LIVE_TRACE="1" if trace else "0")
    child = subprocess.Popen([exe], cwd=root, env=env, stdout=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        for _ in range(300):
            if child.poll() is not None:
                raise RuntimeError("server startup failed")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise TimeoutError("server cold start")
        yield f"http://127.0.0.1:{port}", password, psutil.Process(child.pid)
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait(10)


async def until(t):
    await asyncio.sleep(max(0, t - clock()))


class Run:
    def __init__(self, args, proc, root):
        self.args, self.proc, self.root = args, proc, root
        self.count, self.ms = Counter(), defaultdict(list)
        self.errors, self.series, self.pubs, self.views, self.tasks = [], [], {}, [], []
        self.started = None
        self.stopping = False
        self.live, self.shot = screen(78), screen(82)
        self.outstanding = {}
        self.viewer_ids = {}
        self.db_hold = None
        self.clients = range(args.candidates)
        self.watched = range(args.watch)
        self.received = Counter()
        self.first_after = {}
        self.browser = None
        self.seen_shots = {}
        self.reconnects = min(args.reconnect, args.candidates)
        # At each repeat, send a final full frame immediately before the close handshake.
        if args.repeat_reconnect:
            self.waves = [t + 0.25 for t in range(7, args.seconds-2, 5)]
        else:
            self.waves = [max(0, (args.seconds//2 - 7)//30) * 30 + 7]
        self.warnings = min(10, args.candidates)

    def error(self, label, e):
        self.count["errors"] += 1
        if len(self.errors) < 12:
            self.errors.append(f"{label}: {type(e).__name__} {str(e)[:120]}")

    def task(self, coro):
        t = asyncio.create_task(coro)
        self.tasks.append(t)
        return t

    def timed(self, label, t):
        # Windows asyncio timers may wake slightly early.
        self.ms[label].append(max(0, (clock() - t) * 1000))

    async def api(self, label, path, body=None, token=None, binary=False):
        hdr = {"Authorization": f"Bearer {token}"} if token else {}
        start = clock()
        http = self.admin if path.startswith(ADMIN) else self.http
        async with http.request("GET" if body is None else "POST", path, json=body, headers=hdr) as r:
            r.raise_for_status()
            data = await r.read()
            self.timed(label, start)
            return data if binary else json.loads(data)

    async def connect(self, i, retry=False):
        t = clock()
        if not retry:
            await self.api("policy", "/api/policy")
            info = await self.api("create", "/api/monitor/sessions", {
                "username": f"demo{i:04}", "installationId": f"fixture-{i:04}",
                "clientPlatform": "windows", "clientSha256": CLIENT, "clientVersion": "load-test",
                "device": {"displays": [{"width": 1920, "height": 1080}]}})
            sid = info["sessionId"]
            proof = hashlib.sha256(f"{CLIENT}:{info['integrityNonce']}:{sid}".encode()).hexdigest()
            self.pubs[i] = dict(id=sid, token=info["token"], proof=proof, seq=0,
                                live=labeled(self.live, i), shot=labeled(self.shot, i))
        p = self.pubs[i]
        ws = await self.http.ws_connect("/ws")
        await ws.send_json(dict(type="auth", role="publisher", sessionId=p["id"], token=p["token"],
                                clientSha256=CLIENT, integrityProof=p["proof"], capabilities=CAPS))
        async with asyncio.timeout(12):
            assert (await ws.receive_json())["type"] == "auth_ok"
            policy = await ws.receive_json()
            assert policy["type"] == "capture_policy" and policy["interval"] == 15
        p["ws"], p["ready"] = ws, asyncio.Event()
        p["reader"] = self.task(self.read_publisher(i, ws))
        self.count["reconnected" if retry else "admitted"] += 1
        self.timed("reconnect" if retry else "admission", t)

    async def read_publisher(self, i, ws):
        p = self.pubs[i]
        try:
            async for message in ws:
                msg = message.json()
                kind = msg.get("type")
                if kind == "viewer_ready":
                    p["ready"].set()
                elif kind == "screenshot_ack":
                    start = p.pop(("shot", msg["seq"]))
                    self.timed("shot_ack", start)
                    if msg["seq"] == 1:
                        self.timed("first_shot_ack", start)
                elif kind == "capture_policy":
                    self.timed("heartbeat", p.pop("heartbeat"))
                elif kind == "violation_warning":
                    self.timed("warning_push", p.pop("warn"))
                    await ws.send_json(dict(type="warning_ack", warningId=msg["warningId"]))
                elif kind in ("screenshot_error", "error"):
                    self.error(kind, ValueError(msg.get("error")))
            if not self.stopping and p["ws"] is ws and not p.get("reconnecting"):
                self.count["unexpected_publisher_disconnects"] += 1
        except Exception as e:
            self.error("publisher", e)

    async def watch(self, i, slow=False):
        sid = self.pubs[i]["id"]
        ticket = await self.api("ticket", f"{ADMIN}/sessions/{sid}/viewer-ticket", {})
        ws = await self.admin.ws_connect("/ws")
        await ws.send_json(dict(type="auth", role="viewer", sessionId=sid, ticket=ticket["ticket"],
                                capabilities=["binary_live_frame"]))
        async with asyncio.timeout(10):
            reply = await ws.receive_json()
            assert reply["type"] == "auth_ok"
            self.viewer_ids[reply["viewerId"]] = ("slow" if slow else "normal", i)
        self.views.append(ws)
        self.count["slow_viewers" if slow else "viewers"] += 1
        self.task(self.read_view(i, ws, slow))

    async def read_view(self, i, ws, slow):
        try:
            if slow:
                while self.started is None:
                    await asyncio.sleep(.05)
                await until(self.started + self.args.pause)
            last = 0
            async for message in ws:
                if message.type == aiohttp.WSMsgType.TEXT:
                    if message.json().get("type") == "publisher_offline" and not self.stopping:
                        self.count["offline_notices"] += 1
                    continue
                now = clock()
                data = message.data
                magic, _, _, ts = HEADER.unpack_from(data)
                if ts <= last or magic != b"LVF1" or data[16:] != self.pubs[i]["live"]:
                    self.count["invalid_frames"] += 1
                last = ts
                if slow:
                    self.count["slow_received"] += 1
                    if i not in self.first_after and time.time()*1000 - ts < 1000:
                        self.first_after[i] = now
                        self.timed("slow_catchup", self.started + self.args.pause)
                    continue
                start = self.outstanding.pop((i, ts))
                self.received[i] += 1
                self.ms["live"].append(1000 * (now - start))
                if start >= self.pubs[i].get("recover", math.inf):
                    self.timed("recovered_frame", self.pubs[i].pop("recover"))
            if not self.stopping:
                self.count["unexpected_viewer_disconnects"] += 1
        except Exception as e:
            self.error("viewer", e)

    async def send_live(self, i, p):
        ts = max(int(time.time()*1000), p.get("ts", 0)+1)
        p["ts"] = ts
        self.outstanding[i, ts] = clock()
        await p["ws"].send_bytes(HEADER.pack(b"LVF1", -1, 0, ts) + p["live"])
        self.count["sent"] += 1
        if i < self.args.slow:
            p["slow_sent"] = p.get("slow_sent", 0) + 1

    async def publish(self, i):
        p = self.pubs[i]
        period = 1 / self.args.fps
        when = self.started + period * i / self.args.watch
        while when < self.stop - .00001:
            await until(when)
            if not p.get("reconnecting"):
                self.timed("driver_lag", when)
                await self.send_live(i, p)
            else:
                self.count["paused_for_reconnect"] += 1
            when += period

    async def cycle(self, i, kind):
        offset, period = {"shot": (1, 15), "event": (3, 10), "heartbeat": (0, 5)}[kind]
        p = self.pubs[i]
        stagger = self.args.shot_spread_ms * i / (1000 * self.args.candidates) if kind == "shot" else 0
        for sec in range(offset, self.args.seconds, period):
            await until(self.started + sec + stagger)
            if p.get("reconnecting"):
                self.count["skipped_" + kind] += 1
                continue
            ws = p["ws"]
            if kind == "heartbeat":
                p["heartbeat"] = clock()
                await ws.send_json(dict(type="heartbeat", clientSha256=CLIENT, integrityProof=p["proof"]))
            elif kind == "event":
                eid = f"fixture-{i}-{sec}"
                event = dict(id=eid, type="ai_window" if i % 20 == 0 else "navigation",
                             name="synthetic", at=int(time.time()*1000), detail="local fixture")
                result = await self.api("upload", "/api/sessions/"+p["id"]+"/events",
                                        {"events": [event]}, p["token"])
                assert result["acknowledged"] == [eid]
            else:
                p["seq"] += 1
                p["shot", p["seq"]] = clock()
                # One contiguous start/body per shot, just as in the native client.
                await ws.send_json(dict(type="screenshot_start", seq=p["seq"], mime="image/jpeg",
                                        bytes=len(p["shot"]), capturedAt=int(time.time()*1000)))
                await ws.send_bytes(p["shot"])
            self.count[kind] += 1

    async def hold_first_write(self):
        # Only the disposable fixture. Fail fast instead of blocking the driver on a busy DB.
        await until(self.started + .9)
        db = sqlite3.connect(self.root / "proctor.db", timeout=0)
        try:
            db.execute("BEGIN IMMEDIATE")
            start = clock()
            await until(start + self.args.first_db_hold_ms / 1000)
            db.rollback()
            self.db_hold = dict(start_s=round(start-self.started, 4), end_s=round(clock()-self.started, 4))
        finally:
            db.close()

    async def reconnect(self, i):
        p = self.pubs[i]
        p["reconnecting"] = True
        if self.args.repeat_reconnect and i in self.watched:
            await self.send_live(i, p)
            self.count["final_before_close"] += 1
        p["recover"] = clock()
        await p["ws"].close()
        await p["reader"]
        await self.connect(i, retry=True)
        if i in self.watched:
            await asyncio.wait_for(p["ready"].wait(), 5)
        p["reconnecting"] = False

    async def warning(self, i):
        p = self.pubs[i]
        p["warn"] = clock()
        out = await self.api("warning", f"{ADMIN}/sessions/{p['id']}/warn",
                             dict(reason="simulated exam", severity="warning"))
        assert out["delivered"]

    async def sse(self):
        async with self.admin.get(ADMIN+"/stream", timeout=aiohttp.ClientTimeout(total=None)) as r:
            r.raise_for_status()
            async for line in r.content:
                if line.startswith(b"data:"):
                    kind = json.loads(line[5:]).get("kind", "ready")
                    self.count["sse_" + kind] += 1
            if not self.stopping:
                self.count["sse_closed"] += 1

    async def observe_browser(self, url, pw):
        deadline = int((time.time()+self.args.seconds-10)*1000)
        self.args.output.parent.mkdir(parents=True, exist_ok=True)
        chrome = await asyncio.create_subprocess_exec(
            "node", str(Path(__file__).with_name("live_browser.cjs")), url, str(deadline),
            str(self.args.output), env=dict(os.environ, TEST_PW=pw), stdout=asyncio.subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            data, _ = await chrome.communicate()
            if chrome.returncode:
                raise RuntimeError("Chrome observer failed")
            self.browser = json.loads(data)
            print("Browser:", self.browser, flush=True)
        finally:
            if chrome.returncode is None:
                chrome.terminate()
                await chrome.wait()

    async def overview(self):
        for sec in range(0, self.args.seconds, 2):
            await until(self.started + sec + .3)
            rows = (await self.api("overview", ADMIN+"/sessions"))["sessions"]
            online = sum(r["online"] for r in rows)
            self.ms["online_count"].append(online)
            await self.api("alerts", ADMIN+"/alerts")
            # The visible 24-card page fetches changed images, not the entire exam.
            changed = []
            for row in rows[:24]:
                last = row.get("lastScreenshot")
                sid = row["id"]
                if last and self.seen_shots.get(sid) != last["seq"]:
                    self.seen_shots[sid] = last["seq"]
                    changed.append(self.api("thumbnail", f"{ADMIN}/sessions/{sid}/screenshots/{last['seq']}",
                                            binary=True))
            for data in await asyncio.gather(*changed):
                assert data.startswith(b"\xff\xd8")

    async def sample(self):
        driver = psutil.Process()
        self.proc.cpu_percent()
        driver.cpu_percent()
        start = clock()
        for sec in range(1, self.args.seconds+1):
            await until(start+sec)
            cpu = self.proc.cpu_percent()
            rss = round(self.proc.memory_info().rss / 2**20, 2)
            self.series.append(dict(t=sec, cpu=cpu, rss=rss, driver_cpu=driver.cpu_percent(),
                                    sent=self.count["sent"], received=sum(self.received.values()),
                                    ack=len(self.ms["shot_ack"])))
            if sec % 15 == 0 or sec == self.args.seconds:
                print(f"{sec}s  server {cpu:.1f}% of one core / {rss:.1f} MiB  "
                      f"frames {sum(self.received.values())}/{self.count['sent']}  "
                      f"shots {len(self.ms['shot_ack'])}/{self.count['shot']}  "
                      f"errors {self.count['errors']}", flush=True)
            if rss > 1400:
                raise RuntimeError("server exceeded the 1400 MiB test budget")

    async def end(self, p):
        await p["ws"].close()
        out = await self.api("end", "/api/sessions/"+p["id"]+"/end", {}, p["token"])
        assert out["ok"]

    async def run(self, url, pw):
        async with aiohttp.ClientSession(url, connector=aiohttp.TCPConnector(limit=0),
                                         timeout=aiohttp.ClientTimeout(total=15)) as self.http, \
                   aiohttp.ClientSession(url, connector=aiohttp.TCPConnector(limit=0),
                                         timeout=aiohttp.ClientTimeout(total=15),
                                         cookie_jar=aiohttp.CookieJar(unsafe=True)) as self.admin:
            try:
                await self.api("login", ADMIN+"/login", {"password": pw})
                self.task(self.sse())
                await asyncio.sleep(.1)
                start = clock()
                await asyncio.gather(*(self.connect(i) for i in self.clients))
                self.timed("admit_all", start)
                await asyncio.gather(*(self.watch(i) for i in self.watched))
                await asyncio.gather(*(self.watch(i, True) for i in range(self.args.slow)))
                await asyncio.wait_for(asyncio.gather(*(self.pubs[i]["ready"].wait() for i in self.watched)), 10)
                print(f"Admitted {len(self.pubs)} in {self.ms['admit_all'][0]:.1f}ms, "
                      f"{len(self.views)} watchers, JPEG {len(self.live)+8} / {len(self.shot)+8} B", flush=True)
                self.started = clock() + .1
                self.stop = self.started + self.args.seconds
                await until(self.started)
                jobs = [self.task(self.sample()), self.task(self.overview())]
                if self.args.first_db_hold_ms:
                    jobs.append(self.task(self.hold_first_write()))
                if self.args.browser:
                    jobs.append(self.task(self.observe_browser(url, pw)))
                jobs.extend(self.task(self.publish(i)) for i in self.watched)
                jobs.extend(self.task(self.cycle(i, k)) for k in ["heartbeat", "shot", "event"] for i in self.clients)
                await until(self.started + 4)
                await asyncio.gather(*(self.warning(i) for i in range(self.warnings)))
                # Disconnect between synchronized heartbeat, event and screenshot bursts.
                for rtime in self.waves:
                    await until(self.started + rtime)
                    await asyncio.gather(*(self.reconnect(i) for i in range(self.reconnects)))
                await asyncio.gather(*jobs)
                await asyncio.sleep(.75)
                final = (await self.api("overview", ADMIN+"/sessions"))["sessions"]
                self.count["final_online"] = sum(row["online"] for row in final)
                self.count["final_watchers"] = sum(w["count"] for row in final for w in row["watchers"])
                self.stopping = True
                start = clock()
                await asyncio.gather(*(self.end(p) for p in self.pubs.values()))
                self.timed("end_all", start)
                await asyncio.sleep(.3)
                self.count["received"] = sum(self.received.values())
                self.count["pending_frames"] = len(self.outstanding)
                self.count["slow_recovered"] = len(self.first_after)
                self.count["streams_received"] = len(self.received)
                self.audit()
            finally:
                self.stopping = True
                for t in self.tasks:
                    if not t.done():
                        t.cancel()
                for result in await asyncio.gather(*self.tasks, return_exceptions=True):
                    if isinstance(result, Exception):
                        self.error("worker", result)
                sockets = self.views + [p["ws"] for p in self.pubs.values() if "ws" in p]
                await asyncio.gather(*(ws.close() for ws in sockets), return_exceptions=True)

    def audit(self):
        db = sqlite3.connect(self.root / "proctor.db")
        try:
            self.count["ended"] = db.execute("SELECT COUNT(*) FROM sessions WHERE ended_at IS NOT NULL").fetchone()[0]
            self.count["events_db"] = db.execute("SELECT COUNT(*) FROM events WHERE id LIKE 'fixture-%'").fetchone()[0]
            self.count["warning_acks_db"] = db.execute("SELECT COUNT(*) FROM events WHERE type='proctor_warning_ack'").fetchone()[0]
            self.count["stats_errors"] = db.execute("""SELECT COUNT(*) FROM sessions s
                LEFT JOIN session_event_stats st ON st.session_id=s.id
                WHERE COALESCE(total_count,0) != (SELECT COUNT(*) FROM events WHERE session_id=s.id)""").fetchone()[0]
            by_id = {p["id"]: p for p in self.pubs.values()}
            for sid, seq, file in db.execute("SELECT session_id,seq,file FROM screenshots"):
                actual = (self.root/"screenshots"/file).read_bytes()
                if not 1 <= seq <= by_id[sid]["seq"] or actual != by_id[sid]["shot"]:
                    self.count["invalid_shots"] += 1
                self.count["shots_db"] += 1
            assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        finally:
            db.close()

    def report(self):
        a, c = self.args, self.count
        n = a.candidates
        c["slow_sent"] = sum(p.get("slow_sent", 0) for p in self.pubs.values())
        for k in ["cpu", "rss", "driver_cpu"]:
            self.ms[k] = [s[k] for s in self.series]
        expected = dict(admitted=n, final_online=n, viewers=a.watch, slow_viewers=a.slow,
                        final_watchers=a.watch+a.slow, slow_recovered=a.slow, streams_received=a.watch,
                        ended=n, reconnected=self.reconnects*len(self.waves), warning_acks_db=self.warnings,
                        event=n*len(range(3,a.seconds,10)), heartbeat=n*len(range(0,a.seconds,5)),
                        shot=n*len(range(1,a.seconds,15)), events_db=c["event"], shots_db=c["shot"],
                        sse_screenshot_saved=c["shot"], sse_session_ended=n,
                        errors=0, stats_errors=0, invalid_frames=0, invalid_shots=0, pending_frames=0,
                        unexpected_publisher_disconnects=0, unexpected_viewer_disconnects=0,
                        sse_closed=0, sse_resync=0)
        expected["final_before_close"] = min(self.reconnects, a.watch)*len(self.waves) if a.repeat_reconnect else 0
        expected["sent"] = a.watch*a.fps*a.seconds - c["paused_for_reconnect"] + expected["final_before_close"]
        expected["received"] = c["sent"]
        checks = {k: [v, c[k]] for k,v in expected.items() if c[k] != v}
        for key, count in [("shot_ack", c["shot"]), ("heartbeat", c["heartbeat"]), ("upload", c["event"]),
                           ("warning_push", self.warnings), ("recovered_frame", min(self.reconnects,a.watch)*len(self.waves))]:
            if len(self.ms[key]) != count:
                checks[key+"_count"] = [count, len(self.ms[key])]
        if self.args.browser:
            b = self.browser
            if (not b or b["errors"] or b["failed"] or b["loads"] < (a.seconds-25)*a.fps
                    or b["size"] != [1920,1080] or b["frames"] != b["loads"] or b["gap_max_ms"] > 3000):
                checks["browser"] = b
        values = {k:stats(v) for k,v in self.ms.items()}
        report = dict(options=vars(a), exe_sha256=hashlib.sha256(a.exe.read_bytes()).hexdigest(),
                      cpu_threads=psutil.cpu_count(), jpeg_live_bytes=len(self.live)+8,
                      jpeg_shot_bytes=len(self.shot)+8, count=dict(c), checks_failed_expected_actual=checks,
                      metrics=values, errors=self.errors, samples=self.series, browser=self.browser,
                      missing_frames=[dict(candidate=i, ts=ts, t=round(t-self.started, 4))
                                      for (i, ts), t in self.outstanding.items()])
        if a.first_db_hold_ms:
            report["db_write_hold"] = self.db_hold
            if not self.db_hold or self.db_hold["start_s"] >= 1:
                checks["db_write_hold"] = ["before first shots", self.db_hold]
        if a.trace:
            from live_trace import summarize
            try:
                report["trace"] = summarize(self, report["missing_frames"], checks, stats)
            except Exception as exc:
                checks["trace"] = ["readable trace from --features live-trace", str(exc)]
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        for k in ("admission","live","driver_lag","shot_ack","overview","heartbeat","recovered_frame",
                  "slow_catchup","rss","cpu"):
            if k in values:
                print(k, values[k])
        print("Checks:", checks or "OK", self.errors, flush=True)
        return not checks


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--candidates", type=int, default=200)
    ap.add_argument("--watch", type=int, default=20)
    ap.add_argument("--slow", type=int, default=0, help="extra paused viewers on watched sessions")
    ap.add_argument("--pause", type=int, default=50)
    ap.add_argument("--reconnect", type=int, default=20)
    ap.add_argument("--repeat-reconnect", action="store_true", help="repeat disconnects every 5 s")
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--fps", type=int, default=2)
    ap.add_argument("--trace", action="store_true", help="require a --features live-trace build")
    ap.add_argument("--shot-spread-ms", type=int, default=0, help="stagger each screenshot batch over this interval")
    ap.add_argument("--first-db-hold-ms", type=int, default=0, help="hold the temporary SQLite writer at t=0.9s")
    ap.add_argument("--browser", action="store_true", help="open the admin UI in headless Chrome (Node + Playwright)")
    a = ap.parse_args()
    if not (0 <= a.first_db_hold_ms <= 2000 and 0 <= a.shot_spread_ms <= 15000):
        ap.error("invalid first write hold (0–2000 ms) or shot spread (0–15000 ms)")
    if a.browser and (not a.watch or a.seconds < 35):
        ap.error("--browser requires watched streams and at least 35 seconds")
    if not (0 <= a.slow <= a.watch <= a.candidates <= 200 and a.candidates and a.seconds >= 10
            and 1 <= a.fps <= 3 and a.reconnect >= 0 and (not a.slow or 0 < a.pause < a.seconds-3)):
        ap.error("invalid client counts, duration or pause")
    last_shot = range(1, a.seconds, 15)[-1]
    if last_shot + a.shot_spread_ms * (a.candidates-1) / (1000*a.candidates) >= a.seconds:
        ap.error("increase --seconds or reduce --shot-spread-ms to keep all uploads in the test window")
    with tempfile.TemporaryDirectory(prefix="proctor-load-") as directory:
        root = Path(directory)
        with server(a.exe.resolve(), root, a.trace) as (url, pw, proc):
            run = Run(a, proc, root)
            try:
                asyncio.run(asyncio.wait_for(run.run(url, pw), timeout=a.seconds+90))
            except Exception as e:
                run.error("run", e)
        return 0 if run.report() else 1


if __name__ == "__main__":
    raise SystemExit(main())
