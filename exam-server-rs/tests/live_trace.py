"""Join live-trace events by synthetic session, viewer and LVF1 timestamp."""
import gzip
from collections import Counter, defaultdict


def summarize(run, missing, checks, stats):
    sessions = {p["id"]: i for i, p in run.pubs.items()}
    viewers = {"normal": defaultdict(dict), "slow": defaultdict(dict)}
    shots, live = defaultdict(dict), {}
    counts, metrics = Counter(), defaultdict(list)
    path = run.args.output.with_suffix(".trace.tsv.gz")
    path.parent.mkdir(parents=True, exist_ok=True)
    # Preserve individual events even on a failed check. Discard ephemeral IDs.
    with (run.root / "live-trace.tsv").open(encoding="ascii") as src, gzip.open(path, "wt", encoding="ascii") as out:
        out.write("at_us\tevent\trole\tcandidate\tstamp_or_seq\n")
        for line in src:
            at, event, who, key = line.split()
            at, key = int(at), int(key)
            if event == "overrun":
                counts["overrun"] += key
                continue
            if who in sessions:
                role, i = "publisher", sessions[who]
                if event == "live":
                    live[i, key] = at
                else:
                    shots[i, key][event] = at
            else:
                role, i = run.viewer_ids.get(who, ("other", -1))
                if role in viewers:
                    viewers[role][i, key][event] = at
            counts[f"{role}_{event}"] += 1
            out.write(f"{at}\t{event}\t{role}\t{i}\t{key}\n")

    def elapsed(label, record, start, end):
        if start in record and end in record:
            metrics[label].append((record[end] - record[start]) / 1000)

    archives = defaultdict(list)
    for (i, seq), shot in shots.items():
        archives[i].append((seq, shot))
        for name, start, end in [
            ("permit_wait", "shot", "permit"), ("worker_wait", "permit", "persist"),
            ("file", "persist", "file"), ("db", "file", "saved"),
            ("archive", "shot", "ack"), ("resume", "saved", "ack"),
        ]:
            elapsed(name, shot, start, end)
            if seq == 1:
                elapsed("first_" + name, shot, start, end)

    writes = defaultdict(list)
    for role, frames in viewers.items():
        for (i, ts), frame in frames.items():
            elapsed(role + "_write", frame, "write", "sent")
            if role == "normal" and "write" in frame:
                end = next((frame[k] for k in ("sent", "write_timeout", "write_error") if k in frame),
                           float("inf"))
                writes[i].append((ts, frame["write"], end))
                if (i, ts) in live:
                    metrics["dispatch"].append((frame["write"] - live[i, ts]) / 1000)
    for (i, ts), at in live.items():
        # Approximate only: the driver clamps stamps to be strictly increasing.
        metrics["capture_to_server"].append(at / 1000 - ts)
        if any(s.get("shot", at) < at < s.get("ack", at) for _, s in archives[i]):
            counts["live_during_archive"] += 1

    normal = viewers["normal"]
    for item in missing:
        i, ts = item["candidate"], item["ts"]
        frame, at = normal.get((i, ts), {}), live.get((i, ts))
        outcome = next((k for k in ("replaced", "closing_full", "write_error", "write_timeout",
                                     "sent", "write") if k in frame), "read" if at else "unseen")
        item["server"] = outcome
        if at is None:
            continue
        item["capture_to_server_ms"] = round(at / 1000 - ts, 3)
        if outcome == "replaced":
            item["replaced_after_ms"] = (frame[outcome] - at) / 1000
            item["prior_write_active"] = any(old < ts and start <= at < end for old, start, end in writes[i])
            item["prior_write_overlap"] = any(old < ts and start < frame[outcome] and at < end
                                              for old, start, end in writes[i])
        previous = [(s["ack"], seq) for seq, s in archives[i] if "ack" in s and s["ack"] <= at]
        if previous:
            ack, seq = max(previous)
            item.update(previous_shot=seq, after_ack_ms=(at - ack) / 1000)

    expected = {"overrun": 0, "publisher_live": run.count["sent"], "normal_sent": run.count["received"]}
    stages = ("shot", "permit", "persist", "file", "saved", "ack")
    for event in stages:
        expected["publisher_" + event] = run.count["shot"]
    expected["incomplete_archives"] = 0
    counts["incomplete_archives"] = sum(
        not all(k in record for k in stages) or any(record[a] > record[b] for a, b in zip(stages, stages[1:]))
        for record in shots.values())
    # Also check identities. A missing trace must never masquerade as a clean run.
    expected["unmatched"] = 0
    counts["unmatched"] = len(live.keys() ^ normal.keys())
    for key, frame in normal.items():
        delivered = key not in run.outstanding
        if ("sent" in frame) != delivered or ("write" in frame) != delivered:
            counts["unmatched"] += 1
    for k, n in expected.items():
        if counts[k] != n:
            checks["trace_" + k] = [n, counts[k]]
    return dict(file=path.name, counts=dict(counts), ms={k: stats(v) for k, v in metrics.items()})
