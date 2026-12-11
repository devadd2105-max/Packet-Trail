"""Score the detectors on practice captures whose answers are known.

Seeds 1-10 are the "dev" days the thresholds were tuned on. Seeds 101-120 are
held out: they were only run once the rules were frozen, so their score is the
honest one. Each day also gets a version with no attacks at all, to count false
alarms on a quiet network.
"""
import json
import os
import random
import tempfile

from . import analyse, detect, simulate

DEV = range(1, 11)
HELD_OUT = range(101, 121)


def _match(f, t):
    if f.technique != t["technique"]:
        return False
    if t["attack"] in ("dns_tunnel",):
        return f.src == t["src"]
    if t["attack"] == "sweep":
        return f.src == t["src"]
    return f.src == t["src"] and (f.dst == t["dst"] or t["dst"] in str(f.dst))


def score_day(seed, attacks=None, hours=2.0):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "day.pcap")
        truth = simulate.write_day(p, seed, attacks, hours=hours)
        findings = detect.run(analyse.analyse(p))
    hit = [t for t in truth if any(_match(f, t) for f in findings)]
    false = [f for f in findings if not any(_match(f, t) for t in truth)]
    return {"seed": seed, "truth": len(truth), "found": len(hit), "missed": [t["attack"] for t in truth if t not in hit],
            "false_alarms": [f"{f.technique} {f.src}->{f.dst}" for f in false]}


def run(seeds, hours=2.0):
    rows = []
    for s in seeds:
        rng = random.Random(s * 7919)
        attacks = rng.sample(simulate.ATTACKS, rng.randint(3, len(simulate.ATTACKS)))
        rows.append(score_day(s, attacks, hours))
        quiet = score_day(s + 5000, [], hours)
        quiet["quiet"] = True
        rows.append(quiet)
    truth = sum(r["truth"] for r in rows)
    found = sum(r["found"] for r in rows)
    fa = sum(len(r["false_alarms"]) for r in rows)
    quiet_fa = sum(len(r["false_alarms"]) for r in rows if r.get("quiet"))
    missed = {}
    for r in rows:
        for m in r["missed"]:
            missed[m] = missed.get(m, 0) + 1
    return {"days": len(rows), "attacks": truth, "found": found, "recall": round(found / truth, 3) if truth else None,
            "false_alarms": fa, "false_alarms_on_quiet_days": quiet_fa, "missed_by_type": missed, "rows": rows}


if __name__ == "__main__":
    import sys
    which = sys.argv[1] if len(sys.argv) > 1 else "dev"
    out = run(DEV if which == "dev" else HELD_OUT)
    print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=2))
    for r in out["rows"]:
        if r["missed"] or r["false_alarms"]:
            print(r)
