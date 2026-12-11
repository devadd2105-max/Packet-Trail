"""Command line: python -m packettrail <command> ..."""
import argparse
import json
import sys
import time

from . import __version__, analyse, detect, evaluate, report, simulate


def main(argv=None):
    p = argparse.ArgumentParser(prog="packettrail", description="Reconstruct what happened in a packet capture.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="analyse a .pcap or .pcapng file (gzip is fine)")
    s.add_argument("capture")
    s.add_argument("--format", choices=["text", "md", "json", "html"], default="text")
    s.add_argument("-o", "--output", help="write the report here instead of the screen")
    s.add_argument("--max-packets", type=int)
    m = sub.add_parser("simulate", help="write a labelled practice capture")
    m.add_argument("output")
    m.add_argument("--seed", type=int, default=1)
    m.add_argument("--hours", type=float, default=2.0)
    m.add_argument("--attacks", help="comma list from: " + ",".join(simulate.ATTACKS) + " (default all, 'none' for a quiet day)")
    m.add_argument("--truth", help="write the answer key (JSON) here")
    v = sub.add_parser("evaluate", help="score the rules on practice days")
    v.add_argument("which", choices=["dev", "heldout"])
    args = p.parse_args(argv)

    if args.cmd == "scan":
        t = time.time()
        a = analyse.analyse(args.capture, max_packets=args.max_packets)
        findings = detect.run(a)
        out = {"text": report.text, "md": report.markdown, "json": report.as_json, "html": report.html_report}[args.format](a, findings)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(out)
            print(f"{a.packets:,} packets, {len(findings)} findings in {time.time() - t:.1f}s -> {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(out)
        return 1 if a.error and not a.packets else 0
    if args.cmd == "simulate":
        attacks = None
        if args.attacks:
            attacks = [] if args.attacks == "none" else args.attacks.split(",")
            bad = set(attacks) - set(simulate.ATTACKS)
            if bad:
                p.error("unknown attack: " + ", ".join(sorted(bad)))
        truth = simulate.write_day(args.output, args.seed, attacks, hours=args.hours)
        if args.truth:
            with open(args.truth, "w") as fh:
                json.dump(truth, fh, indent=2)
        print(f"wrote {args.output} with {len(truth)} labelled events", file=sys.stderr)
        return 0
    if args.cmd == "evaluate":
        res = evaluate.run(evaluate.DEV if args.which == "dev" else evaluate.HELD_OUT)
        print(json.dumps({k: v for k, v in res.items() if k != "rows"}, indent=2))
        return 0


if __name__ == "__main__":
    sys.exit(main())
