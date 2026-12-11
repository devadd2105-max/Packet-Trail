"""Turn an Analysis and its Findings into a story a person can read."""
import html
import json
from collections import Counter
from datetime import datetime, timezone

SEV_MARK = {"high": "!!", "medium": "! ", "low": ". "}


def when(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def clock(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S")


def mb(n):
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} MB"
    if n >= 1000:
        return f"{n / 1000:.1f} KB"
    return f"{n} B"


def summary(a, findings):
    dur = max(a.last - a.first, 0)
    internal = sum(1 for h in a.hosts.values() if h["internal"])
    talkers = sorted(a.hosts.items(), key=lambda kv: -(kv[1]["sent_bytes"] + kv[1]["recv_bytes"]))[:8]
    names = Counter(d["query"].lower() for d in a.dns if not d["response"])
    sni = Counter(t["sni"] for t in a.tls if t.get("sni"))
    services = Counter(c.service for c in a.conversations if c.proto == "TCP" and c.answered)
    return {
        "file": a.path, "error": a.error, "packets": a.packets, "bytes": a.bytes,
        "start": when(a.first) if a.packets else None, "end": when(a.last) if a.packets else None,
        "duration_seconds": round(dur, 3), "hosts": len(a.hosts), "internal_hosts": internal,
        "external_hosts": len(a.hosts) - internal, "undecoded_packets": a.undecoded,
        "protocols": dict(a.protocols.most_common()),
        "conversations": len(a.conversations),
        "top_talkers": [{"host": ip, "internal": h["internal"], "sent": h["sent_bytes"], "received": h["recv_bytes"]} for ip, h in talkers],
        "top_dns_names": names.most_common(10), "top_tls_names": sni.most_common(10),
        "tcp_services": services.most_common(10),
        "http_files": [{k: r.get(k) for k in ("ts", "client", "host", "path", "status", "content_type", "length", "sha256", "magic")}
                       for r in a.http if r.get("sha256")][:50],
        "findings": [finding_dict(f) for f in findings],
    }


def finding_dict(f):
    return {"technique": f.technique, "name": f.name, "severity": f.severity, "first": when(f.first), "last": when(f.last),
            "src": f.src, "dst": f.dst, "summary": f.summary, "next_step": f.next_step, "evidence": f.evidence[:10]}


def story(a, findings):
    """A plain-language account of what happened, in time order."""
    if not a.packets:
        return ["The capture holds no packets that could be read."]
    lines = [f"The recording runs from {when(a.first)} for {round(a.last - a.first)} seconds and holds "
             f"{a.packets:,} packets between {len(a.hosts)} addresses."]
    if not findings:
        lines.append("None of the nine rules fired. That means nothing matched them, not that the traffic is safe.")
        return lines
    by_src = {}
    for f in findings:
        by_src.setdefault(f.src, []).append(f)
    lines.append(f"{len(findings)} findings from {len(by_src)} source(s). In time order:")
    for f in findings:
        lines.append(f"{clock(f.first)}  [{f.technique}] {f.summary}")
    chains = [src for src, fs in by_src.items() if len({x.technique for x in fs}) > 1]
    for src in chains:
        steps = " then ".join(dict.fromkeys(x.name.split(":")[0] for x in by_src[src]))
        lines.append(f"{src} appears in more than one finding ({steps}), so look at it first.")
    return lines


def text(a, findings):
    s = summary(a, findings)
    out = [f"Packet-Trail report for {a.path}", ""]
    if a.error:
        out += [f"Stopped early: {a.error}", ""]
    out += story(a, findings) + [""]
    out.append(f"Protocols: " + ", ".join(f"{k} {v}" for k, v in s["protocols"].items()))
    out.append("Busiest hosts: " + ", ".join(f"{t['host']} ({mb(t['sent'] + t['received'])})" for t in s["top_talkers"][:5]))
    if s["top_dns_names"]:
        out.append("Most asked-for names: " + ", ".join(f"{n} x{c}" for n, c in s["top_dns_names"][:5]))
    for f in findings:
        out += ["", f"{SEV_MARK[f.severity]} {f.technique} {f.name}", f"   {f.summary}", f"   Next: {f.next_step}"]
        for e in f.evidence[:5]:
            out.append(f"   - {e}")
    return "\n".join(out) + "\n"


def markdown(a, findings):
    s = summary(a, findings)
    out = [f"# Packet-Trail report", "", f"File: `{a.path}`", ""]
    out += ["## What happened", ""] + [f"- {l}" for l in story(a, findings)] + [""]
    if findings:
        out += ["## Findings", "", "| Time | Technique | Severity | What | Next step |", "|---|---|---|---|---|"]
        for f in findings:
            out.append(f"| {clock(f.first)} | {f.technique} {f.name} | {f.severity} | {f.summary} | {f.next_step} |")
        out.append("")
    out += ["## Traffic", "", "| Protocol | Packets |", "|---|---|"] + [f"| {k} | {v} |" for k, v in s["protocols"].items()]
    return "\n".join(out) + "\n"


def as_json(a, findings):
    return json.dumps(summary(a, findings), indent=2, default=str)


CSS = """:root{--bg:#060b1f;--bg2:#0b1330;--line:#27387a;--blue2:#8aa0ff;--y:#fdc500;--tx:#e8edff;--mu:#b6c2ef;--red:#ff6b6b}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.55 Manrope,system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:28px 20px}
.term{background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:0 0 22px}
h1{font:700 26px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--y);margin:0 0 6px}
h2{font:600 17px ui-monospace,Menlo,monospace;color:var(--blue2);margin:26px 0 10px}h2:before{content:"$ ";color:var(--y)}
.mu{color:var(--mu)}code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.stat{background:var(--bg2);border:1px solid var(--line);border-radius:8px;padding:12px}.stat b{display:block;font-size:22px;color:var(--y)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{color:var(--mu);font-weight:600}.sev-high{color:var(--red);font-weight:700}.sev-medium{color:var(--y)}.sev-low{color:var(--mu)}
ol.story{padding-left:20px}ol.story li{margin:4px 0}"""


def html_report(a, findings):
    s = summary(a, findings)
    e = html.escape
    rows = "".join(
        f"<tr><td class='mono'>{e(clock(f.first))}</td><td><span class='sev-{f.severity}'>{e(f.severity)}</span></td>"
        f"<td><b>{e(f.technique)}</b><br><span class='mu'>{e(f.name)}</span></td><td>{e(f.summary)}<br><span class='mu'>Next: {e(f.next_step)}</span></td></tr>"
        for f in findings)
    protos = "".join(f"<tr><td>{e(k)}</td><td>{v:,}</td></tr>" for k, v in s["protocols"].items())
    talk = "".join(f"<tr><td class='mono'>{e(t['host'])}</td><td>{'inside' if t['internal'] else 'outside'}</td><td>{mb(t['sent'])}</td><td>{mb(t['received'])}</td></tr>"
                   for t in s["top_talkers"])
    story_html = "".join(f"<li>{e(l)}</li>" for l in story(a, findings))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Packet-Trail report</title><style>{CSS}</style></head><body><main>
<div class="term"><h1>packet-trail report</h1><div class="mu mono">{e(a.path)}</div></div>
<div class="stats"><div class="stat"><b>{a.packets:,}</b>packets</div><div class="stat"><b>{len(a.hosts)}</b>addresses</div>
<div class="stat"><b>{len(a.conversations):,}</b>conversations</div><div class="stat"><b>{len(findings)}</b>findings</div></div>
<h2>what happened</h2><ol class="story">{story_html}</ol>
<h2>findings</h2>{'<table><tr><th>Time (UTC)</th><th>Severity</th><th>Technique</th><th>What and next step</th></tr>' + rows + '</table>' if findings else '<p class="mu">No rule fired.</p>'}
<h2>busiest hosts</h2><table><tr><th>Address</th><th>Where</th><th>Sent</th><th>Received</th></tr>{talk}</table>
<h2>protocols</h2><table><tr><th>Protocol</th><th>Packets</th></tr>{protos}</table>
<p class="mu">Made by Packet-Trail. Findings are leads to check, not proof.</p></main></body></html>"""
