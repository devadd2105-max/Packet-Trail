"""Detection rules. Each returns Findings mapped to MITRE ATT&CK."""
import math
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .analyse import internal

TECH = {
    "T1046": "Network Service Discovery",
    "T1018": "Remote System Discovery",
    "T1110": "Brute Force",
    "T1040": "Network Sniffing (credentials exposed)",
    "T1071.004": "Application Layer Protocol: DNS (tunnelling)",
    "T1071.001": "Application Layer Protocol: Web Protocols (beaconing)",
    "T1105": "Ingress Tool Transfer",
    "T1557.002": "Adversary-in-the-Middle: ARP Cache Poisoning",
    "T1048": "Exfiltration Over Alternative Protocol",
}
NEXT = {
    "T1046": "Check what the scanning address did next: any connection that was answered may be a follow-up.",
    "T1018": "Find out what owns the sweeping address and whether this is an approved inventory tool.",
    "T1110": "Check the server's own sign-in log for a success from this address; block it if not expected.",
    "T1040": "Move this service to an encrypted version (SFTP, HTTPS) and change the exposed password.",
    "T1071.004": "Look at the domain's registration and block it at the resolver if nobody owns it.",
    "T1071.001": "Find the process on the client that makes these connections.",
    "T1105": "Check the file's hash against threat intelligence and find where it was saved.",
    "T1557.002": "Compare the MAC addresses with the switch's table and the real gateway's MAC.",
    "T1048": "Find out what was sent and whether the destination is a known business service.",
}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    technique: str
    severity: str
    first: float
    last: float
    src: str
    dst: str
    summary: str
    evidence: list = field(default_factory=list)

    @property
    def name(self):
        return TECH[self.technique]

    @property
    def next_step(self):
        return NEXT[self.technique]


def _windows(times, width):
    """Largest number of events inside any window of `width` seconds, and its start."""
    times = sorted(times)
    best, best_start, j = 0, times[0] if times else 0, 0
    for i, t in enumerate(times):
        while t - times[j] > width:
            j += 1
        if i - j + 1 > best:
            best, best_start = i - j + 1, times[j]
    return best, best_start


def port_scan(a, min_ports=15, window=60):
    out = []
    by_pair = defaultdict(list)
    for c in a.conversations:
        if c.proto == "TCP" and c.syn:
            by_pair[(c.client, c.server)].append(c)
    for (src, dst), cs in by_pair.items():
        ports = {c.sport for c in cs}
        if len(ports) < min_ports:
            continue
        first_by_port = {}
        for c in sorted(cs, key=lambda c: c.start):
            first_by_port.setdefault(c.sport, c)
        n, start = _windows([c.start for c in first_by_port.values()], window)
        if n < min_ports:
            continue
        opened = sorted(p for p, c in first_by_port.items() if c.synack)
        refused = sum(1 for c in first_by_port.values() if not c.synack)
        if refused / len(first_by_port) < 0.5:
            continue
        out.append(Finding("T1046", "medium", min(c.start for c in cs), max(c.end for c in cs), src, dst,
                           f"{src} tried {len(ports)} ports on {dst}; {len(opened)} answered",
                           [f"open ports seen: {', '.join(map(str, opened[:15])) or 'none'}",
                            f"up to {n} new ports within {window} seconds"]))
    # the same port on many hosts
    by_port = defaultdict(list)
    for c in a.conversations:
        if c.proto == "TCP" and c.syn:
            by_port[(c.client, c.sport)].append(c)
    for (src, port), cs in by_port.items():
        dsts = {c.server for c in cs}
        if len(dsts) < min_ports:
            continue
        n, _ = _windows([min(x.start for x in cs if x.server == d) for d in dsts], window)
        unanswered = sum(1 for d in dsts if not any(x.synack for x in cs if x.server == d))
        if n >= min_ports and unanswered / len(dsts) >= 0.5:
            out.append(Finding("T1046", "medium", min(c.start for c in cs), max(c.end for c in cs), src,
                               f"{len(dsts)} hosts", f"{src} tried port {port} on {len(dsts)} different hosts",
                               [f"{len(dsts) - unanswered} of them answered"]))
    return out


def ping_sweep(a, min_hosts=15, window=60):
    out = []
    reqs = defaultdict(dict)
    for e in a.icmp:
        if (e["version"] == 4 and e["type"] == 8) or (e["version"] == 6 and e["type"] == 128):
            reqs[e["src"]].setdefault(e["dst"], e["ts"])
    for src, d in reqs.items():
        if len(d) >= min_hosts:
            n, _ = _windows(list(d.values()), window)
            if n >= min_hosts:
                out.append(Finding("T1018", "low", min(d.values()), max(d.values()), src, f"{len(d)} hosts",
                                   f"{src} pinged {len(d)} different addresses", [f"up to {n} within {window} seconds"]))
    return out


AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
              445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC"}


def brute_force(a, min_conns=10, window=120):
    out = []
    groups = defaultdict(list)
    for c in a.conversations:
        if c.proto == "TCP" and c.sport in AUTH_PORTS and (c.syn or c.synack) and c.answered:
            groups[(c.client, c.server, c.sport)].append(c.start)
    for (src, dst, port), times in groups.items():
        n, _ = _windows(times, window)
        if n >= min_conns:
            out.append(Finding("T1110", "high", min(times), max(times), src, dst,
                               f"{src} opened {len(times)} {AUTH_PORTS[port]} sessions to {dst}",
                               [f"up to {n} within {window} seconds"]))
    for f in a.ftp:
        fails = f["replies"].count(530)
        if fails >= 5:
            out.append(Finding("T1110", "high", f["ts"], f["ts"], f["client"], f["server"],
                               f"{fails} failed FTP sign-ins from {f['client']} to {f['server']}", []))
    return out


def cleartext_credentials(a):
    out, seen = [], set()
    for h in a.http:
        ba = h.get("basic_auth")
        if ba and (h["client"], h["server"], ba["user"]) not in seen:
            seen.add((h["client"], h["server"], ba["user"]))
            out.append(Finding("T1040", "medium", h["ts"], h["ts"], h["client"], h["server"],
                               f"HTTP Basic sign-in for user '{ba['user']}' sent unencrypted to {h['host'] or h['server']}",
                               [f"password of {ba['password_length']} characters visible to anyone on the path"]))
    for f in a.ftp:
        user = next((c["argument"] for c in f["commands"] if c["command"] == "USER"), None)
        pw = next((c for c in f["commands"] if c["command"] == "PASS"), None)
        if user and pw and user.lower() not in ("anonymous", "ftp") and (f["client"], f["server"], user) not in seen:
            seen.add((f["client"], f["server"], user))
            out.append(Finding("T1040", "medium", f["ts"], f["ts"], f["client"], f["server"],
                               f"FTP sign-in for user '{user}' sent unencrypted to {f['server']}",
                               [f"password of {pw['password_length']} characters visible to anyone on the path"]))
    for c in a.conversations:
        if c.proto == "TCP" and c.sport == 23 and c.c_bytes > 0 and (c.client, c.server, "telnet") not in seen:
            seen.add((c.client, c.server, "telnet"))
            out.append(Finding("T1040", "medium", c.start, c.end, c.client, c.server,
                               f"Telnet session from {c.client} to {c.server}: everything typed is unencrypted", []))
    return out


TWO_LEVEL = {"co.uk", "com.sg", "edu.sg", "gov.sg", "com.au", "co.jp", "com.cn", "co.in", "org.uk", "ac.uk"}


def base_domain(name):
    parts = name.rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def dns_tunnel(a, min_unique=20, min_len=20, min_entropy=3.5):
    out = []
    groups = defaultdict(lambda: {"names": set(), "times": [], "types": Counter()})
    for e in a.dns:
        if e["response"] or e["query"].endswith((".arpa", ".local")):
            continue
        dom = base_domain(e["query"])
        sub = e["query"][: -len(dom)].rstrip(".")
        if not sub:
            continue
        g = groups[(e["client"], dom)]
        g["names"].add(sub)
        g["times"].append(e["ts"])
        g["types"][e["type"]] += 1
    for (client, dom), g in groups.items():
        if len(g["names"]) < min_unique:
            continue
        lens = [len(n.replace(".", "")) for n in g["names"]]
        ents = [entropy(n.replace(".", "")) for n in g["names"]]
        mlen, ment = statistics.mean(lens), statistics.mean(ents)
        txt = g["types"]["TXT"] + g["types"]["NULL"]
        if (mlen >= min_len and ment >= min_entropy) or (txt >= min_unique and mlen >= 12):
            out.append(Finding("T1071.004", "high", min(g["times"]), max(g["times"]), client, dom,
                               f"{client} asked for {len(g['names'])} different random-looking names under {dom}",
                               [f"average name length {mlen:.0f} characters, randomness {ment:.2f} bits per character",
                                f"query types: {', '.join(f'{k} {v}' for k, v in g['types'].most_common(3))}",
                                f"example: {sorted(g['names'])[0][:60]}.{dom}"]))
    return out


def beacons(a, min_events=6, max_cv=0.15, min_interval=10):
    out = []
    starts = defaultdict(list)
    for c in a.conversations:
        if c.sport in (53, 123, 5353, 67, 68, 137, 1900) or internal(c.server):
            continue
        starts[(c.client, c.server, c.sport)].append(c.start)
    period_clients = defaultdict(set)
    cand = []
    for (cl, sv, port), times in starts.items():
        if len(times) < min_events:
            continue
        times.sort()
        gaps = [b - a_ for a_, b in zip(times, times[1:])]
        med = statistics.median(gaps)
        if med < min_interval:
            continue
        cv = statistics.pstdev(gaps) / statistics.mean(gaps)
        if cv <= max_cv:
            cand.append((cl, sv, port, times, med, cv))
            period_clients[(sv, port)].add(cl)
    for cl, sv, port, times, med, cv in cand:
        sharing = len(period_clients[(sv, port)])
        if sharing >= 3:
            continue          # many machines on the same clock: an updater, not a backdoor
        names = ", ".join(sorted(a.hosts.get(sv, {}).get("names", set()))[:2])
        out.append(Finding("T1071.001", "high", times[0], times[-1], cl, sv,
                           f"{cl} contacted {sv}{f' ({names})' if names else ''} on port {port} every {med:.0f} seconds",
                           [f"{len(times)} connections, timing varies by {cv * 100:.0f}%",
                            "no other machine in the capture talks to this address on this schedule"]))
    return out


def downloads(a):
    out = []
    for h in a.http:
        if h.get("magic") in ("Windows program (MZ)", "Linux program (ELF)"):
            out.append(Finding("T1105", "high", h["ts"], h["ts"], h["client"], h["server"],
                               f"{h['client']} downloaded a {h['magic']} from http://{h['host'] or h['server']}{h['path'][:80]}",
                               [f"SHA-256 {h['sha256']}", f"{h['length']} bytes, labelled '{h.get('content_type', '')}'"]))
    return out


def arp_spoof(a):
    out = []
    claims = defaultdict(lambda: defaultdict(list))
    for e in a.arp:
        if e["op"] == 2 or e["sender_ip"] == e["target_ip"]:
            if e["sender_ip"] != "0.0.0.0":
                claims[e["sender_ip"]][e["sender_mac"]].append(e["ts"])
    for ip, macs in claims.items():
        if len(macs) >= 2:
            order = sorted(macs, key=lambda m: min(macs[m]))
            newest = order[-1]
            out.append(Finding("T1557.002", "high", min(min(t) for t in macs.values()),
                               max(max(t) for t in macs.values()), newest, ip,
                               f"{len(macs)} different machines claimed {ip}; the latest is {newest}",
                               [f"{m}: {len(macs[m])} ARP claims" for m in order]))
    return out


def exfil(a, min_bytes=5_000_000, ratio=5):
    out = []
    for c in a.conversations:
        if internal(c.client) and not internal(c.server) and c.c_bytes >= min_bytes and c.c_bytes >= ratio * max(1, c.s_bytes):
            out.append(Finding("T1048", "medium", c.start, c.end, c.client, c.server,
                               f"{c.client} sent {c.c_bytes / 1e6:.1f} MB to {c.server} on port {c.sport}",
                               [f"received {c.s_bytes / 1e3:.0f} KB back over {c.end - c.start:.0f} seconds"]))
    return out


RULES = [port_scan, ping_sweep, brute_force, cleartext_credentials, dns_tunnel, beacons, downloads, arp_spoof, exfil]


def run(a):
    out = []
    for rule in RULES:
        out.extend(rule(a))
    out.sort(key=lambda f: (f.first, SEV_ORDER[f.severity]))
    return out
