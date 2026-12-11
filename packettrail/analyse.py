"""Walk a capture once and collect hosts, conversations and application events."""
import hashlib
import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from . import apps, capture, decode
from .decode import ACK, RST, SYN

STREAM_CAP = 4_000_000
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
                  "fc00::/7", "fe80::/10", "::1/128")]
WELL_KNOWN = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
              80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP",
              389: "LDAP", 443: "HTTPS", 445: "SMB", 514: "Syslog", 853: "DNS-over-TLS", 993: "IMAPS",
              1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5900: "VNC", 8080: "HTTP-alt"}


def internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in INTERNAL_NETS if n.version == a.version)


@dataclass
class Conversation:
    proto: str
    client: str
    cport: int
    server: str
    sport: int
    start: float
    end: float
    packets: int = 0
    c_bytes: int = 0          # payload bytes client -> server
    s_bytes: int = 0
    syn: bool = False
    synack: bool = False
    rst: bool = False
    _segs: dict = field(default_factory=lambda: {"c": [], "s": []}, repr=False)
    _isn: dict = field(default_factory=dict, repr=False)

    @property
    def service(self):
        return WELL_KNOWN.get(self.sport, f"{self.proto}/{self.sport}")

    @property
    def answered(self):
        return self.synack or self.s_bytes > 0

    def stream(self, side):
        """Reassembled payload for one direction ('c' or 's'), stopping at the first gap."""
        segs = self._segs[side]
        if not segs:
            return b""
        base = self._isn.get(side)
        if base is None:
            base = min(segs, key=lambda s: s[0])[0]
        parts = []
        for seq, data in segs:
            rel = (seq - base) & 0xFFFFFFFF
            if rel >= 0x80000000:
                continue
            parts.append((rel, data))
        parts.sort(key=lambda x: x[0])
        out = bytearray()
        for rel, data in parts:
            have = len(out)
            if rel > have:
                break                 # missing data: stop rather than guess
            if rel + len(data) <= have:
                continue              # retransmission
            out += data[have - rel:]
            if len(out) >= STREAM_CAP:
                break
        return bytes(out[:STREAM_CAP])


@dataclass
class Analysis:
    path: str
    packets: int = 0
    first: float = 0.0
    last: float = 0.0
    bytes: int = 0
    error: str = ""
    linktypes: Counter = field(default_factory=Counter)
    undecoded: int = 0
    hosts: dict = field(default_factory=dict)
    protocols: Counter = field(default_factory=Counter)
    conversations: list = field(default_factory=list)
    dns: list = field(default_factory=list)
    arp: list = field(default_factory=list)
    icmp: list = field(default_factory=list)
    tls: list = field(default_factory=list)
    http: list = field(default_factory=list)
    ftp: list = field(default_factory=list)


def _host(a, ip, ts):
    h = a.hosts.get(ip)
    if h is None:
        h = a.hosts[ip] = {"macs": set(), "sent_packets": 0, "sent_bytes": 0, "recv_bytes": 0,
                           "first": ts, "last": ts, "internal": internal(ip), "names": set()}
    h["first"] = min(h["first"], ts)
    h["last"] = max(h["last"], ts)
    return h


def analyse(path, max_packets=None):
    a = Analysis(path)
    convs = {}
    seg_bytes = 0
    try:
        for frame in capture.read(path):
            if max_packets and a.packets >= max_packets:
                break
            p = decode.decode(frame)
            a.packets += 1
            a.bytes += p.length
            a.linktypes[frame.linktype] += 1
            if a.packets == 1 or p.ts < a.first:
                a.first = p.ts
            a.last = max(a.last, p.ts)
            if p.arp:
                a.protocols["ARP"] += 1
                a.arp.append({"ts": p.ts, **p.arp, "eth_src": p.src_mac})
                continue
            if not p.ip_version:
                a.undecoded += 1
                continue
            hs = _host(a, p.src, p.ts)
            hd = _host(a, p.dst, p.ts)
            if p.src_mac:
                hs["macs"].add(p.src_mac)
            hs["sent_packets"] += 1
            hs["sent_bytes"] += p.length
            hd["recv_bytes"] += p.length
            if p.proto in (1, 58):
                a.protocols["ICMP"] += 1
                a.icmp.append({"ts": p.ts, "src": p.src, "dst": p.dst, "type": p.icmp_type, "version": p.ip_version})
                continue
            if p.proto not in (6, 17) or p.fragment and not p.sport:
                a.protocols[f"IP proto {p.proto}"] += 1
                continue
            proto = "TCP" if p.proto == 6 else "UDP"
            key = (proto,) + tuple(sorted([(p.src, p.sport), (p.dst, p.dport)]))
            c = convs.get(key)
            if c is None:
                if proto == "TCP" and p.flags & SYN and not p.flags & ACK:
                    cl, cp, sv, sp = p.src, p.sport, p.dst, p.dport
                elif proto == "TCP" and p.flags & SYN and p.flags & ACK:
                    cl, cp, sv, sp = p.dst, p.dport, p.src, p.sport
                elif p.sport in WELL_KNOWN and p.dport not in WELL_KNOWN or (p.sport < p.dport and p.sport < 1024):
                    cl, cp, sv, sp = p.dst, p.dport, p.src, p.sport
                else:
                    cl, cp, sv, sp = p.src, p.sport, p.dst, p.dport
                c = convs[key] = Conversation(proto, cl, cp, sv, sp, p.ts, p.ts)
                a.conversations.append(c)
            side = "c" if (p.src, p.sport) == (c.client, c.cport) else "s"
            c.packets += 1
            c.start = min(c.start, p.ts)
            c.end = max(c.end, p.ts)
            if side == "c":
                c.c_bytes += len(p.payload)
            else:
                c.s_bytes += len(p.payload)
            if proto == "TCP":
                if p.flags & SYN:
                    c._isn[side] = (p.seq + 1) & 0xFFFFFFFF
                    if p.flags & ACK:
                        c.synack = True
                    else:
                        c.syn = True
                if p.flags & RST:
                    c.rst = True
                if p.payload and seg_bytes < 64_000_000:
                    c._segs[side].append((p.seq, p.payload))
                    seg_bytes += len(p.payload)
            elif p.payload and (p.sport in (53, 5353) or p.dport in (53, 5353)):
                msg = apps.parse_dns(p.payload)
                if msg and msg["questions"]:
                    a.protocols["DNS"] += 1
                    q, t = msg["questions"][0]
                    a.dns.append({"ts": p.ts, "client": p.dst if msg["response"] else p.src,
                                  "server": p.src if msg["response"] else p.dst, "query": q, "type": t,
                                  "response": msg["response"], "rcode": msg["rcode"], "answers": msg["answers"]})
                    if msg["response"]:
                        for _n, rt, val in msg["answers"]:
                            if rt in ("A", "AAAA") and val in a.hosts:
                                a.hosts[val]["names"].add(q)
                    continue
            a.protocols[proto] += 1
    except capture.CaptureError as e:
        a.error = str(e)
    _streams(a)
    return a


def _streams(a):
    for c in a.conversations:
        if c.proto != "TCP":
            continue
        cs = c.stream("c")
        if not cs:
            continue
        sni = apps.tls_sni(cs)
        if sni:
            a.tls.append({"ts": c.start, "client": c.client, "server": c.server, "port": c.sport, "sni": sni})
            if c.server in a.hosts:
                a.hosts[c.server]["names"].add(sni)
            continue
        if cs.startswith(apps.METHODS):
            reqs = apps.http_requests(cs)
            resps = apps.http_responses(c.stream("s"))
            for i, rq in enumerate(reqs):
                ev = {"ts": c.start, "client": c.client, "server": c.server, "port": c.sport, **rq}
                if i < len(resps):
                    rs = resps[i]
                    body = rs.pop("body")
                    ev.update({"status": rs["status"], "content_type": rs["content_type"],
                               "length": rs["length"], "complete": rs["complete"]})
                    if body and not rs["encoding"]:
                        ev["sha256"] = hashlib.sha256(body).hexdigest()
                        ev["magic"] = ("Windows program (MZ)" if body[:2] == b"MZ" else
                                       "Linux program (ELF)" if body[:4] == b"\x7fELF" else
                                       "ZIP archive" if body[:4] == b"PK\x03\x04" else
                                       "PDF" if body[:5] == b"%PDF-" else "")
                a.http.append(ev)
            if rq_host := next((r["host"] for r in reqs if r.get("host")), ""):
                if c.server in a.hosts:
                    a.hosts[c.server]["names"].add(rq_host.split(":")[0].lower())
            continue
        if c.sport == 53:              # DNS over TCP: two-byte length before each message
            pos = 0
            while pos + 2 <= len(cs):
                ln = int.from_bytes(cs[pos:pos + 2], "big")
                msg = apps.parse_dns(cs[pos + 2:pos + 2 + ln])
                if msg and msg["questions"]:
                    q, t = msg["questions"][0]
                    a.dns.append({"ts": c.start, "client": c.client, "server": c.server, "query": q, "type": t,
                                  "response": False, "rcode": 0, "answers": []})
                    a.protocols["DNS"] += 1
                pos += 2 + ln
            continue
        if c.sport == 21:
            a.ftp.append({"ts": c.start, "client": c.client, "server": c.server,
                          "commands": apps.ftp_commands(cs), "replies": apps.ftp_replies(c.stream("s"))})
