"""Make labelled practice captures of a small office network.

Every address comes from private ranges (the office) or from ranges reserved for
documentation (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), and all
names end in .example, so nothing here points at a real system. The "program" that
gets downloaded is the two letters MZ followed by filler bytes: it has no code.
"""
import base64
import ipaddress
import random
import struct

from . import capture

GW, GW_MAC = "10.20.0.1", "02:00:00:00:00:01"
RESOLVER, MONITOR, SERVER, FTP_SRV, NAS = "10.20.0.2", "10.20.0.3", "10.20.0.5", "10.20.0.6", "10.20.0.7"
HOSTS = [f"10.20.0.{i}" for i in range(10, 30)]
SITES = [("www.news.example", "198.51.100.10"), ("mail.example", "198.51.100.11"),
         ("docs.example", "198.51.100.12"), ("video.example", "198.51.100.13"),
         ("shop.example", "198.51.100.14"), ("learn.example", "198.51.100.15")]
UPDATER = ("updates.vendor.example", "198.51.100.20")
CDN = ("cdn.example", "198.51.100.30")
NTP = "203.0.113.123"
ATTACKS = ["scan", "brute", "ftp", "dns_tunnel", "beacon", "download", "arp", "exfil", "sweep"]


def _mac(ip):
    return "02:00:" + ":".join(f"{b:02x}" for b in ipaddress.ip_address(ip).packed)


def _macb(m):
    return bytes(int(x, 16) for x in m.split(":"))


def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Net:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.frames = []
        self.ident = 0

    def eth(self, ts, smac, dmac, etype, payload):
        self.frames.append((ts, _macb(dmac) + _macb(smac) + struct.pack("!H", etype) + payload))

    def ip(self, ts, src, dst, proto, payload, smac=None, dmac=None):
        self.ident = (self.ident + 1) & 0xFFFF
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), self.ident, 0x4000, 64, proto, 0,
                          ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
        hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
        smac = smac or (_mac(src) if src.startswith("10.") else GW_MAC)
        dmac = dmac or (_mac(dst) if dst.startswith("10.") else GW_MAC)
        self.eth(ts, smac, dmac, 0x0800, hdr + payload)

    def _l4(self, src, dst, proto, seg):
        pseudo = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + struct.pack("!BBH", 0, proto, len(seg))
        return _csum(pseudo + seg)

    def tcp(self, ts, src, dst, sport, dport, seq, ack, flags, data=b"", **kw):
        seg = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0) + data
        seg = seg[:16] + struct.pack("!H", self._l4(src, dst, 6, seg)) + seg[18:]
        self.ip(ts, src, dst, 6, seg, **kw)

    def udp(self, ts, src, dst, sport, dport, data, **kw):
        seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
        seg = seg[:6] + struct.pack("!H", self._l4(src, dst, 17, seg) or 0xFFFF) + seg[8:]
        self.ip(ts, src, dst, 17, seg, **kw)

    def session(self, ts, c, s, sport, c_data=b"", s_data=b"", refuse=False, rtt=0.02, mss=1400):
        """A whole TCP connection. Returns the time it ended."""
        cport = self.rng.randint(49152, 65000)
        ci, si = self.rng.getrandbits(32), self.rng.getrandbits(32)
        self.tcp(ts, c, s, cport, sport, ci, 0, 0x02)
        if refuse:
            self.tcp(ts + rtt, s, c, sport, cport, 0, ci + 1, 0x14)
            return ts + rtt
        t = ts + rtt
        self.tcp(t, s, c, sport, cport, si, ci + 1, 0x12)
        t += rtt / 2
        self.tcp(t, c, s, cport, sport, ci + 1, si + 1, 0x10)
        cs, ss = ci + 1, si + 1
        for i in range(0, len(c_data), mss):
            t += 0.0005
            chunk = c_data[i:i + mss]
            self.tcp(t, c, s, cport, sport, cs, ss, 0x18, chunk)
            cs += len(chunk)
        t += rtt
        for i in range(0, len(s_data), mss):
            t += 0.0005
            chunk = s_data[i:i + mss]
            self.tcp(t, s, c, sport, cport, ss, cs, 0x18, chunk)
            ss += len(chunk)
        t += rtt
        self.tcp(t, c, s, cport, sport, cs, ss, 0x11)
        self.tcp(t + rtt, s, c, sport, cport, ss, cs + 1, 0x11)
        self.tcp(t + rtt * 1.5, c, s, cport, sport, cs + 1, ss + 1, 0x10)
        return t + rtt * 1.5

    def dns(self, ts, client, name, answer=None, qtype=1):
        tid = self.rng.getrandbits(16)
        q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
        cport = self.rng.randint(49152, 65000)
        self.udp(ts, client, RESOLVER, cport, 53, struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q)
        if qtype == 16:
            txt = b"ok"
            rr = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(txt) + 1) + bytes([len(txt)]) + txt
        elif answer:
            rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.ip_address(answer).packed
        else:
            rr = b""
        self.udp(ts + 0.004, RESOLVER, client, 53, cport,
                 struct.pack("!HHHHHH", tid, 0x8180, 1, 1 if rr else 0, 0, 0) + q + rr)


def client_hello(sni):
    name = sni.encode()
    ext_sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext_sni)) + ext_sni
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def http_get(host, path, extra=""):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n{extra}\r\n".encode()


def http_ok(body, ctype):
    return f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body


def day(seed, attacks=None, hours=2.0, t0=1796000000.0):
    """Return (frames, truth). truth is a list of dicts: technique, src, dst, attack."""
    net = Net(seed)
    rng = net.rng
    end = t0 + hours * 3600
    truth = []
    # --- normal life --------------------------------------------------
    for h in HOSTS:
        for _ in range(rng.randint(12, 25)):
            ts = rng.uniform(t0, end - 60)
            name, ip = rng.choice(SITES)
            net.dns(ts, h, name, ip)
            net.session(ts + 0.01, h, ip, 443, client_hello(name) + rng.randbytes(rng.randint(200, 1500)),
                        rng.randbytes(rng.randint(2000, 40000)))
        for _ in range(rng.randint(1, 3)):                       # plain web downloads of pictures and PDFs
            ts = rng.uniform(t0, end - 60)
            kind = rng.choice([(b"\x89PNG\r\n\x1a\n", "image/png", "/img/banner.png"), (b"%PDF-1.7\n", "application/pdf", "/files/menu.pdf")])
            net.dns(ts, h, CDN[0], CDN[1])
            net.session(ts + 0.01, h, CDN[1], 80, http_get(CDN[0], kind[2]), http_ok(kind[0] + rng.randbytes(rng.randint(3000, 20000)), kind[1]))
        for _ in range(rng.randint(2, 6)):                        # short hashed telemetry names: not tunnelling
            net.dns(rng.uniform(t0, end), h, f"{rng.getrandbits(48):012x}.telemetry.example", "198.51.100.40")
        phase = rng.uniform(0, 600)                               # shared updater, same clock on every machine
        t = t0 + phase
        while t < end:
            net.session(t, h, UPDATER[1], 443, client_hello(UPDATER[0]) + rng.randbytes(300), rng.randbytes(800))
            t += 600 + rng.uniform(-5, 5)
        if rng.random() < 0.3:                                    # some machines ARP for the gateway
            ts = rng.uniform(t0, end)
            net.eth(ts, _mac(h), "ff:ff:ff:ff:ff:ff", 0x0806, _arp(1, _mac(h), h, "00:00:00:00:00:00", GW))
            net.eth(ts + 0.001, GW_MAC, _mac(h), 0x0806, _arp(2, GW_MAC, GW, _mac(h), h))
    t = t0 + rng.uniform(0, 64)                                   # one machine keeps its clock with NTP
    while t < end:
        net.udp(t, HOSTS[0], NTP, 123, 123, bytes(48))
        net.udp(t + 0.03, NTP, HOSTS[0], 123, 123, bytes(48))
        t += 64
    t = t0 + 30                                                   # monitoring pings 10 servers every 5 minutes
    while t < end:
        for i, target in enumerate([GW, RESOLVER, SERVER, FTP_SRV, NAS] + HOSTS[:5]):
            net.ip(t + i * 0.05, MONITOR, target, 1, b"\x08\x00\x00\x00" + bytes(36))
            net.ip(t + i * 0.05 + 0.001, target, MONITOR, 1, b"\x00\x00\x00\x00" + bytes(36))
        t += 300
    for _ in range(3):                                            # an admin's SSH sessions, one typo
        ts = rng.uniform(t0, end - 600)
        net.session(ts, HOSTS[1], SERVER, 22, rng.randbytes(3000), rng.randbytes(9000))
    net.session(rng.uniform(t0, end - 600), HOSTS[2], NAS, 445, rng.randbytes(3_000_000), rng.randbytes(4000))  # backup
    # --- attacks -------------------------------------------------------
    chosen = ATTACKS if attacks is None else attacks
    def when():
        return rng.uniform(t0 + 300, end - 900)
    if "scan" in chosen:
        src, ts = rng.choice(["203.0.113.66", "203.0.113.67"]), when()
        ports = rng.sample(range(1, 10000), 180) + [22, 80, 445]
        for i, port in enumerate(ports):
            net.session(ts + i * 0.08, src, SERVER, port, refuse=port not in (22, 80, 445))
        truth.append({"attack": "scan", "technique": "T1046", "src": src, "dst": SERVER})
    if "brute" in chosen:
        src, ts = "203.0.113.70", when()
        for i in range(rng.randint(30, 60)):
            net.session(ts + i * rng.uniform(1.5, 3.0), src, SERVER, 22, rng.randbytes(900), rng.randbytes(700))
        truth.append({"attack": "brute", "technique": "T1110", "src": src, "dst": SERVER})
    if "ftp" in chosen:
        src = rng.choice(HOSTS)
        user = rng.choice(["alice", "ravi", "mei"])
        net.session(when(), src, FTP_SRV, 21, f"USER {user}\r\nPASS Summer2026!\r\nLIST\r\nQUIT\r\n".encode(),
                    b"220 ready\r\n331 password please\r\n230 signed in\r\n150 listing\r\n221 bye\r\n")
        truth.append({"attack": "ftp", "technique": "T1040", "src": src, "dst": FTP_SRV})
    if "dns_tunnel" in chosen:
        src, ts = rng.choice(HOSTS), when()
        for i in range(rng.randint(40, 90)):
            label = base64.b32encode(rng.randbytes(25)).decode().rstrip("=").lower()
            net.dns(ts + i * rng.uniform(0.5, 4), src, f"{label}.t.exfil-demo.example", qtype=16)
        truth.append({"attack": "dns_tunnel", "technique": "T1071.004", "src": src, "dst": "exfil-demo.example"})
    if "beacon" in chosen:
        src, c2, period = rng.choice(HOSTS), "192.0.2.77", rng.choice([30, 60, 120])
        t = when() - 600
        while t < end:
            net.session(t, src, c2, 443, client_hello("cdn-sync.example") + rng.randbytes(200), rng.randbytes(300))
            t += period * rng.uniform(0.97, 1.03)
        truth.append({"attack": "beacon", "technique": "T1071.001", "src": src, "dst": c2})
    if "download" in chosen:
        src, ts = rng.choice(HOSTS), when()
        body = b"MZ" + bytes(58) + b"\x80\x00\x00\x00" + b"This file has no code. Packet-Trail practice sample." + bytes(4000)
        net.dns(ts, src, "files.example", "198.51.100.88")
        net.session(ts + 0.01, src, "198.51.100.88", 80, http_get("files.example", "/invoice.exe"), http_ok(body, "application/octet-stream"))
        truth.append({"attack": "download", "technique": "T1105", "src": src, "dst": "198.51.100.88"})
    if "arp" in chosen:
        evil, ts = "02:00:00:00:66:66", when()
        for i in range(20):
            victim = rng.choice(HOSTS)
            net.eth(ts + i * 2, evil, _mac(victim), 0x0806, _arp(2, evil, GW, _mac(victim), victim))
        truth.append({"attack": "arp", "technique": "T1557.002", "src": evil, "dst": GW})
    if "exfil" in chosen:
        src = rng.choice(HOSTS)
        net.session(when(), src, "203.0.113.99", 443, client_hello("storage.example") + rng.randbytes(6_000_000), rng.randbytes(20000))
        truth.append({"attack": "exfil", "technique": "T1048", "src": src, "dst": "203.0.113.99"})
    if "sweep" in chosen:
        src, ts = rng.choice(HOSTS), when()
        for i in range(1, 60):
            dst = f"10.20.1.{i}"
            net.ip(ts + i * 0.1, src, dst, 1, b"\x08\x00\x00\x00" + bytes(36))
        truth.append({"attack": "sweep", "technique": "T1018", "src": src, "dst": "10.20.1.0/24"})
    net.frames.sort(key=lambda f: f[0])
    return net.frames, truth


def _arp(op, smac, sip, tmac, tip):
    return (struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + _macb(smac) + ipaddress.ip_address(sip).packed
            + _macb(tmac) + ipaddress.ip_address(tip).packed)


def write_day(path, seed, attacks=None, **kw):
    frames, truth = day(seed, attacks, **kw)
    capture.write_pcap(path, frames)
    return truth
