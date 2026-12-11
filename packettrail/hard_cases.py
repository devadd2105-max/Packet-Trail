"""Attacks written to slip under the rules, and harmless traffic that looks odd.

These exist to show where Packet-Trail stops working. Each case is a short
capture with only that one thing in it.
"""
import base64
import os
import random
import tempfile

from . import analyse, capture, detect, simulate as S

T0 = 1796000000.0


def _run(build):
    net = S.Net(42)
    build(net, net.rng)
    net.frames.sort(key=lambda f: f[0])
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "c.pcap")
        capture.write_pcap(p, net.frames)
        return {f.technique for f in detect.run(analyse.analyse(p))}


def slow_scan(net, rng):             # one port every 10 seconds
    for i, port in enumerate(rng.sample(range(1, 10000), 200)):
        net.session(T0 + i * 10, "203.0.113.66", S.SERVER, port, refuse=True)


def jittered_beacon(net, rng):       # every 60 s plus or minus 40%
    t = T0
    while t < T0 + 3600:
        net.session(t, S.HOSTS[0], "192.0.2.77", 443, S.client_hello("cdn-sync.example"), rng.randbytes(300))
        t += 60 * rng.uniform(0.6, 1.4)


def short_label_tunnel(net, rng):    # 10-character labels
    for i in range(80):
        net.dns(T0 + i * 3, S.HOSTS[0], base64.b32encode(rng.randbytes(6)).decode()[:10].lower() + ".t.exfil-demo.example", qtype=16)


def small_exfil(net, rng):           # 4 MB, under the 5 MB line
    net.session(T0, S.HOSTS[0], "203.0.113.99", 443, S.client_hello("storage.example") + rng.randbytes(4_000_000), rng.randbytes(2000))


def https_download(net, rng):        # a program over HTTPS cannot be seen
    net.session(T0, S.HOSTS[0], "198.51.100.88", 443, S.client_hello("files.example"), b"\x17\x03\x03" + rng.randbytes(9000))


def slow_brute(net, rng):            # one SSH try a minute
    for i in range(60):
        net.session(T0 + i * 60, "203.0.113.70", S.SERVER, 22, rng.randbytes(900), rng.randbytes(700))


def vpn_keepalive(net, rng):         # harmless: a VPN client checking in every 25 s
    t = T0
    while t < T0 + 1800:
        net.session(t, S.HOSTS[0], "203.0.113.200", 443, S.client_hello("vpn.example"), rng.randbytes(120))
        t += 25 * rng.uniform(0.98, 1.02)


def cloud_backup(net, rng):          # harmless: a nightly 8 MB backup to a cloud drive
    net.session(T0, S.HOSTS[0], "198.51.100.60", 443, S.client_hello("backup.example") + rng.randbytes(8_000_000), rng.randbytes(5000))


def it_inventory(net, rng):          # harmless: IT's asset tool pinging the office range
    for i in range(1, 60):
        net.ip(T0 + i * 0.1, S.MONITOR, f"10.20.0.{i}", 1, b"\x08\x00\x00\x00" + bytes(36))


EVASIONS = [("Slow port scan, 1 port per 10 s", "T1046", slow_scan),
            ("Beacon with 40% jitter", "T1071.001", jittered_beacon),
            ("DNS tunnel with 10-letter labels", "T1071.004", short_label_tunnel),
            ("4 MB upload", "T1048", small_exfil),
            ("Program downloaded over HTTPS", "T1105", https_download),
            ("SSH guessing, 1 try a minute", "T1110", slow_brute)]
HARMLESS = [("VPN client checking in every 25 s", vpn_keepalive),
            ("Nightly 8 MB cloud backup", cloud_backup),
            ("IT inventory ping of 59 office machines", it_inventory)]


def run():
    rows = []
    for name, tech, build in EVASIONS:
        rows.append(("evasion", name, "caught" if tech in _run(build) else "missed"))
    for name, build in HARMLESS:
        got = _run(build)
        rows.append(("harmless", name, "flagged " + ",".join(sorted(got)) if got else "quiet"))
    return rows


if __name__ == "__main__":
    for r in run():
        print(" | ".join(r))
