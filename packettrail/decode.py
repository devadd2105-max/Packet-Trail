"""Turn a captured frame into a Packet: link, network and transport layers.

Anything we cannot decode is kept as far as it got (for example an Ethernet frame
with an unknown EtherType), never raised as an error.
"""
import ipaddress
import struct
from dataclasses import dataclass, field

from . import capture

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


@dataclass
class Packet:
    index: int
    ts: float
    length: int
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: int = 0
    ip_version: int = 0
    src: str = ""
    dst: str = ""
    proto: int = 0             # 6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6
    ttl: int = 0
    sport: int = 0
    dport: int = 0
    flags: int = 0             # TCP flags
    seq: int = 0
    ack: int = 0
    icmp_type: int = -1
    payload: bytes = b""
    arp: dict = field(default_factory=dict)
    fragment: bool = False

    @property
    def transport(self):
        return {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(self.proto, "")


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def decode(frame):
    p = Packet(frame.index, frame.ts, frame.orig_len)
    d = frame.data
    lt = frame.linktype
    try:
        if lt == capture.ETHERNET:
            if len(d) < 14:
                return p
            p.dst_mac, p.src_mac = mac(d[0:6]), mac(d[6:12])
            et = struct.unpack("!H", d[12:14])[0]
            off = 14
            while et in (0x8100, 0x88A8, 0x9100) and len(d) >= off + 4:   # VLAN tags
                et = struct.unpack("!H", d[off + 2:off + 4])[0]
                off += 4
            p.ethertype = et
            _network(p, et, d[off:])
        elif lt in (capture.RAW, capture.RAW4, capture.RAW6):
            if d:
                v = d[0] >> 4
                p.ethertype = 0x0800 if v == 4 else 0x86DD if v == 6 else 0
                _network(p, p.ethertype, d)
        elif lt in (capture.NULL, capture.LOOP):
            if len(d) >= 4:
                fam = struct.unpack("<I", d[:4])[0]
                if fam > 0xFFFF:
                    fam = struct.unpack(">I", d[:4])[0]
                et = 0x0800 if fam == 2 else 0x86DD if fam in (10, 24, 28, 30) else 0
                p.ethertype = et
                _network(p, et, d[4:])
        elif lt == capture.LINUX_SLL:
            if len(d) >= 16:
                et = struct.unpack("!H", d[14:16])[0]
                p.ethertype = et
                _network(p, et, d[16:])
        elif lt == capture.LINUX_SLL2:
            if len(d) >= 20:
                et = struct.unpack("!H", d[0:2])[0]
                p.ethertype = et
                _network(p, et, d[20:])
    except (struct.error, ValueError, IndexError):
        pass
    return p


def _network(p, et, d):
    if et == 0x0800:
        _ipv4(p, d)
    elif et == 0x86DD:
        _ipv6(p, d)
    elif et == 0x0806:
        _arp(p, d)


def _ipv4(p, d):
    if len(d) < 20 or d[0] >> 4 != 4:
        return
    ihl = (d[0] & 0x0F) * 4
    if ihl < 20 or len(d) < ihl:
        return
    total = struct.unpack("!H", d[2:4])[0]
    frag = struct.unpack("!H", d[6:8])[0]
    p.ip_version = 4
    p.ttl = d[8]
    p.proto = d[9]
    p.src = str(ipaddress.IPv4Address(d[12:16]))
    p.dst = str(ipaddress.IPv4Address(d[16:20]))
    end = min(len(d), total) if total >= ihl else len(d)
    if frag & 0x1FFF:          # a later fragment: no transport header here
        p.fragment = True
        return
    p.fragment = bool(frag & 0x2000)
    _transport(p, d[ihl:end])


def _ipv6(p, d):
    if len(d) < 40 or d[0] >> 4 != 6:
        return
    plen = struct.unpack("!H", d[4:6])[0]
    nxt = d[6]
    p.ip_version = 6
    p.ttl = d[7]
    p.src = str(ipaddress.IPv6Address(d[8:24]))
    p.dst = str(ipaddress.IPv6Address(d[24:40]))
    body = d[40:40 + plen] if plen else d[40:]
    hops = 0
    while nxt in (0, 43, 60, 51, 44) and len(body) >= 8 and hops < 8:   # extension headers
        hops += 1
        if nxt == 44:              # fragment header
            off = struct.unpack("!H", body[2:4])[0] >> 3
            p.fragment = True
            if off:
                p.proto = body[0]
                return
            nxt, body = body[0], body[8:]
            continue
        hlen = (body[1] + 2) * 4 if nxt == 51 else (body[1] + 1) * 8
        nxt, body = body[0], body[hlen:]
    p.proto = nxt
    _transport(p, body)


def _transport(p, d):
    if p.proto == 6 and len(d) >= 20:
        p.sport, p.dport, p.seq, p.ack, off_flags = struct.unpack("!HHIIH", d[:14])
        hl = (off_flags >> 12) * 4
        p.flags = off_flags & 0x3F
        if hl >= 20:
            p.payload = d[hl:]
    elif p.proto == 17 and len(d) >= 8:
        p.sport, p.dport, ulen = struct.unpack("!HHH", d[:6])
        p.payload = d[8:ulen] if 8 <= ulen <= len(d) else d[8:]
    elif p.proto in (1, 58) and len(d) >= 4:
        p.icmp_type = d[0]
        p.payload = d[4:]


def _arp(p, d):
    if len(d) < 28:
        return
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", d[:8])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
        return
    p.arp = {
        "op": op,
        "sender_mac": mac(d[8:14]),
        "sender_ip": str(ipaddress.IPv4Address(d[14:18])),
        "target_mac": mac(d[18:24]),
        "target_ip": str(ipaddress.IPv4Address(d[24:28])),
    }
