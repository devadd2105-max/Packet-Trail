"""Read classic pcap and pcapng files, gzip-compressed or not, with the standard library.

Every length read from the file is checked against what is left, so a damaged or
hostile capture ends the read with a CaptureError instead of a crash or a huge
allocation.
"""
import gzip
import struct
from dataclasses import dataclass

# link types we can decode (others are still counted)
ETHERNET, NULL, RAW, LINUX_SLL, LINUX_SLL2, RAW4, RAW6, LOOP = 1, 0, 101, 113, 276, 228, 229, 108
MAX_PACKET = 262144


class CaptureError(Exception):
    pass


@dataclass
class Frame:
    index: int
    ts: float           # seconds since 1970, UTC
    linktype: int
    data: bytes
    orig_len: int


def _open(path):
    with open(path, "rb") as f:
        head = f.read(2)
    if head == b"\x1f\x8b":
        return gzip.open(path, "rb")
    return open(path, "rb")


def read(path):
    """Yield Frame objects from a pcap or pcapng file."""
    f = _open(path)
    try:
        magic = f.read(4)
        if len(magic) < 4:
            raise CaptureError("file is too short to be a capture")
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(f, magic)
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            yield from _pcap(f, magic)
        else:
            raise CaptureError("not a pcap or pcapng file")
    finally:
        f.close()


def _pcap(f, magic):
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = f.read(20)
    if len(rest) < 20:
        raise CaptureError("pcap header cut short")
    _vmaj, _vmin, _tz, _sig, snaplen, linktype = struct.unpack(endian + "HHiIII", rest)
    linktype &= 0x0FFFFFFF
    div = 1e9 if nano else 1e6
    i = 0
    while True:
        rec = f.read(16)
        if not rec:
            return
        if len(rec) < 16:
            raise CaptureError(f"packet {i + 1}: record header cut short")
        sec, frac, incl, orig = struct.unpack(endian + "IIII", rec)
        if incl > MAX_PACKET:
            raise CaptureError(f"packet {i + 1}: claims {incl} bytes")
        data = f.read(incl)
        if len(data) < incl:
            raise CaptureError(f"packet {i + 1}: data cut short")
        i += 1
        yield Frame(i, sec + frac / div, linktype, data, orig)


def _pcapng(f, first):
    interfaces = []          # (linktype, ts_divisor)
    endian = "<"
    buf = first
    i = 0
    while True:
        if buf is None:
            buf = f.read(4)
            if not buf:
                return
            if len(buf) < 4:
                raise CaptureError("block header cut short")
        btype_raw = buf
        lenraw = f.read(4)
        if len(lenraw) < 4:
            raise CaptureError("block length cut short")
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            bom = f.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("bad section byte-order mark")
            blen = struct.unpack(endian + "I", lenraw)[0]
            if blen < 28 or blen % 4 or blen > 1 << 24:
                raise CaptureError("bad section header length")
            body = f.read(blen - 12)
            if len(body) < blen - 12:
                raise CaptureError("section header cut short")
            interfaces = []
            buf = None
            continue
        btype = struct.unpack(endian + "I", btype_raw)[0]
        blen = struct.unpack(endian + "I", lenraw)[0]
        if blen < 12 or blen % 4 or blen > MAX_PACKET + 4096:
            raise CaptureError(f"block of type {btype:#x} has bad length {blen}")
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            raise CaptureError("block cut short")
        body = body[:-4]           # drop trailing length copy
        buf = None
        if btype == 1:             # interface description
            if len(body) < 8:
                raise CaptureError("interface block too short")
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append([linktype, 1e6])
            for code, val in _options(body[8:], endian):
                if code == 9 and val:   # if_tsresol
                    r = val[0]
                    interfaces[-1][1] = float(2 ** (r & 0x7F)) if r & 0x80 else float(10 ** min(r, 18))
        elif btype in (6, 2):      # enhanced / obsolete packet block
            if len(body) < 20:
                raise CaptureError("packet block too short")
            if btype == 6:
                iface, hi, lo, incl, orig = struct.unpack(endian + "IIIII", body[:20])
            else:
                iface, _drops, hi, lo, incl, orig = struct.unpack(endian + "HHIIII", body[:20])
            if iface >= len(interfaces):
                raise CaptureError(f"packet names interface {iface}, which was never described")
            if incl > len(body) - 20:
                raise CaptureError("packet length runs past its block")
            lt, div = interfaces[iface]
            i += 1
            yield Frame(i, ((hi << 32) | lo) / div, lt, body[20:20 + incl], orig)
        elif btype == 3:           # simple packet block
            if not interfaces or len(body) < 4:
                raise CaptureError("simple packet block without an interface")
            orig = struct.unpack(endian + "I", body[:4])[0]
            data = body[4:4 + min(orig, len(body) - 4)]
            i += 1
            yield Frame(i, 0.0, interfaces[0][0], data, orig)
        # every other block type (statistics, name resolution, custom...) is skipped


def _options(raw, endian):
    pos = 0
    while pos + 4 <= len(raw):
        code, ln = struct.unpack(endian + "HH", raw[pos:pos + 4])
        if code == 0:
            return
        val = raw[pos + 4:pos + 4 + ln]
        yield code, val
        pos += 4 + ((ln + 3) & ~3)


def write_pcap(path, frames, linktype=ETHERNET):
    """Write (ts, bytes) pairs as a classic microsecond pcap file."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            if usec >= 1000000:
                sec, usec = sec + 1, usec - 1000000
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)
