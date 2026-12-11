"""Application-layer parsers: DNS, TLS ClientHello (server name), HTTP and FTP.

Each parser returns None for anything it does not recognise. Passwords are never
returned in full: only their length is kept.
"""
import base64
import struct

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
          33: "SRV", 65: "HTTPS", 255: "ANY", 10: "NULL"}


def _name(msg, pos):
    labels, jumps, end, total = [], 0, None, 0
    while True:
        if pos >= len(msg):
            raise ValueError("name runs past the message")
        ln = msg[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise ValueError("cut pointer")
            ptr = ((ln & 0x3F) << 8) | msg[pos + 1]
            if end is None:
                end = pos + 2
            jumps += 1
            if jumps > 20 or ptr >= len(msg):
                raise ValueError("pointer loop")
            pos = ptr
            continue
        if ln & 0xC0:
            raise ValueError("bad label type")
        label = msg[pos + 1:pos + 1 + ln]
        if len(label) < ln:
            raise ValueError("label cut short")
        total += ln + 1
        if total > 255:
            raise ValueError("name too long")
        labels.append(label.decode("ascii", "replace"))
        pos += 1 + ln
    return ".".join(labels), (end if end is not None else pos)


def parse_dns(payload):
    if len(payload) < 12:
        return None
    try:
        tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", payload[:12])
        if qd > 50 or an > 200:
            return None
        pos, questions, answers = 12, [], []
        for _ in range(qd):
            name, pos = _name(payload, pos)
            qtype, _qclass = struct.unpack("!HH", payload[pos:pos + 4])
            pos += 4
            questions.append((name.lower(), QTYPES.get(qtype, str(qtype))))
        for _ in range(an):
            name, pos = _name(payload, pos)
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", payload[pos:pos + 10])
            pos += 10
            rdata = payload[pos:pos + rdlen]
            if len(rdata) < rdlen:
                break
            if rtype == 1 and rdlen == 4:
                value = ".".join(str(b) for b in rdata)
            elif rtype == 28 and rdlen == 16:
                import ipaddress
                value = str(ipaddress.IPv6Address(rdata))
            elif rtype in (5, 2, 12):
                value, _ = _name(payload, pos)
            elif rtype == 16:
                value = rdata[1:1 + rdata[0]].decode("ascii", "replace") if rdata else ""
            else:
                value = rdata.hex()[:64]
            answers.append((name.lower(), QTYPES.get(rtype, str(rtype)), value))
            pos += rdlen
        return {"id": tid, "response": bool(flags & 0x8000), "rcode": flags & 0x0F,
                "questions": questions, "answers": answers}
    except (ValueError, struct.error, UnicodeDecodeError):
        return None


def tls_sni(payload):
    """Server name from a TLS ClientHello at the start of a TCP stream."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 9 + 2 + 32                      # record hdr 5, hs hdr 4, version 2, random 32
        sid = payload[pos]
        pos += 1 + sid
        cs = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2 + cs
        comp = payload[pos]
        pos += 1 + comp
        ext_total = struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        end = min(len(payload), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
            pos += 4
            if etype == 0 and elen >= 5:
                nlen = struct.unpack("!H", payload[pos + 3:pos + 5])[0]
                name = payload[pos + 5:pos + 5 + nlen]
                if len(name) == nlen:
                    return name.decode("ascii", "replace").lower()
            pos += elen
    except (IndexError, struct.error):
        return None
    return None


def _headers(block):
    lines = block.split(b"\r\n")
    hdrs = {}
    for ln in lines[1:]:
        if b":" in ln:
            k, v = ln.split(b":", 1)
            hdrs[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return lines[0].decode("latin-1", "replace"), hdrs


METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def http_requests(stream):
    """All HTTP/1.x requests in a client-to-server byte stream."""
    out, pos = [], 0
    while pos < len(stream) and len(out) < 500:
        if not stream.startswith(METHODS, pos):
            nxt = min((i for i in (stream.find(m, pos + 1) for m in METHODS) if i != -1), default=-1)
            if nxt == -1:
                break
            pos = nxt
            continue
        hend = stream.find(b"\r\n\r\n", pos)
        if hend == -1:
            break
        first, hdrs = _headers(stream[pos:hend])
        parts = first.split(" ")
        req = {"method": parts[0], "path": parts[1] if len(parts) > 1 else "",
               "host": hdrs.get("host", ""), "user_agent": hdrs.get("user-agent", "")}
        auth = hdrs.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user, _, pw = base64.b64decode(auth[6:].strip()).decode("latin-1").partition(":")
                req["basic_auth"] = {"user": user, "password_length": len(pw)}
            except ValueError:
                pass
        clen = hdrs.get("content-length", "0")
        req["body_length"] = int(clen) if clen.isdigit() else 0
        out.append(req)
        pos = hend + 4 + req["body_length"]
    return out


def http_responses(stream):
    """All HTTP/1.x responses in a server-to-client stream, with each body's first bytes."""
    out, pos = [], 0
    while pos < len(stream) and len(out) < 500:
        if not stream.startswith(b"HTTP/1.", pos):
            nxt = stream.find(b"HTTP/1.", pos + 1)
            if nxt == -1:
                break
            pos = nxt
            continue
        hend = stream.find(b"\r\n\r\n", pos)
        if hend == -1:
            break
        first, hdrs = _headers(stream[pos:hend])
        parts = first.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        body_start = hend + 4
        clen = hdrs.get("content-length", "")
        if clen.isdigit():
            body = stream[body_start:body_start + int(clen)]
            nxt = body_start + int(clen)
            complete = len(body) == int(clen)
        elif hdrs.get("transfer-encoding", "").lower() == "chunked":
            body, nxt, complete = _dechunk(stream, body_start)
        else:
            body, nxt, complete = stream[body_start:], len(stream), True
        out.append({"status": status, "content_type": hdrs.get("content-type", "").split(";")[0],
                    "length": len(body), "complete": complete, "body": body,
                    "encoding": hdrs.get("content-encoding", "")})
        pos = max(nxt, pos + 1)
    return out


def _dechunk(s, pos):
    body = bytearray()
    while pos < len(s):
        eol = s.find(b"\r\n", pos)
        if eol == -1:
            return bytes(body), len(s), False
        try:
            size = int(s[pos:eol].split(b";")[0], 16)
        except ValueError:
            return bytes(body), len(s), False
        pos = eol + 2
        if size == 0:
            end = s.find(b"\r\n\r\n", pos - 2)
            return bytes(body), (end + 4 if end != -1 else pos + 2), True
        body += s[pos:pos + size]
        pos += size + 2
        if len(body) > 8_000_000:
            return bytes(body), len(s), False
    return bytes(body), len(s), False


def ftp_commands(stream):
    """FTP commands sent by a client. PASS values are reduced to their length."""
    out = []
    for ln in stream.split(b"\r\n")[:2000]:
        if len(ln) < 3 or len(ln) > 512:
            continue
        cmd, _, arg = ln.decode("latin-1").partition(" ")
        cmd = cmd.upper()
        if not cmd.isalpha() or len(cmd) > 5:
            continue
        if cmd == "PASS":
            out.append({"command": "PASS", "password_length": len(arg)})
        else:
            out.append({"command": cmd, "argument": arg[:200]})
    return out


def ftp_replies(stream):
    out = []
    for ln in stream.split(b"\r\n")[:2000]:
        if len(ln) >= 3 and ln[:3].isdigit():
            out.append(int(ln[:3]))
    return out
