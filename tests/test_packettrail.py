import gzip
import os
import struct
import tempfile
import unittest

from packettrail import analyse, apps, capture, decode, detect, simulate


def tmp(name):
    d = tempfile.mkdtemp()
    return os.path.join(d, name)


class CaptureTests(unittest.TestCase):
    def test_round_trip_and_gzip(self):
        p = tmp("a.pcap")
        capture.write_pcap(p, [(1.5, b"\x00" * 60), (2.25, b"\x01" * 70)])
        frames = list(capture.read(p))
        self.assertEqual([f.ts for f in frames], [1.5, 2.25])
        self.assertEqual(len(frames[1].data), 70)
        g = p + ".gz"
        with open(p, "rb") as a, gzip.open(g, "wb") as b:
            b.write(a.read())
        self.assertEqual(len(list(capture.read(g))), 2)

    def test_garbage_is_refused_cleanly(self):
        p = tmp("x.pcap")
        with open(p, "wb") as fh:
            fh.write(b"not a capture at all")
        with self.assertRaises(capture.CaptureError):
            list(capture.read(p))
        a = analyse.analyse(p)
        self.assertTrue(a.error)
        self.assertEqual(a.packets, 0)

    def test_huge_length_is_refused(self):
        p = tmp("big.pcap")
        with open(p, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            fh.write(struct.pack("<IIII", 0, 0, 0x7FFFFFFF, 0x7FFFFFFF))
        a = analyse.analyse(p)
        self.assertTrue(a.error)


class ParserTests(unittest.TestCase):
    def test_dns_pointer_loop_stops(self):
        msg = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
        self.assertIsNone(apps.parse_dns(msg))

    def test_basic_auth_password_not_kept(self):
        import base64
        req = b"GET / HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic " + base64.b64encode(b"bob:hunter2") + b"\r\n\r\n"
        r = apps.http_requests(req)[0]
        self.assertEqual(r["basic_auth"]["user"], "bob")
        self.assertNotIn("hunter2", repr(r))

    def test_ftp_password_not_kept(self):
        cmds = apps.ftp_commands(b"USER amy\r\nPASS topsecret\r\n")
        self.assertNotIn("topsecret", repr(cmds))
        self.assertEqual(cmds[1]["password_length"], 9)

    def test_sni(self):
        self.assertEqual(apps.tls_sni(simulate.client_hello("shop.example")), "shop.example")


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = tmp("day.pcap")
        cls.truth = simulate.write_day(cls.path, 3, hours=1.0)
        cls.findings = detect.run(analyse.analyse(cls.path))

    def test_every_planted_attack_is_found(self):
        got = {f.technique for f in self.findings}
        for t in self.truth:
            self.assertIn(t["technique"], got, t)

    def test_quiet_day_has_no_findings(self):
        p = tmp("quiet.pcap")
        simulate.write_day(p, 4, attacks=[], hours=1.0)
        self.assertEqual(detect.run(analyse.analyse(p)), [])

    def test_shared_updater_is_not_a_beacon(self):
        for f in self.findings:
            if f.technique == "T1071.001":
                self.assertNotEqual(f.dst, simulate.UPDATER[1])


if __name__ == "__main__":
    unittest.main()
