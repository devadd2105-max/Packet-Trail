<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Packet-Trail: Packet captures in, a timeline of what happened out" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Packet-Trail/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Packet-Trail/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Packet-Trail

Packet-Trail reads a packet capture (`.pcap`, `.pcapng`, or either gzipped), rebuilds the conversations inside it, and tells you what happened in time order: who talked to whom, what names were looked up, what files moved, and which of nine attack patterns showed up. Each finding is mapped to MITRE ATT&CK with a next step. It runs on Python 3.10+ with no other packages, and its capture reader is written from the file format specs rather than a library.

## What it finds

| Technique | What Packet-Trail looks for |
|---|---|
| [T1046](https://attack.mitre.org/techniques/T1046/) Network service discovery | 15+ ports on one host within 60 s with at least half unanswered, or one port on 15+ hosts |
| [T1018](https://attack.mitre.org/techniques/T1018/) Remote system discovery | Pings to 15+ addresses within 60 s |
| [T1110](https://attack.mitre.org/techniques/T1110/) Brute force | 10+ answered sessions to a sign-in port (SSH, FTP, RDP and others) within 120 s, or 5+ FTP "530 login failed" replies |
| [T1040](https://attack.mitre.org/techniques/T1040/) Credentials in clear text | HTTP Basic sign-ins, FTP sign-ins other than anonymous, Telnet. Passwords are reduced to their length and never stored |
| [T1071.004](https://attack.mitre.org/techniques/T1071/004/) DNS tunnelling | 20+ different long, random-looking names under one domain from one client |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) Beaconing | 6+ connections to an outside server at a steady interval (timing varies by 15% or less). Ignored when 3+ machines share the same schedule, which is what software updaters look like |
| [T1105](https://attack.mitre.org/techniques/T1105/) Tool transfer | A Windows (MZ) or Linux (ELF) program in an HTTP download, with its SHA-256 |
| [T1557.002](https://attack.mitre.org/techniques/T1557/002/) ARP poisoning | One IP address claimed by two or more MAC addresses |
| [T1048](https://attack.mitre.org/techniques/T1048/) Exfiltration | An inside machine sending 5 MB+ to an outside address, at least 5 times what it received |

## Try it

```bash
python -m packettrail simulate day.pcap --seed 1 --truth day.truth.json   # a labelled practice capture
python -m packettrail scan day.pcap                                        # plain-text story
python -m packettrail scan day.pcap --format html -o report.html           # report page in the terminal look
python -m packettrail scan some-public-capture.pcapng.gz --format json
python -m packettrail evaluate heldout
python -m packettrail.hard_cases
python -m unittest discover -s tests
```

Sample output for seed 1 is in [reports/](reports/). The practice capture itself is about 19 MB, so it is not in the repo; the command above makes the same file every time.

## Results

**Practice captures.** Each simulated day is two hours of a 20-machine office: web browsing over HTTPS, picture and PDF downloads, short hashed telemetry names, a software updater that every machine runs on the same 10-minute clock, NTP, a monitoring server that pings 10 machines every 5 minutes, an admin's SSH sessions, and a 3 MB backup to the file server. Three to nine attacks are added, and every day is also run with no attacks to count false alarms on a quiet network.

| | Days | Attacks | Found | False alarms | False alarms on quiet days |
|---|---|---|---|---|---|
| Seeds 1 to 10 (used while writing the rules) | 20 | 71 | 71 | 0 | 0 |
| Seeds 101 to 120 (held out, run once) | 40 | 109 | 108 | 2 | 0 |

On the held-out days, one ARP poisoning attack was spotted but the finding named the real gateway's MAC instead of the attacker's, because it reports whichever MAC claimed the address last. It is counted as both a miss and a false alarm. The other false alarm was a normal machine whose visits to a video site happened to look regular. Neither was fixed after the held-out run, so the numbers stay honest.

**Public captures.** Packet-Trail was run over the 2,556 capture files in the [Wireshark project's test suite](https://gitlab.com/wireshark/wireshark/-/tree/master/test/captures), which are built to exercise odd protocols and broken files.

- 283,533 packets in 3.2 seconds, with no crashes. 5 files stop early with a clear message, and 7 hold no packets Packet-Trail can read.
- Checked against the [dpkt](https://github.com/kbandla/dpkt) library: 2,533 of 2,549 files give the same packet count and the same set of IPv4 TCP and UDP connections. 11 differ because Packet-Trail does not decode MPLS or pseudowire traffic. 5 pcapng files with unusual block types give Packet-Trail more packets than dpkt; I did not check which is right with a third tool.
- 3,000 deliberately damaged files (flipped bytes, cut short, impossible lengths, two files spliced together): no unhandled errors and none took over 2 seconds.

## Honest limits

`python -m packettrail.hard_cases` runs attacks written to get under the rules and harmless traffic that looks odd.

| Case | Result |
|---|---|
| Slow port scan, 1 port per 10 s | missed |
| Beacon with 40% timing jitter | missed |
| DNS tunnel with 10-letter labels | missed |
| 4 MB upload | missed |
| Program downloaded over HTTPS | missed |
| SSH guessing, 1 try a minute | missed |
| VPN client checking in every 25 s (harmless) | flagged as beaconing |
| Nightly 8 MB cloud backup (harmless) | flagged as exfiltration |
| IT inventory ping of 59 machines (harmless) | flagged as a ping sweep |

Every rule is a threshold, so an attacker who knows the threshold can stay under it, and normal tools that cross it get flagged. Other limits:

- Encrypted traffic (HTTPS, SSH) shows only sizes, timing and the TLS server name. Packet-Trail cannot see inside it.
- TCP streams are rebuilt in order and stop at the first missing piece rather than guessing.
- MPLS, pseudowire and most tunnels are not decoded.
- The simulator and the rules were written by the same person, so the practice scores are an upper bound.

## Safety

Packet-Trail only reads files. It never sends packets. The simulator uses private addresses for the office and addresses reserved for documentation (RFC 5737) for the outside world, and every name ends in `.example`. The "program" it plants is the two letters `MZ` followed by filler bytes, with no code in it. Passwords found in clear text are reduced to their length.

## Layout

```
packettrail/capture.py     pcap and pcapng reader and writer, gzip, length checks
packettrail/decode.py      Ethernet, VLAN, Linux cooked, IPv4, IPv6, TCP, UDP, ICMP, ARP
packettrail/apps.py        DNS, TLS server name, HTTP, FTP
packettrail/analyse.py     hosts, conversations, TCP stream rebuilding, file hashes
packettrail/detect.py      the nine rules
packettrail/report.py      text, Markdown, JSON and HTML reports
packettrail/simulate.py    labelled practice captures
packettrail/evaluate.py    scoring
packettrail/hard_cases.py  evasions and harmless look-alikes
```
