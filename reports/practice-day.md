# Packet-Trail report

File: `samples/practice-day.pcap`

## What happened

- The recording runs from 2026-11-30 00:53:21 UTC for 3597 seconds and holds 18,632 packets between 99 addresses.
- 9 findings from 9 source(s). In time order:
- 00:59:25  [T1046] 203.0.113.66 tried 183 ports on 10.20.0.5; 3 answered
- 01:04:32  [T1557.002] 2 different machines claimed 10.20.0.1; the latest is 02:00:00:00:66:66
- 01:11:46  [T1071.001] 10.20.0.25 contacted 192.0.2.77 (cdn-sync.example) on port 443 every 120 seconds
- 01:15:34  [T1040] FTP sign-in for user 'ravi' sent unencrypted to 10.20.0.6
- 01:17:28  [T1071.004] 10.20.0.17 asked for 71 different random-looking names under exfil-demo.example
- 01:24:46  [T1018] 10.20.0.28 pinged 59 different addresses
- 01:29:22  [T1048] 10.20.0.10 sent 6.0 MB to 203.0.113.99 on port 443
- 01:30:05  [T1110] 203.0.113.70 opened 52 SSH sessions to 10.20.0.5
- 01:31:09  [T1105] 10.20.0.14 downloaded a Windows program (MZ) from http://files.example/invoice.exe

## Findings

| Time | Technique | Severity | What | Next step |
|---|---|---|---|---|
| 00:59:25 | T1046 Network Service Discovery | medium | 203.0.113.66 tried 183 ports on 10.20.0.5; 3 answered | Check what the scanning address did next: any connection that was answered may be a follow-up. |
| 01:04:32 | T1557.002 Adversary-in-the-Middle: ARP Cache Poisoning | high | 2 different machines claimed 10.20.0.1; the latest is 02:00:00:00:66:66 | Compare the MAC addresses with the switch's table and the real gateway's MAC. |
| 01:11:46 | T1071.001 Application Layer Protocol: Web Protocols (beaconing) | high | 10.20.0.25 contacted 192.0.2.77 (cdn-sync.example) on port 443 every 120 seconds | Find the process on the client that makes these connections. |
| 01:15:34 | T1040 Network Sniffing (credentials exposed) | medium | FTP sign-in for user 'ravi' sent unencrypted to 10.20.0.6 | Move this service to an encrypted version (SFTP, HTTPS) and change the exposed password. |
| 01:17:28 | T1071.004 Application Layer Protocol: DNS (tunnelling) | high | 10.20.0.17 asked for 71 different random-looking names under exfil-demo.example | Look at the domain's registration and block it at the resolver if nobody owns it. |
| 01:24:46 | T1018 Remote System Discovery | low | 10.20.0.28 pinged 59 different addresses | Find out what owns the sweeping address and whether this is an approved inventory tool. |
| 01:29:22 | T1048 Exfiltration Over Alternative Protocol | medium | 10.20.0.10 sent 6.0 MB to 203.0.113.99 on port 443 | Find out what was sent and whether the destination is a known business service. |
| 01:30:05 | T1110 Brute Force | high | 203.0.113.70 opened 52 SSH sessions to 10.20.0.5 | Check the server's own sign-in log for a success from this address; block it if not expected. |
| 01:31:09 | T1105 Ingress Tool Transfer | high | 10.20.0.14 downloaded a Windows program (MZ) from http://files.example/invoice.exe | Check the file's hash against threat intelligence and find where it was saved. |

## Traffic

| Protocol | Packets |
|---|---|
| TCP | 17111 |
| DNS | 1078 |
| ICMP | 299 |
| UDP | 112 |
| ARP | 32 |
