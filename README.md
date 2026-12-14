# Lab Vulnerability Analysis: `lab_vulnerable.pcap`

Network traffic analysis of an intentionally vulnerable lab using Wireshark. The goal is to identify insecure protocols, leaked credentials, attacker behaviour and the matching mitigations.

<img width="958" height="320" alt="image" src="https://github.com/user-attachments/assets/ba9e0e18-4f8d-4e8c-a207-fe2e4d32c2f3" />


> **Scope:** isolated training lab only. All credentials below are lab values. Redact them before publishing this repository.

---

## 1. Capture overview

| Item | Value |
|---|---|
| File | `lab_vulnerable.pcap` (260 frames) |
| Tool | Wireshark |
| Protocols seen | DNS, HTTP, FTP, Telnet, POP3, SMTP, SSH, SNMP, ARP, ICMP |

### Hosts

| IP | Role (deduced from traffic) |
|---|---|
| `192.168.56.10` | Client / victim user: logs in everywhere in cleartext, later sends exfiltration traffic |
| `192.168.56.20` | Main server: web (`intranet.lab.local`), Telnet, POP3, SMTP, SSH |
| `192.168.56.21` | FTP server (vsFTPd 2.3.4) |
| `192.168.56.53` | DNS server |
| `192.168.56.1` | Gateway / SNMP target |
| `192.168.56.66` | Attacker: port scan, SQLi/LFI/XSS, session reuse, SNMP, ARP spoofing |

DNS resolves `intranet.lab.local`, `update.lab.local` and `wiki.lab.local` (frames 1–6).

---

## 2. Summary of findings

| # | Finding | Frames | Protocol | Severity |
|---|---|---|---|---|
| 1 | Admin login over HTTP in cleartext | 10 | HTTP | High |
| 2 | Session cookie reused by another host (session hijacking) | 12, 19–21 | HTTP | High |
| 3 | FTP credentials in cleartext + customer file download | 28–40 | FTP | Critical |
| 4 | Root login over Telnet in cleartext | 47–79 | Telnet | Critical |
| 5 | POP3 credentials in cleartext | 86–94 | POP3 | High |
| 6 | SMTP AUTH LOGIN (Base64 only, not encrypted) | 101–117 | SMTP | High |
| 7 | SNMP v1 with default community `public` | 121 | SNMP | Medium |
| 8 | Port scan (SYN scan) from the attacker | 122–155 | TCP | Medium |
| 9 | SSH banner repeated 12 times (outdated OpenSSH 4.7p1) | 156–215 | SSH | Medium |
| 10 | Web attacks: SQLi, path traversal, XSS | 216–248 | HTTP | High |
| 11 | ARP spoofing of the gateway | 249–251 | ARP | High |
| 12 | Data exfiltration over ICMP | 252–256 | ICMP | High |
| 13 | Data exfiltration over DNS tunnelling | 257–260 | DNS | High |

---

## 3. Detailed analysis

### 3.1 HTTP login (frame 10)
- `192.168.56.10` → `192.168.56.20:80`, `POST /login.php`, `Content-Type: application/x-www-form-urlencoded`.
- The form body is readable in clear: `username=admin&password=Passw0rd2026!`
- Server replies `302 Found` → `/admin/index.php` and sets `PHPSESSID=deadbeef1234567890abcdef` (frame 12).
- Server banner leaks versions: `Apache/2.2.8 (Ubuntu)`, `PHP/5.2.4` (both end-of-life).

**Risk:** anyone on the path can read the credentials. **Fix:** HTTPS/TLS everywhere, HSTS, remove version banners.

### 3.2 Session hijacking (frames 19–21)
- `192.168.56.66` (not the user who logged in) sends `GET /admin/index.php` with the **same** `PHPSESSID` and receives `200 OK` (`Panneau admin`).
- The session is not bound to the client IP/User-Agent and the cookie has no `Secure`/`HttpOnly`/`SameSite` flags.

**Fix:** regenerate session IDs at login, flag cookies `Secure; HttpOnly; SameSite`, bind sessions, short timeouts, HTTPS only.

### 3.3 FTP (frames 28–40)
FTP sends commands and credentials in cleartext.

<img width="835" height="203" alt="image" src="https://github.com/user-attachments/assets/95ae7cf2-5d20-4d0a-84c8-97ec11485ab7" />

| Frame | Direction | Content | Meaning |
|---|---|---|---|
| 28 | server → client | `220 (vsFTPd 2.3.4)` | Banner, vulnerable version |
| 30 | client → server | `USER ftpadmin` | Username |
| 32 | server → client | `331 Please specify the password.` | Server asks for password |
| 34 | client → server | `PASS ftp_secret_42` | Password in clear |
| 36 | server → client | `230 Login successful.` | Authentication OK |
| 38 | client → server | `RETR sauvegarde_clients.csv` | Download of the customer backup |
| 40 | server → client | `150 Opening BINARY mode data connection.` | Transfer starts |

- `192.168.56.21` is a **different host** from the web server (`.20`), so the `ftpadmin` account is not proven to be the same as the web `admin`. Password reuse is a hypothesis only.
- **vsFTPd 2.3.4** is the version known for a backdoor (CVE-2011-2523).
- The file `sauvegarde_clients.csv` suggests personal data, which would make this a GDPR/data-breach issue.

**Fix:** replace FTP with SFTP/FTPS, upgrade vsFTPd, encrypt backups, restrict access.

### 3.3b Telnet (frames 47–79)
- Banner `Ubuntu 8.04 login:`. Each keystroke is sent in its own packet and can be read one by one.
- Username `root`, password `toor1234`, then the prompt `root@srv:~#` shows a **root shell**.

**Fix:** disable Telnet, use SSH with keys, forbid root login.

### 3.4 POP3 (frames 86–94)

<img width="959" height="484" alt="image" src="https://github.com/user-attachments/assets/b5f88503-ca04-4f10-9f9d-34429986bc84" />

- `+OK POP3 ready` → `USER marie.dupont` → `PASS Printemps2026` → `+OK Logged in.`
- POP3 (port 110) is the protocol used by mail clients to **retrieve** mail. `+OK` means the command was accepted, so the login succeeded.
- Account: **marie.dupont** / **Printemps2026** (seasonal + year, a weak, guessable pattern).

**Fix:** POP3S (995) or IMAPS, strong passwords, MFA.

### 3.5 SMTP (frames 101–117)
SMTP is used to **send** mail. The server offers `250-AUTH LOGIN PLAIN` without STARTTLS.

| Frame | Content | Decoded (Base64) |
|---|---|---|
| 109 | `334 VXNlcm5hbWU6` | `Username:` (server prompt) |
| 111 | `bWFyaWVAbGFiLmxvY2Fs` | `marie@lab.local` |
| 113 | `334 UGFzc3dvcmQ6` | `Password:` (server prompt) |
| 115 | `UHJpbnRlbXBzMjAyNg==` | `Printemps2026` |
| 117 | `235 Authentication successful` | Login accepted |

- Yes, the password in frame 115 **belongs to the account in frame 111**: it is the same AUTH LOGIN exchange, and it is the same password as in POP3. This confirms **password reuse** for Marie across services.
- Base64 is an **encoding, not encryption**: anyone can decode it instantly.

**Fix:** require STARTTLS/TLS before AUTH (submission port 587/465), unique passwords, MFA.

### 3.6 SNMP (frame 121)
- `192.168.56.66` → `192.168.56.1:161/udp`, SNMP v1 `GetRequest` with community string `public`, OID `1.3.6.1.2.1.1.1.0` (sysDescr).
- Default community strings let attackers fingerprint devices.

**Fix:** SNMPv3 with authentication/encryption, change community strings, ACL on management network.

### 3.7 Port scan (frames 122–155)
- `192.168.56.66` sends one SYN per port from the same source port `44444` to 12 ports of `192.168.56.20`, then resets: a **SYN (half-open) scan**.
- `SYN/ACK` (open): 21, 23, 25, 80, 139, 445, 3306. `RST/ACK` (closed): 22, 110, 443, 3389, 8080.
- Exposed services of note: Telnet (23), SMB (139/445), MySQL (3306).

> Capture quirk: the scan reports 22 as closed, yet SSH banners are received afterwards (3.8), and 110 is "closed" while POP3 works earlier. This is typical of a synthetic/lab-generated capture.

### 3.8 SSH (frames 156–215)
- `192.168.56.66` opens **12 consecutive SSH connections** (source ports 45000–45011) to `192.168.56.20:22`; each gets the banner `SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1`.
- SSH lets a user log into another machine securely and run commands remotely. Port 22 being open is not a vulnerability by itself, but **OpenSSH 4.7p1 (2007)** is outdated, and the repeated short connections look like **brute-force / banner-grabbing**.

**Fix:** update OpenSSH, key-only auth, disable root login, fail2ban / rate limiting, restrict by firewall.

### 3.9 Web attacks (frames 216–248)
All requests come from `192.168.56.66` with `User-Agent: sqlmap/1.7`.

| Frame | Request | Attack |
|---|---|---|
| 216 | `/products.php?id=1' OR '1'='1` | SQL injection (boolean) |
| 225 | `/products.php?id=1 UNION SELECT username,password FROM users--` | SQL injection (UNION, credential dump) |
| 234 | `/download.php?file=../../../../etc/passwd` | Path traversal / LFI |
| 243 | `/search.php?q=<script>alert(document.cookie)</script>` | Reflected XSS |

- The server answers `200 OK` with `root:x:0:0:root:/root:/bin/bash` (content of `/etc/passwd`) to every request. In a real test only the traversal request should return that; here it is a lab artefact, but it shows the application is exploitable.

**Fix:** prepared statements, input validation/whitelisting for file names, output encoding + CSP, a WAF, least-privilege DB account.

### 3.10 ARP spoofing (frames 249–251)
- Two unsolicited ARP replies from MAC `aa:aa:aa:00:00:66` claim to be **`192.168.56.1`** (the gateway), followed by a legitimate reply from `aa:aa:aa:00:00:01`.
- Two different MACs for the same IP = classic **ARP poisoning** (man-in-the-middle setup). Wireshark flags it as "duplicate use of IP".

**Fix:** Dynamic ARP Inspection, DHCP snooping, port security, static ARP for critical hosts.

### 3.11 ICMP exfiltration (frames 252–256)
- `192.168.56.10` sends 5 ICMP Echo Requests to `192.168.56.66` whose payload starts with `EXFIL:` followed by Base64 and a counter (`...0`, `...1` … `...4`).
- The decoded fragment is `password=secret`, repeated. Ping is being used as a covert channel.

### 3.12 DNS tunnelling (frames 257–260)
- `192.168.56.10` sends DNS queries to `192.168.56.53` with very long, Base64-looking labels ending in `evil-lab.example`.
- The first label decodes to `this-is-exfiltrated-data`, followed by `c2VjcmV0` = `secret`. A counter character (0–3) is appended to each query.
- Long, high-entropy subdomains to an unknown domain = **DNS tunnelling / exfiltration**.

**Fix (3.11–3.12):** egress filtering, restrict ICMP payload size, DNS monitoring (query length/entropy), block unknown external resolvers, IDS/IPS rules.

---

## 4. Attack timeline

1. DNS lookups of the intranet, update and wiki hosts (1–6).
2. User `.10` logs into HTTP admin, FTP, Telnet, POP3 and SMTP in cleartext (10–117).
3. Attacker `.66` scans `.20` and probes SNMP (121–155).
4. SSH connection attempts (156–215).
5. Admin session reused from `.66` (19–21), then sqlmap attacks (216–248).
6. ARP poisoning of the gateway (249–251).
7. Data leaves via ICMP and DNS (252–260).

---

## 5. Compromised credentials (lab)

| Service | Host | Username | Password |
|---|---|---|---|
| HTTP admin | 192.168.56.20 | `admin` | `Passw0rd2026!` |
| FTP | 192.168.56.21 | `ftpadmin` | `ftp_secret_42` |
| Telnet | 192.168.56.20 | `root` | `toor1234` |
| POP3 | 192.168.56.20 | `marie.dupont` | `Printemps2026` |
| SMTP | 192.168.56.20 | `marie@lab.local` | `Printemps2026` |

---

## 6. Recommendations (priority order)

1. **Encrypt everything:** HTTPS, SFTP/FTPS, SSH instead of Telnet, POP3S/IMAPS, SMTP with STARTTLS/TLS.
2. **Patch / upgrade:** Apache 2.2.8, PHP 5.2.4, vsFTPd 2.3.4, OpenSSH 4.7p1, Ubuntu 8.04 (all end-of-life).
3. **Credentials:** strong unique passwords, no reuse across services, MFA, disable root remote login.
4. **Application security:** parameterised queries, input validation, output encoding, secure cookies.
5. **Network:** segmentation, close unused ports (Telnet, SMB, MySQL), egress filtering, DAI/DHCP snooping.
6. **Monitoring:** IDS (Suricata/Snort) rules for scans, sqlmap, DNS/ICMP tunnelling, ARP anomalies.
7. **Management:** SNMPv3, change default community strings.

---

## 7 Solution

