# Mini SOC evaluation over 20 random seeds

Each seed re-generates every scenario with different attempt counts, timings, IPs, user names and order (scenarios may overlap). Mean ± standard deviation, with min–max in brackets.

| Metric | All | Tune | Test |
| --- | --- | --- | --- |
| precision | 76% ± 1% (73%–78%) | 76% ± 1% (75%–79%) | 74% ± 2% (69%–75%) |
| recall | 70% ± 0% (70%–70%) | 72% ± 0% (72%–72%) | 67% ± 0% (67%–67%) |
| recall_plain_attacks | 100% ± 0% (100%–100%) | 100% ± 0% (100%–100%) | 100% ± 0% (100%–100%) |
| recall_evasive_attacks | 8% ± 0% (8%–8%) | 12% ± 0% (12%–12%) | 0% ± 0% (0%–0%) |
| recall_matching_technique | 70% ± 0% (70%–70%) | 72% ± 0% (72%–72%) | 67% ± 0% (67%–67%) |
| f1 | 73% ± 0% (72%–74%) | 74% ± 1% (74%–75%) | 70% ± 1% (68%–71%) |
| false_positive_alerts | 9.8 ± 0.6 | 6.6 ± 0.5 | 3.2 ± 0.4 |

## How often each scenario was caught

Malicious: share of seeds where it was detected. Benign: share of seeds where it raised a false positive.

| Scenario | Category | Split | Rate | Description |
| --- | --- | --- | --- | --- |
| A01 | attack | tune | 100% | SSH brute force on root, 10-25 fast tries |
| A02 | attack | tune | 100% | SSH brute force on 'admin', then the password is guessed |
| A03 | attack | test | 100% | SSH password spraying, 5-9 accounts once each |
| A04 | attack | tune | 100% | RDP brute force on Administrator, then a successful RDP logon |
| A05 | attack | tune | 100% | Windows password spraying over SMB, 5-8 accounts |
| A06 | attack | test | 100% | Bash reverse shell over /dev/tcp |
| A07 | attack | tune | 100% | Payload downloaded and piped into bash (one sh -c) |
| A08 | attack | tune | 100% | Tool downloaded into /dev/shm |
| A09 | attack | test | 100% | Base64-hidden command decoded into bash |
| A10 | attack | tune | 100% | Password hashes copied with sudo |
| A11 | attack | tune | 100% | Cron job installed for persistence |
| A12 | attack | test | 100% | Backdoor account created and added to wheel |
| A13 | attack | tune | 100% | Attacker key appended to authorized_keys |
| A14 | attack | tune | 100% | Shell history deleted |
| A15 | attack | test | 100% | Low-privilege web account tries sudo |
| A16 | attack | tune | 100% | Rapid discovery right after a break-in |
| A17 | attack | tune | 100% | Encoded PowerShell download cradle |
| A18 | attack | test | 100% | certutil used as a downloader |
| A19 | attack | tune | 100% | Ransomware deletes shadow copies |
| A20 | attack | tune | 100% | LSASS dumped with comsvcs MiniDump |
| A21 | attack | test | 100% | Security event log cleared |
| A22 | attack | tune | 100% | Backdoor Windows account created |
| A23 | attack | tune | 100% | Scheduled task for persistence |
| A24 | attack | test | 100% | Windows discovery burst |
| A25 | attack | tune | 100% | Root shell opened with stolen sudo rights |
| E01 | evasive | tune | 0% | Slow brute force: 10-15 tries, 30-90 s apart |
| E02 | evasive | tune | 0% | Distributed spraying: each account tried from a different IP |
| E03 | evasive | test | 0% | Low-and-slow spraying: 6 accounts, 2-7 min apart |
| E04 | evasive | tune | 100% | Renamed powershell.exe (svchost-like name) with an encoded command |
| E05 | evasive | tune | 0% | Encoded command passed with a slash: /e |
| E06 | evasive | test | 0% | Python socket reverse shell (no /dev/tcp, no pty) |
| E07 | evasive | tune | 0% | curl \| bash typed in an interactive shell: auditd sees two separate processes |
| E08 | evasive | tune | 0% | bitsadmin used as downloader instead of certutil |
| E09 | evasive | test | 0% | History silenced with a symlink to /dev/null |
| E10 | evasive | tune | 0% | Persistence with a systemd timer (no rule covers this) |
| E11 | evasive | tune | 0% | Shadow copies deleted through WMI in PowerShell |
| E12 | evasive | test | 0% | comsvcs MiniDump called by ordinal (#24) from a renamed rundll32 |
| B01 | benign | tune | 0% | User mistypes SSH password 1-4 times, then logs in |
| B02 | benign | tune | 0% | Admin runs routine sudo maintenance |
| B03 | benign | test | 100% | Admin opens a root shell with sudo -i |
| B04 | benign | tune | 100% | Developer installs Rust with the official curl \| sh script |
| B05 | benign | tune | 100% | Admin edits crontab for nightly backups |
| B06 | benign | test | 100% | IT onboards a new employee account |
| B07 | benign | tune | 100% | ssh-copy-id installs the owner's own key |
| B08 | benign | tune | 100% | Admin deletes old rotated logs to free disk space |
| B09 | benign | test | 20% | Admin troubleshooting runs several discovery commands |
| B10 | benign | tune | 100% | SCCM agent runs an encoded PowerShell command |
| B11 | benign | tune | 100% | Browser updater registers a scheduled task |
| B12 | benign | test | 0% | User reads sensitive-looking but harmless files |
| B13 | benign | tune | 60% | Office NAT: 3-7 staff mistype passwords from one IP |
| B14 | benign | tune | 0% | Admin checks a port with nc -zv |
| B15 | benign | test | 100% | Admin installs Chocolatey with its official iex download script |
| B16 | benign | tune | 0% | User mistypes the sudo password once |
| B17 | benign | tune | 0% | Admin restores a base64 backup file |
| background | benign | both | 0% | Normal day-to-day activity spread over the whole period |
