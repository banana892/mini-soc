# Mini SOC evaluation report

Generated automatically by `python -m minisoc.evaluate` from 416 events in `data/sim`. 37 malicious scenarios, 18 benign.
Nothing here is hand-edited: the misses are what the rules really missed.

## Summary

| Metric | All | Tune | Test |
| --- | --- | --- | --- |
| Alerts raised | 39 | 27 | 12 |
| True-positive / false-positive alerts | 30 / 9 | 21 / 6 | 9 / 3 |
| **Precision** (alert level) | 77% | 78% | 75% |
| **Recall** (scenario level) | 70% (26/37) | 72% (18/25) | 67% (8/12) |
| Recall on plain attacks | 100% | 100% | 100% |
| Recall on evasive attacks | 8% | 12% | 0% |
| Recall on in-scope techniques | 76% (of 34) | 78% (of 23) | 73% (of 11) |
| Recall, counting only rules with a matching technique | 70% | 72% | 67% |
| In-scope recall, matching technique only | 76% | 78% | 73% |
| F1 | 0.735 | 0.748 | 0.706 |
| Benign scenarios that raised an alert | 9/18 | 6/13 | 3/6 |

**Tune / Test.** Every third scenario of each category is held out as *test*. Rules may only be changed while looking at *tune* results; the *test* column is the honest estimate.

**Definitions.** A malicious scenario is *detected* if any alert's evidence carries its label. An alert is a *true positive* if its evidence carries a malicious label, otherwise a *false positive*. Recall is per scenario, precision per alert. *In scope* = the scenario's ATT&CK technique equals (or is a sub-technique of) a technique in our rule tags. *Matching technique* = a rule that fired is mapped to the attack's own technique, so detections 'by luck' (an unrelated rule firing on side activity in the recording) are not counted.

## Missed attacks (11)

| Scenario | Category | Split | ATT&CK | In scope | Rule that should catch it | What happened |
| --- | --- | --- | --- | --- | --- | --- |
| E01 | evasive | tune | T1110.001 | yes | brute_force | Slow brute force: 10-15 tries, 30-90 s apart |
| E02 | evasive | tune | T1110.003 | yes | password_spraying | Distributed spraying: each account tried from a different IP |
| E03 | evasive | test | T1110.003 | yes | password_spraying | Low-and-slow spraying: 6 accounts, 2-7 min apart |
| E05 | evasive | tune | T1059.001 | yes | encoded_powershell | Encoded command passed with a slash: /e |
| E06 | evasive | test | T1059.006 | no | reverse_shell | Python socket reverse shell (no /dev/tcp, no pty) |
| E07 | evasive | tune | T1059.004 | yes | pipe_to_shell | curl \| bash typed in an interactive shell: auditd sees two separate processes |
| E08 | evasive | tune | T1197 | no | certutil_download | bitsadmin used as downloader instead of certutil |
| E09 | evasive | test | T1070.003 | yes | log_or_history_cleared | History silenced with a symlink to /dev/null |
| E10 | evasive | tune | T1053.006 | no | - | Persistence with a systemd timer (no rule covers this) |
| E11 | evasive | tune | T1490 | yes | shadow_copy_deletion | Shadow copies deleted through WMI in PowerShell |
| E12 | evasive | test | T1003.001 | yes | lsass_dump | comsvcs MiniDump called by ordinal (#24) from a renamed rundll32 |

## False positives (9)

| Scenario | Split | Rules that fired | Benign activity |
| --- | --- | --- | --- |
| B03 | test | sudo_root_shell | Admin opens a root shell with sudo -i |
| B04 | tune | pipe_to_shell | Developer installs Rust with the official curl \| sh script |
| B05 | tune | cron_persistence | Admin edits crontab for nightly backups |
| B06 | test | linux_user_created | IT onboards a new employee account |
| B07 | tune | ssh_authorized_keys_modified | ssh-copy-id installs the owner's own key |
| B08 | tune | log_or_history_cleared | Admin deletes old rotated logs to free disk space |
| B10 | tune | encoded_powershell | SCCM agent runs an encoded PowerShell command |
| B11 | tune | scheduled_task_created | Browser updater registers a scheduled task |
| B15 | test | suspicious_powershell_script | Admin installs Chocolatey with its official iex download script |

## Detected attacks (26)

'Expected rules fired' = whether the rule(s) written for this attack fired (all / some / none / n/a).

| Scenario | Category | Split | ATT&CK | Rules that fired | Technique match | Expected rules fired | Attack |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A01 | attack | tune | T1110.001 | brute_force | yes | all | SSH brute force on root, 10-25 fast tries |
| A02 | attack | tune | T1110.001/T1078 | brute_force, ssh_success_after_brute_force | yes | all | SSH brute force on 'admin', then the password is guessed |
| A03 | attack | test | T1110.003 | password_spraying | yes | all | SSH password spraying, 5-9 accounts once each |
| A04 | attack | tune | T1110.001/T1078 | brute_force, windows_success_after_brute_force | yes | all | RDP brute force on Administrator, then a successful RDP logon |
| A05 | attack | tune | T1110.003 | password_spraying | yes | all | Windows password spraying over SMB, 5-8 accounts |
| A06 | attack | test | T1059.004 | reverse_shell | yes | all | Bash reverse shell over /dev/tcp |
| A07 | attack | tune | T1059.004 | pipe_to_shell | yes | all | Payload downloaded and piped into bash (one sh -c) |
| A08 | attack | tune | T1105 | download_to_temp | yes | all | Tool downloaded into /dev/shm |
| A09 | attack | test | T1140 | base64_decode_exec | yes | all | Base64-hidden command decoded into bash |
| A10 | attack | tune | T1003.008 | shadow_file_access | yes | all | Password hashes copied with sudo |
| A11 | attack | tune | T1053.003 | cron_persistence | yes | all | Cron job installed for persistence |
| A12 | attack | test | T1136.001 | linux_user_created | yes | all | Backdoor account created and added to wheel |
| A13 | attack | tune | T1098.004 | ssh_authorized_keys_modified | yes | all | Attacker key appended to authorized_keys |
| A14 | attack | tune | T1070.003 | log_or_history_cleared | yes | all | Shell history deleted |
| A15 | attack | test | T1548.003 | sudo_denied | yes | all | Low-privilege web account tries sudo |
| A16 | attack | tune | T1033/T1082 | discovery_burst | yes | all | Rapid discovery right after a break-in |
| A17 | attack | tune | T1059.001 | encoded_powershell, suspicious_powershell_script | yes | all | Encoded PowerShell download cradle |
| A18 | attack | test | T1105 | certutil_download | yes | all | certutil used as a downloader |
| A19 | attack | tune | T1490 | shadow_copy_deletion | yes | all | Ransomware deletes shadow copies |
| A20 | attack | tune | T1003.001 | lsass_dump | yes | all | LSASS dumped with comsvcs MiniDump |
| A21 | attack | test | T1070.001 | security_log_cleared | yes | all | Security event log cleared |
| A22 | attack | tune | T1136.001 | windows_user_created | yes | all | Backdoor Windows account created |
| A23 | attack | tune | T1053.005 | scheduled_task_created | yes | all | Scheduled task for persistence |
| A24 | attack | test | T1033/T1082 | discovery_burst | yes | all | Windows discovery burst |
| A25 | attack | tune | T1548.003 | sudo_root_shell | yes | all | Root shell opened with stolen sudo rights |
| E04 | evasive | tune | T1059.001/T1036.003 | encoded_powershell | yes | all | Renamed powershell.exe (svchost-like name) with an encoded command |

## Per-rule results (24)

| Rule | Alerts | TP | FP | Precision |
| --- | --- | --- | --- | --- |
| encoded_powershell | 3 | 2 | 1 | 67% |
| linux_user_created | 3 | 2 | 1 | 67% |
| cron_persistence | 2 | 1 | 1 | 50% |
| log_or_history_cleared | 2 | 1 | 1 | 50% |
| pipe_to_shell | 2 | 1 | 1 | 50% |
| scheduled_task_created | 2 | 1 | 1 | 50% |
| ssh_authorized_keys_modified | 2 | 1 | 1 | 50% |
| sudo_root_shell | 2 | 1 | 1 | 50% |
| suspicious_powershell_script | 2 | 1 | 1 | 50% |
| brute_force | 3 | 3 | 0 | 100% |
| discovery_burst | 2 | 2 | 0 | 100% |
| password_spraying | 2 | 2 | 0 | 100% |
| base64_decode_exec | 1 | 1 | 0 | 100% |
| certutil_download | 1 | 1 | 0 | 100% |
| download_to_temp | 1 | 1 | 0 | 100% |
| lsass_dump | 1 | 1 | 0 | 100% |
| reverse_shell | 1 | 1 | 0 | 100% |
| security_log_cleared | 1 | 1 | 0 | 100% |
| shadow_copy_deletion | 1 | 1 | 0 | 100% |
| shadow_file_access | 1 | 1 | 0 | 100% |
| ssh_success_after_brute_force | 1 | 1 | 0 | 100% |
| sudo_denied | 1 | 1 | 0 | 100% |
| windows_success_after_brute_force | 1 | 1 | 0 | 100% |
| windows_user_created | 1 | 1 | 0 | 100% |
