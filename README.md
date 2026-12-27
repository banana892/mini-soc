# Mini SOC

A small, local Security Operations Center written in Python. It reads Linux and Windows logs, detects attacks with **Sigma rules** (including **correlation rules**), measures itself honestly against labelled attacks, and gives an analyst a **local web dashboard** to triage alerts. It can also watch the machine it runs on, live.

No Elastic, no Wazuh, no Splunk. One dependency (`pyyaml`); everything else is the Python standard library.

![Alert queue](docs/screenshots/queue.png)

## What it does

| Part | What it does |
|---|---|
| **Parsers** | journald JSON (sshd, sudo), raw auditd logs (multi-record events, hex-encoded arguments) and exported Windows events (flat JSON or `evtx_dump` style) become one common event format |
| **Sigma engine** | A small, readable Sigma implementation: modifiers, wildcards, keyword lists, full condition grammar (`and`/`or`/`not`/`1 of`/`all of them`) |
| **Correlation** | Sigma correlation rules: `event_count` (brute force), `value_count` (password spraying), `temporal_ordered` (successful login *after* brute force), `temporal` |
| **Rules** | 24 alerting rules mapped to MITRE ATT&CK, plus 6 silent base rules that feed the correlations |
| **Simulator** | Writes safe, fake, labelled attack logs: 25 plain attacks, 12 evasive attacks and 17 benign look-alikes, randomized by seed |
| **Evaluation** | Detected, missed and false positives, plus precision and recall, with a held-out test split and multi-seed runs. Also tested on 99 real attack recordings from OTRF Security-Datasets |
| **Dashboard** | Local-only web app: alert queue, evidence timeline, triage status and notes, triage history |
| **Live mode** | Follows this PC's journald (Linux) or PowerShell log (Windows) and raises alerts as they happen |

## Quick start

```bash
pip install -e ".[dev]"            # Python 3.11+
pytest -q                          # 128 tests

python -m minisoc simulate         # write fake labelled logs to data/sim/
python -m minisoc evaluate         # -> reports/evaluation.md
python -m minisoc detect --data data/sim
python -m minisoc dashboard        # http://127.0.0.1:8765/

python -m minisoc live             # watch this PC (Linux: sshd + sudo; Windows: PowerShell; no root/admin needed)
```

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    J[journald<br/>sshd, sudo]
    A[auditd<br/>audit.log]
    W[Windows events<br/>JSON export]
    S[Simulator<br/>labelled fake logs]
  end
  J & A & W & S --> P[Parsers<br/>common event format]
  P --> E[Sigma engine<br/>single-event rules]
  E --> C[Correlation<br/>count / distinct / sequence]
  E --> AL[Alerts]
  C --> AL
  AL --> DB[(SQLite)]
  DB --> D[Dashboard<br/>127.0.0.1 only]
  AL --> EV[Evaluation<br/>vs ground truth]
  EV --> R[reports/*.md]
```

1. **Parsers** (`minisoc/parsers.py`) turn every source into one dictionary format. Login events get normalized fields (`event_action`, `outcome`, `user`, `src_ip`), so one brute-force rule covers SSH and Windows. Vendor fields (`EventID`, `TargetUserName`, …) are kept, so standard Sigma rules still match.
2. **The Sigma engine** (`minisoc/sigma.py`) compiles each rule once into Python closures. Unsupported features fail loudly when the rule loads, instead of silently matching nothing.
3. **The correlation engine** (`minisoc/engine.py`) keeps sliding time windows per group, for example per `(src_ip, user)`. Base rules referenced by a correlation stay silent: one failed login is noise, ten in five minutes is an alert.
4. **Alerts** carry their evidence events (capped at 50) and are stored in SQLite with a fingerprint, so re-running detection never creates duplicates or resets triage.

## Rules

| Area | Rule | ATT&CK |
|---|---|---|
| Linux | sudo denied (not in sudoers / repeated wrong password) | T1548.003 |
| Linux | interactive root shell through sudo | T1548.003 |
| Linux | `/etc/shadow` access | T1003.008 |
| Linux | download piped into a shell | T1059.004 |
| Linux | download into `/tmp`, `/var/tmp`, `/dev/shm` | T1105 |
| Linux | reverse shell command line | T1059.004 |
| Linux | base64-decoded payload piped into a shell | T1140 |
| Linux | cron job created or changed | T1053.003 |
| Linux | local user created / added to `wheel` | T1136.001 |
| Linux | SSH `authorized_keys` modified | T1098.004 |
| Linux | shell history or logs cleared | T1070.002, T1070.003 |
| Windows | PowerShell with an encoded command (also catches a renamed `powershell.exe` via `OriginalFileName`) | T1059.001 |
| Windows | certutil used as a downloader | T1105 |
| Windows | volume shadow copies deleted | T1490 |
| Windows | LSASS memory dump (comsvcs MiniDump, procdump) | T1003.001 |
| Windows | Security log cleared (1102) | T1070.001 |
| Windows | user account created (4720) | T1136.001 |
| Windows | scheduled task created | T1053.005 |
| Windows | suspicious PowerShell script block (4104) | T1059.001 |
| Correlation | brute force: ≥10 failures for one user from one IP in 5 min | T1110.001 |
| Correlation | password spraying: ≥5 different users from one IP in 10 min | T1110.003 |
| Correlation | successful SSH login after brute force | T1110, T1078 |
| Correlation | successful Windows logon after brute force | T1110, T1078 |
| Correlation | burst of ≥5 discovery commands in 2 min | T1033, T1082 |

Every alerting rule has samples it must match and look-alike samples it must not match (`tests/test_rules.py`). A test fails if a rule is added without samples.

## Results

All numbers come from `python -m minisoc evaluate` and are generated, not hand-edited. Full reports: [`reports/evaluation.md`](reports/evaluation.md), [`reports/multiseed.md`](reports/multiseed.md) and [`reports/otrf/evaluation.md`](reports/otrf/evaluation.md).

**How the numbers are defined.** A malicious scenario is *detected* if any alert's evidence carries its label. An alert is a *true positive* if its evidence carries a malicious label. **Recall is per scenario** (was the attack caught at all?); **precision is per alert** (how much of the analyst's queue is real?).

### Simulator, 20 random seeds

Every third scenario of each category is held out as a **test** split that is never looked at while changing rules.

| Metric | All scenarios | Held-out test split |
|---|---|---|
| Precision | 76% ± 1% | 74% ± 2% |
| Recall | 70% | 67% |
| Recall, plain attacks | **100%** | **100%** |
| Recall, evasive attacks | **8%** | **0%** |
| False-positive alerts per run | 9.8 ± 0.6 | 3.2 ± 0.4 |

**Missed.** These are the evasive variants, each showing a real weakness:

| Evasion | Why it was missed | What would fix it |
|---|---|---|
| Slow brute force (one try every 30–90 s) | Fixed 5-minute window | Longer windows; per-account failure baselines |
| Spraying from many IPs; spraying over 30 min | Grouped by source IP; 10-minute window | Group by target host; longer windows |
| `powershell /e …` instead of `-e` | Exact string matching | Sigma `windash` modifier |
| comsvcs `MiniDump` called by ordinal `#24` | Exact string matching | Detect the behaviour: a process opening LSASS (Sysmon event 10) |
| Python reverse shell, `bitsadmin`, `ln -s /dev/null ~/.bash_history`, WMI shadow-copy deletion | Rules know one tool per technique | Behaviour rules: network connections from shells, writes to history paths |
| `curl … \| bash` typed interactively | auditd logs two separate processes, never one command line | Parent/child process correlation |
| systemd timer persistence | No rule exists | A rule for writes to `/etc/systemd/system/` |

**False positives.** These are normal admin work: `sudo -i`, the official Rust installer (`curl | sh`), editing a crontab, onboarding a user, `ssh-copy-id`, an SCCM agent using encoded PowerShell, Google Update creating a scheduled task, the Chocolatey installer. The fix would be allowlists (for example, a parent process of `CcmExec.exe`). **They were deliberately not added**, because tuning rules on the same data used to score them would overstate the results.

### Real attack recordings: OTRF Security-Datasets (99 Windows recordings, 759,272 events)

`python -m minisoc otrf` downloads and converts the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) atomic Windows recordings. Each one is a real lab recording of one ATT&CK technique.

| Metric | Result |
|---|---|
| Recordings with any alert | 46% (46/99) |
| Recordings caught by a rule mapped to the **same technique** | **4%** (4/99) |
| Same, within techniques the rules claim to cover | **36%** (4/11) |

The gap between 46% and 4% is the most interesting finding. Most "detections" were **lucky**:
- The lab clears the event log at **second 0** of every recording, which fires the log-cleared rule 26 times.
- The Empire C2 framework always starts with an encoded PowerShell launcher, which fires the encoded-PowerShell rule even when the recorded technique is something else.

The stricter "same technique" metric was added so these don't count. The rules catch the command-line forms of a technique (comsvcs dump, `schtasks /create`) and miss tools that work in memory, such as Mimikatz inside PowerShell, an LSASS dump through Task Manager, or a dump using direct system calls.

## Dashboard

| Evidence timeline | Investigating an alert |
|---|---|
| ![Successful login after brute force](docs/screenshots/alert-brute-force.png) | ![Reverse shell](docs/screenshots/alert-reverse-shell.png) |

- **The queue** filters by status, severity and free text. Severity is shown by colour *and* as a word.
- **The alert page** shows what the rule detects, its known false positives, ATT&CK links and an evidence timeline. Runs of identical events collapse into one entry ("10 events, 07:18:00 to 07:18:41"), and the moment that matters is highlighted ("The login succeeded.").
- **Light and dark mode.** The button at the top right switches the theme, and the choice is remembered in a cookie.
- **Triage** statuses are New, Investigating, Confirmed attack and False alarm, with a note. Every change is kept in a history.

**Security.** Log data is written by attackers; an SSH username can be `<script>…`.
- Every value is HTML-escaped, *and* a Content-Security-Policy forbids all scripts.
- POST requests need a per-run CSRF token and a same-origin `Origin` header.
- The `Host` header is checked to block DNS rebinding.
- The server binds to `127.0.0.1` only, and this isn't configurable.

All of these have tests.

**Accessibility.** The dashboard has a skip link, landmarks, a named table, a labelled search, and grouped radio buttons with a legend. All text passes WCAG AA contrast (4.5:1) in both themes. Checked through Chrome's accessibility tree; not yet tested with a real screen reader.

## Live mode

```bash
python -m minisoc live              # journald: sshd, sshd-session (OpenSSH 10), sudo
python -m minisoc live --since=-1h  # replay the last hour first
python -m minisoc live --auditd     # also follow audit.log via `sudo tail` (asks for your password)
```

**On Windows**, the same command follows the PowerShell log (event 4104, script blocks), checking for new events every 2 seconds. It needs no administrator rights. `--since` accepts `-30m`, `-1h`, `-2d` or `today`.

- Only the *Suspicious PowerShell script block* rule can fire. The logon and process rules need the Security log or Sysmon, which live mode does not read.
- Unless Script Block Logging is turned on, Windows records only the scripts it finds suspicious itself, so some matching scripts never reach the log.
- PowerShell 7 (`pwsh`) writes to a separate log, which is not followed.
- Expect false positives from tools that run PowerShell in the background with `Invoke-Expression` or `FromBase64String`.

One reader thread per source puts events on a queue, and a single worker feeds the stateful engine, so no locks are needed. Correlation windows that can no longer fire are pruned every 500 events.

It was tested on a real Fedora machine: 12 wrong SSH passwords and then a key login, against a temporary user-level `sshd` on 127.0.0.1. That raised *brute force* and then *successful SSH login after brute force* in real time.

## Bring your own data

Put files in a folder, for example `data/external/mylab/`: `journald.jsonl` (`journalctl -o json`), `audit.log` or `windows.jsonl`. Then label time windows in `labels.csv`:

```csv
start,end,host,scenario,malicious,technique,description
2026-12-28T10:00:00Z,2026-12-28T10:05:00Z,labvm,ART-T1110,true,T1110.001,Atomic Red Team brute force
2026-12-28T11:00:00Z,2026-12-28T11:30:00Z,labvm,admin-work,false,,Normal admin work
```

```bash
python -m minisoc evaluate --data data/external/mylab --out reports/mylab
```

A folder without labels is treated as entirely benign, which measures the false-positive rate on real activity.

Windows export (PowerShell 7):

```powershell
Get-WinEvent -LogName Security -MaxEvents 5000 | ForEach-Object {
  $x = [xml]$_.ToXml()
  $d = [ordered]@{ EventID=$_.Id; TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');
                   Computer=$_.MachineName; Channel=$_.LogName }
  foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  $d | ConvertTo-Json -Compress } | Out-File -Encoding utf8 windows.jsonl
```

`data/` is git-ignored, because real logs contain usernames, hostnames and IP addresses.

## Safety of the simulator

- Nothing is executed: commands are only text in a file.
- Attacker IPs come from the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Hosts are named `sim-*`, and every record carries a `SIM:<scenario>` label.
- Output goes to `data/sim/` only, never to system logs.

Tests enforce all of this.

## Limitations

- **Small, self-designed dataset.** The 54 simulator scenarios were written by the same person as the rules. The OTRF results are the more honest measure.
- **Command-line rules only.** There are no behaviour rules yet (process access, network connections, parent/child process chains), and that is the main reason for the low recall on evasive and real attacks.
- **Partial Sigma support.** It supports the modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cidr` and `exists`, but not `windash`, `base64offset`, `re|i` or placeholders. Correlation conditions support `gte` and `gt` only.
- **Time order.** Correlation assumes events arrive in time order. Batch mode sorts them (two passes, so it streams in about 160 MB of memory even on 759,000 events); live sources are close to ordered already.
- **Not built yet:** live auditd process monitoring (needs root plus an `execve` audit rule) and live logon and process monitoring on Windows.

## Project layout

```
minisoc/
  parsers.py     journald, auditd, Windows -> common event format; time-ordered streaming
  sigma.py       Sigma rule engine (single-event rules)
  engine.py      correlation engine, Engine, batch detect
  simulate.py    labelled attack / evasive / benign scenarios
  evaluate.py    metrics, splits, multi-seed runs, labels.csv, reports
  otrf.py        OTRF Security-Datasets importer
  store.py       SQLite alert store and triage history
  dashboard.py   local web dashboard
  live.py        live mode
rules/           base/, linux/, windows/, correlation/  (Sigma YAML)
tests/           128 tests
reports/         generated evaluation reports
```

## License

MIT, see [LICENSE](LICENSE). The OTRF Security-Datasets are not included in this repository; `python -m minisoc otrf` downloads them from their own project, under their own license.
