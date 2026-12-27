# Session summary: 27 December 2026

Two features were added to Mini SOC and merged into `main`: **live mode on Windows** and a **light/dark theme for the dashboard**. Three bugs were fixed along the way. The test suite grew from 116 to 128 tests, and all of them pass.

| Pull request | What it did | Checks |
|---|---|---|
| [#1 Add Windows live mode](https://github.com/banana892/mini-soc/pull/1) | `python -m minisoc live` works on Windows | Passed, merged |
| [#2 Add light and dark mode to the dashboard](https://github.com/banana892/mini-soc/pull/2) | Theme switch, and a fix for saving triage | Passed, merged |

## 1. Setup

- Signed in to GitHub with the GitHub CLI, cloned the repo and moved it to `D:\mini-soc`.
- Installed the project in its own environment (`.venv`, Python 3.14). All 116 original tests passed.
- Generated the simulated logs and ran detection on them: 39 sample alerts for the dashboard.

## 2. Windows live mode (PR #1)

Live mode only worked on Linux. A first trial with a temporary script showed that a real alert could be raised from the Windows PowerShell log, so it was built into the project.

**Added** (mainly in `minisoc/live.py`)
- Follows the PowerShell log (event 4104, script blocks), checking every 2 seconds. No administrator rights needed.
- `--since` accepts `-30m`, `-1h`, `-2d` or `today`, to replay recent events first.
- 8 new tests. Two of them need a real Windows log, so GitHub's Linux checks skip them.

**Bug fixed**
- The new log reader kept running if mini-soc was force-closed. It now exits by itself. (Found and fixed before the merge.)

**Checked on a real Windows 11 PC:** a harmless script raised an alert, and Ctrl+C stopped live mode cleanly.

**Limits**
- Only the *Suspicious PowerShell script block* rule can fire. Logon and process rules need the Security log or Sysmon.
- Unless Script Block Logging is turned on, Windows records only the scripts it finds suspicious itself.
- PowerShell 7 uses a separate log, which is not followed.
- It can be noisy. Replaying one hour gave 39 alerts: 38 came from one desktop app's own PowerShell commands, and one was a test. The rule was not tuned, in line with the README's approach.

## 3. Evaluation on real attack recordings (OTRF)

Run before PR #1 was committed, to confirm that detection had not changed. The results were **identical** to the published report:

| Metric | Result |
|---|---|
| Recordings / events | 99 / 759,272 |
| Recordings with any alert | 46% |
| Caught by a rule for the same technique | 4% |
| Same, within techniques the rules claim to cover | 36% |

The simulator report was identical too. OTRF tests the detection rules on recorded files; it does not test live mode.

## 4. Dashboard: light and dark mode (PR #2)

**Added** (mainly in `minisoc/dashboard.py`)
- A **Dark mode / Light mode** button at the top right. It returns to the same page and remembers the choice in a cookie for a year. Light is the default.
- It uses no scripts, so the dashboard still blocks all of them. It has the same protection against forged requests as the triage form.
- 4 new tests, including one that checks text contrast in both themes.

**Bugs fixed** (both were there before this session)
- **Saving triage failed in the browser** with "Cross-origin request refused". The page's `Referrer-Policy: no-referrer` made browsers send `Origin: null`, which the dashboard refuses. It now sends `same-origin`; the origin check itself is unchanged.
- The amber "Medium" text on closed alerts was 4.41:1 in light mode. It now meets the 4.5:1 contrast the README promises.

## How to run it on Windows

Run these from the project folder:

```powershell
.\.venv\Scripts\python.exe -m minisoc dashboard   # http://127.0.0.1:8765/
.\.venv\Scripts\python.exe -m minisoc live        # Ctrl+C to stop
.\.venv\Scripts\python.exe -m pytest -q           # 128 tests
```

## Possible next steps

- Take new README screenshots; the current ones show the old dashboard header.
- Run the GitHub checks on Windows too, so the two Windows-only tests run there.
- Read the Security log or Sysmon in live mode, so logon and process rules work on Windows.
- Reduce false alarms from trusted background tools.
