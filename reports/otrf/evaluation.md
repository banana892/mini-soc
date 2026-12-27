# Mini SOC evaluation report

Generated automatically by `python -m minisoc.evaluate` from 759272 events in `data/external/otrf`. 99 malicious scenarios, 0 benign.
Nothing here is hand-edited: the misses are what the rules really missed.

## Summary

| Metric | All |
| --- | --- |
| Alerts raised | 113 |
| True-positive / false-positive alerts | 113 / 0 |
| **Precision** (alert level) | not measurable* |
| **Recall** (scenario level) | 46% (46/99) |
| Recall on plain attacks | 46% |
| Recall on evasive attacks | n/a |
| Recall on in-scope techniques | 55% (of 11) |
| Recall, counting only rules with a matching technique | 4% |
| In-scope recall, matching technique only | 36% |
| F1 | n/a |
| Benign scenarios that raised an alert | 0/0 |

\* Every event in this dataset carries an attack label (including the lab machine's normal background noise inside each recording), so every alert counts as a true positive. Only recall is meaningful here.

**Definitions.** A malicious scenario is *detected* if any alert's evidence carries its label. An alert is a *true positive* if its evidence carries a malicious label, otherwise a *false positive*. Recall is per scenario, precision per alert. *In scope* = the scenario's ATT&CK technique equals (or is a sub-technique of) a technique in our rule tags. *Matching technique* = a rule that fired is mapped to the attack's own technique, so detections 'by luck' (an unrelated rule firing on side activity in the recording) are not counted.

## Missed attacks (53)

| Scenario | Category | Split | ATT&CK | In scope | Rule that should catch it | What happened |
| --- | --- | --- | --- | --- | --- | --- |
| SDWIN-190301125905 | attack | external | T1222.001 | no | - | Empire Powerview Add-DomainObjectAcl |
| SDWIN-190301174830 | attack | external | T1003.006 | no | - | Empire DCSync |
| SDWIN-190319020147 | attack | external | T1069.001 | no | - | Empire Net Local Administrators Group |
| SDWIN-190319020729 | attack | external | T1087.001 | no | - | Empire Net Local Users |
| SDWIN-190319021158 | attack | external | T1087.002 | no | - | Empire Net Domain Users |
| SDWIN-190319131123 | attack | external | T1550.002 | no | - | Empire Over-Pass-The-Hash |
| SDWIN-190319145126 | attack | external | T1003.003 | no | - | Rubeus Userland ASKTGT PTT |
| SDWIN-190403133337 | attack | external | T1574.001 | no | - | IKEEXT Remote Service DLL Hijack |
| SDWIN-190518201207 | attack | external | T1069.002 | no | - | Empire Shell Net Domain Admins |
| SDWIN-190518201922 | attack | external | T1112 | no | - | Empire WDigest Downgrade |
| SDWIN-190518202151 | attack | external | T1003.001 | yes | - | Empire Mimikatz LogonPasswords |
| SDWIN-190518203650 | attack | external | T1112 | no | - | Empire Enable RDP |
| SDWIN-190518221344 | attack | external | T1055.001 | no | - | Empire Invoke DLLInjection |
| SDWIN-190518224039 | attack | external | T1069.001 | no | - | Empire Find Local Admin Access |
| SDWIN-190518230752 | attack | external | T1003.004 | no | - | Empire Mimikatz Extract Kerberos Keys |
| SDWIN-190518235535 | attack | external | T1003 | no | - | Empire Mimikatz Backup Keys |
| SDWIN-190519005224 | attack | external | T1049 | no | - | Empire Remote Get Session |
| SDWIN-190625103712 | attack | external | T1003.002 | no | - | Empire Mimikatz SAM Extract Hashes |
| SDWIN-190625133822 | attack | external | T1003.002 | no | - | Empire Reg Dump SAM Hive |
| SDWIN-191027055035 | attack | external | T1003.001 | yes | - | RDP TaskManager LSASS Dump |
| SDWIN-191027223020 | attack | external | T1218.004 | no | - | Covenant ShellCmd InstallUtil |
| SDWIN-191225045202 | attack | external | T1112 | no | - | Empire Invoke InternalMonologue |
| SDWIN-200609225055 | attack | external | T1123 | no | - | MSF Record Mic |
| SDWIN-200722001847 | attack | external | T1547.001 | no | - | Empire Elevated Registry Run Keys |
| SDWIN-200724174200 | attack | external | T1047 | no | - | Covenant Remote WMI Eventing ActiveScriptEventConsumers |
| SDWIN-200805020926 | attack | external | T1003.006 | no | - | Covenant DCSync |
| SDWIN-200805034820 | attack | external | T1021.002 | no | - | Covenant SC.exe Utility Query |
| SDWIN-200806012009 | attack | external | T1021.002 | no | - | Covenant SharpSC Query |
| SDWIN-200806015757 | attack | external | T1021.002 | no | - | Covenant Remote File Copy |
| SDWIN-200806022635 | attack | external | T1021.002 | no | - | Covenant SharpSC Create |
| SDWIN-200806030120 | attack | external | T1021.002 | no | - | Covenant SharpSC Start |
| SDWIN-200806031938 | attack | external | T1021.002 | no | - | Covenant SharpSC Stop Service |
| SDWIN-200806035621 | attack | external | T1047 | no | - | Covenant SharpWMI Exec |
| SDWIN-200806115603 | attack | external | T1021.006 | no | - | Covenant PowerShell Remoting Command |
| SDWIN-200806130039 | attack | external | T1069.002 | no | - | Covenant GetDomainGroup Domain Admins |
| SDWIN-200807103913 | attack | external | T1003.001 | yes | - | Empire Mimikatz Lsadump LSA Patch |
| SDWIN-200916232559 | attack | external | T1210 | no | - | Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 |
| SDWIN-200917174542 | attack | external | T1021.003 | no | - | DCOM ExecuteExcel4macro |
| SDWIN-200918145959 | attack | external | T1021.003 | no | - | DCOM RegisterXLL |
| SDWIN-200921230246 | attack | external | T1003.003 | no | - | Rubeus Elevated ASKTGT CreateNetOnly |
| SDWIN-200922042230 | attack | external | T1003.002 | no | - | Empire Powerdump Extract Hashes |
| SDWIN-201009173318 | attack | external | T1047 | no | - | Covenant Remote WMI Wbemcomn DLL Hijacking |
| SDWIN-201009183000 | attack | external | T1021.003 | no | - | Covenant Remote DCOM Iertutil DLL Hijacking |
| SDWIN-201012183248 | attack | external | T1218 | no | - | Covenant Wuauclt CreateRemoteThread Execution |
| SDWIN-201022042947 | attack | external | T1110.003,T1558.003,T1135,T1021.006 | yes | - | PurpleSharp Active Directory Playbook I |
| SDWIN-201219075059 | attack | external | T1053.005 | yes | - | Remote Scheduled Task Modification |
| SDWIN-210314014019 | attack | external | T1505.003 | no | - | Exchange ProxyLogon SSRF RCE Vuln POC |
| SDWIN-210427020247 | attack | external | T0000 | no | - | Export ADFS Database Configuration Remotely |
| SDWIN-210611210814 | attack | external | T1134.002,T1134.001 | no | - | APT Simulator Cobalt Strike |
| SDWIN-220630130349 | attack | external | T1562.002 | no | - | Disabling Windows Event Logging via Audit Policy Modification |
| SDWIN-220703123711 | attack | external | T1562.002 | no | - | Disabling Process Command Line Logging via Registry Modification |
| SDWIN-220705170038 | attack | external | T1562.002 | no | - | Modifying Security Event Log File Path via Modification of Log Configuration |
| SDWIN-230718151900 | attack | external | T1003.003 | no | - | Dumping NTDS.dit using NTDSutil |

## False positives (0)

None.

## Detected attacks (46)

'Expected rules fired' = whether the rule(s) written for this attack fired (all / some / none / n/a).

| Scenario | Category | Split | ATT&CK | Rules that fired | Technique match | Expected rules fired | Attack |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SDWIN-190319023812 | attack | external | T1547.001 | discovery_burst, encoded_powershell, suspicious_powershell_script | no | n/a | Empire Userland Registry Run Keys |
| SDWIN-190319024742 | attack | external | T1053.005 | scheduled_task_created | yes | n/a | Empire Userland Scheduled Tasks |
| SDWIN-190518182022 | attack | external | T1059.005 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire VBS Execution |
| SDWIN-190518184306 | attack | external | T1546.003 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Elevated WMI Eventing |
| SDWIN-190518200432 | attack | external | T1055.003 | suspicious_powershell_script | no | n/a | Empire PSInject |
| SDWIN-190518210125 | attack | external | T1021.002 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Invoke SMBExec |
| SDWIN-190518210652 | attack | external | T1021 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Invoke PsExec |
| SDWIN-190518211052 | attack | external | T1021.003 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Invoke DCOM ShellWindows |
| SDWIN-190518211456 | attack | external | T1021.006 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Invoke PSRemoting |
| SDWIN-190518213907 | attack | external | T1047 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Invoke Execute MSBuild |
| SDWIN-200721232741 | attack | external | T1218.010 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Regsvr32 Execution |
| SDWIN-200904032946 | attack | external | T1548.002 | encoded_powershell, suspicious_powershell_script | no | n/a | Invoke BypassUAC FodHelper |
| SDWIN-200914080546 | attack | external | T1047 | windows_user_created | no | n/a | Empire Remote WMIC Add User |
| SDWIN-200921001437 | attack | external | T1047 | encoded_powershell, suspicious_powershell_script | no | n/a | Empire Invoke WMI |
| SDWIN-200921175806 | attack | external | T1053.005 | scheduled_task_created, suspicious_powershell_script | yes | n/a | Empire Elevated Scheduled Tasks |
| SDWIN-201017061100 | attack | external | T1220 | security_log_cleared | no | n/a | WMIC Remote XSL Jscript Execution |
| SDWIN-201018195009 | attack | external | T1003.001 | lsass_dump, security_log_cleared | yes | n/a | Lsass Memory Dump via Comsvcs.dll |
| SDWIN-201018225619 | attack | external | T1003.001 | security_log_cleared | no | n/a | Lsass Memory Dump via Syscalls |
| SDWIN-201019002900 | attack | external | T1003.002 | security_log_cleared | no | n/a | SAM Copy via Esentutl VSS |
| SDWIN-201019033054 | attack | external | T1003.004 | security_log_cleared | no | n/a | Psexec Reg LSA Secrets Dump |
| SDWIN-201019224718 | attack | external | T1037.001 | security_log_cleared | no | n/a | Logon Scripts via UserInitMprLogonScript |
| SDWIN-201019232515 | attack | external | T1055 | security_log_cleared | no | n/a | Mavinject Process DLL Injection |
| SDWIN-201020013208 | attack | external | T1056.002 | security_log_cleared | no | n/a | UI Prompt For Credentials Function |
| SDWIN-201021001911 | attack | external | T1562.004 | security_log_cleared | no | n/a | Netsh Open FW Proxy Ports |
| SDWIN-201021204544 | attack | external | T1543.003 | security_log_cleared | no | n/a | Service Modification Fax |
| SDWIN-201021232814 | attack | external | T1518 | security_log_cleared | no | n/a | Internet Explorer Version Discovery |
| SDWIN-201022002145 | attack | external | T1218.001 | security_log_cleared | no | n/a | HH Execution of Local Compiled HTML Payload |
| SDWIN-201022013121 | attack | external | T1218.002 | security_log_cleared | no | n/a | Control Panel Execution |
| SDWIN-201022015432 | attack | external | T1218.003 | security_log_cleared | no | n/a | CMSTP Proxy Execution |
| SDWIN-201022022144 | attack | external | T1218.005 | security_log_cleared | no | n/a | Mshta Javascript GetObject Sct |
| SDWIN-201022025808 | attack | external | T1218.005 | security_log_cleared | no | n/a | Mshta VBScript Execute PowerShell |
| SDWIN-201022035214 | attack | external | T1218.005 | security_log_cleared | no | n/a | Mshta HTML Application (HTA) Execution |
| SDWIN-201023020513 | attack | external | T1218 | security_log_cleared | no | n/a | Register-CimProvider Execute Dll |
| SDWIN-201023023651 | attack | external | T1197 | security_log_cleared | no | n/a | Bitsadmin Download Malicious File |
| SDWIN-201023031210 | attack | external | T1055.002 | security_log_cleared | no | n/a | PurpleSharp PE Injection CreateRemoteThread |
| SDWIN-201026235835 | attack | external | T1055 | security_log_cleared | no | n/a | Process Herpaderping Mimikatz |
| SDWIN-201028191914 | attack | external | T1055 | security_log_cleared | no | n/a | Windows Vault Web Credentials |
| SDWIN-201029001615 | attack | external | T1059 | security_log_cleared | no | n/a | Python HTTP Server |
| SDWIN-201029202324 | attack | external | T1059 | security_log_cleared | no | n/a | SharpView PCRE.NET |
| SDWIN-201102041306 | attack | external | T1059.001 | security_log_cleared | no | n/a | PowerShell HTTP Listener |
| SDWIN-201102163918 | attack | external | T1012 | security_log_cleared | no | n/a | Seatbelt Group User Discovery |
| SDWIN-201219070027 | attack | external | T1053.005 | scheduled_task_created | yes | n/a | Remote Scheduled Task Creation |
| SDWIN-220708104215 | attack | external | T1562.002 | suspicious_powershell_script | no | n/a | Stopping Event Log Service via Modification of Start Up Type |
| SDWIN-220708104300 | attack | external | T1562.002 | suspicious_powershell_script | no | n/a | Stopping Event Log Service after Stopping Depending Services |
| SDWIN-220803205800 | attack | external | T1562.002 | suspicious_powershell_script | no | n/a | Stopping Event Logging via Creation of MiniNt Registry Key |
| SDWIN-230720004300 | attack | external | T1003.003 | encoded_powershell, suspicious_powershell_script | no | n/a | Dumping NTDS.dit using NinjaCopy |

## Per-rule results (24)

| Rule | Alerts | TP | FP | Precision |
| --- | --- | --- | --- | --- |
| suspicious_powershell_script | 53 | 53 | 0 | 100% |
| security_log_cleared | 26 | 26 | 0 | 100% |
| encoded_powershell | 23 | 23 | 0 | 100% |
| scheduled_task_created | 6 | 6 | 0 | 100% |
| discovery_burst | 2 | 2 | 0 | 100% |
| lsass_dump | 2 | 2 | 0 | 100% |
| windows_user_created | 1 | 1 | 0 | 100% |
| base64_decode_exec | 0 | 0 | 0 | n/a |
| brute_force | 0 | 0 | 0 | n/a |
| certutil_download | 0 | 0 | 0 | n/a |
| cron_persistence | 0 | 0 | 0 | n/a |
| download_to_temp | 0 | 0 | 0 | n/a |
| linux_user_created | 0 | 0 | 0 | n/a |
| log_or_history_cleared | 0 | 0 | 0 | n/a |
| password_spraying | 0 | 0 | 0 | n/a |
| pipe_to_shell | 0 | 0 | 0 | n/a |
| reverse_shell | 0 | 0 | 0 | n/a |
| shadow_copy_deletion | 0 | 0 | 0 | n/a |
| shadow_file_access | 0 | 0 | 0 | n/a |
| ssh_authorized_keys_modified | 0 | 0 | 0 | n/a |
| ssh_success_after_brute_force | 0 | 0 | 0 | n/a |
| sudo_denied | 0 | 0 | 0 | n/a |
| sudo_root_shell | 0 | 0 | 0 | n/a |
| windows_success_after_brute_force | 0 | 0 | 0 | n/a |
