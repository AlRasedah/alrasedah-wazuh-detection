# Sysmon false-positive audit (2026-12-12)

Scope: `sysmon/sysmon_config.xml` and its companion rules `rules/0910-sysmon_enhanced_rules.xml`.

Most of the noise had three causes:

1. **Substring matches that hit almost everything.** Examples: `ls;dir`, `http`, `Desktop`, `Video`, `tor.exe`, and port lists matched with `contains`.
2. **Whole-tree includes.** Examples: every file under `C:\Windows\`, every value under `HKLM\...\Services`, every named pipe, and every .NET or Office DLL load.
3. **Alerts on routine access masks.** LSASS opened with `0x1410` raised level 12. The correlation rule then escalated a single benign agent to level 14.

All changes below have been applied. Line numbers refer to the file before the change.

## Wazuh alert-level false positives (rules/0910)

| Rule | Problem | Fix |
|------|---------|-----|
| 102301 (L12) | `0x1410` and `0x40` are the masks that AV, EDR, backup and monitoring agents use on LSASS all day. Any agent outside System32 raised a level-12 alert. | Restricted to masks that allow dumping or writing (`0x1438`, `0x143a`, `0x1f0fff`, `0x1f1fff`, `0x1f3fff`, `0x1fffff`). Defender, MDE and MRT are excluded. A read mask from an unusual path is still caught by 102302. |
| 102349 (L14) | With `frequency=2` and only `same_field` set, one agent touching LSASS twice in 15 minutes escalated to level 14. | Added `<different_field>win.system.eventID</different_field>`, so the indicators must come from different event types (for example LSASS access plus a `reg save`, or a raw disk read). |
| 102300 (L13) | Fired on any LSASS access by powershell, pwsh, taskmgr or werfault, which includes admin `Get-Process` scripts. | Also requires `dbghelp`, `dbgcore` or `comsvcs` on the call stack, meaning a real dump. |
| 102302 (L10) | The SCCM client (`C:\Windows\CCM`) and the MDE platform in ProgramData triggered it. | Both paths are excluded. |
| 102333 (L12) | Defender's engine runs from `C:\ProgramData\...\Platform\<ver>\MsMpEng.exe`, which matched the "user-writable path" regex. | That exact path is excluded, in the rule and in the Sysmon event 8 config. |
| 102334 (L12) | Every raw disk read by Windows servicing, feature upgrades (`$WINDOWS.~BT`), SCCM, 32-bit system tools or the `System` process raised an alert. These alerts also fed 102349. | Those images are excluded at the source (Sysmon event 9). |
| 102335 (L10) | Process tampering fired for Chrome, Edge (when installed under Program Files) and WebView2. | Those images are excluded in Sysmon event 25. |
| 102336 (L12) | Retention jobs deleting `Archive-*.evtx` looked like log destruction. | `Archive-*.evtx` deletions are excluded. |
| 102338 (L8) | Server Manager, the SCCM client and the SCOM/MMA agent host PowerShell legitimately. | These are excluded by full path. `w3wp.exe` still alerts, because a webshell looks exactly like this. |
| 102341 (L10) | MSBuild writes PE files on every build. `rundll32` extracts MSI custom-action DLLs to `MSI*.tmp-\`. | `msbuild` is removed from the rule, and MSI temp extraction and DriverStore paths are excluded. |

## Sysmon config: event volume and misleading technique tags

### Event 1 ProcessCreate
- **L201 `CommandLine contains any ls;dir`**: matched every Chromium or Electron child process (`--user-data-dir`, `--metrics-dir`) and any word containing "ls", and tagged them all as T1083. Removed. `cmd.exe` and PowerShell are already logged in full.
- **L370 `contains http` and L371 `contains replace`**: tagged every URL launch, updater and crashpad handler as T1027 Obfuscation. Removed. Download cradles are still covered by the `Net.WebClient`, `Invoke-WebRequest` and similar list.
- **L289 `contains cbd`**: a typo for `cdb.exe`. As written, it matched GUIDs and hashes in command lines. Replaced with `OriginalFileName is cdb.exe`.
- L152 `bcedit` (typo, never matched): corrected to `bcdedit`.

### Event 3 NetworkConnect
- **L971 `SourcePort contains any 445;389;...`**: `contains` matched any ephemeral port with those digits (54450, 38912, ...), about 1.5% of all connections, and tagged them as AitM. Changed to `is any`.
- **L1002 `contains tor.exe`**: matched `Monitor.exe`, `Collector.exe`, `ds_monitor.exe` and similar names. Changed to `end with \tor.exe`.
- **L853 port 5353**: mDNS traffic from every Windows host and every Chromium browser. Removed.
- **L1004 port 4500**: IPsec NAT-T, which every IPsec VPN client sends constantly. Removed.
- **L953–954 ports 3128 and 8080**: if your proxy runs on one of these, every web request was logged. Removed.
- **L927 `contains notepad.exe`**: matched the Windows 11 Store Notepad's telemetry. Now limited to the System32 and SysWOW64 binaries.
- Defender and MDE platform binaries in ProgramData were logged on every cloud lookup because of the `begin with C:\ProgramData` include. They are now excluded. Those folders are ACL-protected.

### Event 7 ImageLoad (largest volume source)
- **L1091–1118**: `clr`, `clrjit`, `mscoree*` and `mscorlib` loads by any image outside `Microsoft.NET` meant 5–7 events for every .NET process start, each tagged "Process Injection". Now only CLR loads into unmanaged hosts are logged: rundll32, regsvr32, mshta, script hosts, notepad, werfault, dllhost, explorer, spoolsv, lsass and similar (the execute-assembly pattern).
- **L1133–1156**: Office loading `combase`, `coml2`, GAC assemblies or `clr` happens on every Office start and every Teams add-in load. Removed. VBA, WMI and OUTLVBA loads are kept.
- **L1179–1185**: seven PowerShell assemblies were logged for every PowerShell start. Only `System.Management.Automation` is kept, and Windows PowerShell and ISE loading their own engine are excluded. Unmanaged PowerShell in other processes is still logged.
- **L1195–1213, DLL side-loading**: `\appdata\`, `\temp\` and `c:\programdata\` matched every per-user app and the Defender AMSI provider (`MpOav.dll`) in every process. `Public`, `Documents`, `Music` and `Video` were unanchored substrings: `Video` matched the Movies & TV app, and `Public` matched Visual Studio's `PublicAssemblies`. Loads from these user-writable paths are now logged only when the DLL is **unsigned**. Network-share (`\\`, `admin$`, `c$`) and odd Windows folder loads are still logged unconditionally.
- **L1186 print drivers**: every print job was logged. Now only unsigned drivers (the PrintNightmare pattern).
- **L1217 `urlmon.dll`** (loaded by nearly every GUI process) and **L1220 `wmiutils.dll`**: now only logged when loaded by LOLBins or Office.

### Event 10 ProcessAccess
- **L1470 `SourceImage contains \AppData\`**: every per-user app (user-installed Chrome, Slack, Zoom, VS Code) opening any process was logged and tagged as masquerading. This is also the event the "explorer accessed, possible injection" detections key on. It now requires a write or thread-capable mask, and a target outside AppData, so apps spawning their own children no longer match.
- **L1443 `UNKNOWN` call-trace rule**: JIT runtimes (.NET, Java, V8) always show `UNKNOWN` frames. The read-only masks `0x1410` and `0x1010` were removed. Write and full-access masks are kept.
- **L1399 `TargetImage contains Desktop`**: matched "Telegram Desktop", "Docker Desktop" and similar apps. Now `C:\Users\...\Desktop\` only.
- **L1474 SMA call trace**: 32-bit PowerShell and ISE are now excluded alongside 64-bit PowerShell.

### Event 11 FileCreate
- **L1878–1880 `begin with C:\Windows\`, System32 and SysWOW64**: logged every file written anywhere under Windows (logs, SoftwareDistribution, ServiceProfiles, WMI repository, and so on), all tagged T1574.010. Replaced with "DLL written to System32 or SysWOW64". Targeted Windows paths stay: Tasks, drivers, GroupPolicy scripts, wbem, CodeIntegrity, `Windows\Temp`, and `.exe` and `.sys` anywhere. TrustedInstaller writes into System32 are excluded.
- **L1877 `contains \Startup`**: matched PowerShell's `StartupProfileData-NonInteractive`, written on every run, and `wdi\LogFiles\StartupInfo`. Removed, because `\Start Menu` already covers the Startup folder.
- **L1783 `contains Desktop`**: matched every `desktop.ini`. Now `C:\Users\...\Desktop\` only.
- **L1870 `.pyc`**: Python bytecode caches. Removed. `site-packages`, `__pycache__` and `node_modules` are now excluded, which stops pip and npm installs from writing thousands of `.py` and `.js` events.
- WMI repository files (`wbem\Repository\`) are excluded.
- L1837 `.*proj`: dead, because Sysmon has no wildcards. Removed.

### Events 12–14 Registry
- **L2454 `begin with HKLM\SYSTEM\CurrentControlSet\Services`**: every service runtime value (NLA, DHCP, Dnscache, EventLog, VSS) was logged. Removed. The service persistence values are still covered: `ImagePath`, `ServiceDll`, `Start`, the Defender service Start=4 rules and Sysmon's own service.
- **L2368–2369 COM hijack (`Software\Classes\CLSID`)**: this matched HKLM installer and Office C2R registrations, but **missed per-user hijacks**, because Sysmon writes those as `HKU\<SID>_Classes\CLSID\...`. Now matches `_Classes\CLSID\` plus `InprocServer32` or `LocalServer32`.
- **L2644–2645 `contains all HKU;Environment`**: matched `Volatile Environment`, which is written about 15 times at every logon and RDP connect. Removed, because `\Environment\` already covers the UACMe `windir` abuse.
- **L2407 `contains Identities`**: Office writes `Common\Identity\Identities` on every launch. The rule targeted Outlook Express 95/98. Removed.
- **L2430–2431 RecentDocs `.docx` and `.xlsx`**: written on every document open, with no detection value. Removed.
- **L2424 Office `server cache`**: written on every SharePoint or OneDrive document open. Removed.
- **L2624 `SystemCertificates\CA\Certificates`**: Windows caches intermediate CAs here during normal TLS chain building. Removed. Root store additions (the actual T1553.004) are still logged.
- **L2481–2529 CapabilityAccessManager**: the location, contacts, bluetooth, usb and HID entries were written by `svchost`, so the per-app excludes never applied. Removed. Webcam and microphone are kept, but only for non-packaged apps outside Program Files.
- **L2615 NetworkList Profiles**: written on every network connect. Now only `\Category` changes (Public to Private).
- Lsa excludes used `end with <key>`, but the target is a *value* path, so they never matched. Changed to `begin with <key>\`. Also added `Lsa\LsaPid` (written at boot), `Services\VSS\Diag\` (written on every backup), `\OpenWithList\` values, and the Teams Outlook add-in `LoadBehavior` rewrite.
- L2385–2386 `\Service\EventLog` (typo, never matched): corrected to `\Services\EventLog\`.

### Events 15, 17/18, 9, 8, 25
- **Event 15 (Mark-of-the-Web hash)**: `contains Users`, `AppData`, `Temp` and `ProgramData` hashed every alternate data stream in every profile. Replaced with `\Downloads\` plus risky extensions (`.zip`, `.iso`, `.img`, `.vhd(x)`, `.js(e)`, `.wsf`, `.msi`, `.scr`, `.one`, `.docm`, `.xlsm`). The existing `.exe`, `.dll`, script and Outlook rules are unchanged.
- **Pipes, L2827 `PipeName begin with \` + CreatePipe**: logged every pipe, including thousands of browser `mojo` pipes. Now logged only for processes outside Program Files and Windows, and for LOLBin hosts (rundll32, regsvr32, mshta, msbuild, script hosts, and similar). The named-pipe signature list (`postex_`, `msagent_`, `PSEXESVC`, ...) is unchanged.
- Events 9, 8 and 25: see the 102334, 102333 and 102335 rows above.

## Not changed: candidates to tune per environment

These are noisy in some environments but are a policy decision. Allowlist them with a level-0 child rule in Wazuh rather than removing them from the config.

- 102309 remote-access tools: allowlist your sanctioned RMM tool, for example AnyDesk or ScreenConnect.
- 102314 PowerShell download cradle (L8): RMM and Intune scripts use `Invoke-WebRequest`. Allowlist by parent image or user.
- Event 1: all `netsh`, `findstr`, `where`, `ping` and `ipconfig` runs are logged. Hardware utilities poll `netsh wlan show` every few seconds.
- Event 3: per-user apps in AppData, Java, `mmc.exe` (admin RSAT consoles) and port 22 traffic (git over SSH).
- Event 7: `amsi.dll`, `taskschd.dll`, `vbscript.dll` and `scrrun.dll` loads by non-PowerShell processes.
- Event 22 DNS logs everything except the exclusion list. This is volume, not alerts.

## Coverage gaps noticed (not false positives)

- ProcessAccess excludes `WmiPrvSE.exe` as a source entirely, and CreateRemoteThread excludes `svchost.exe` entirely.
- ProcessCreate excludes every child of `svchost.exe -k localSystemNetworkRestricted` (L758).
- FileCreate excludes PowerShell writing any `.dll` to `AppData\Local\Temp` (L2184).
- The `\srvsvc` and `\winreg` pipe includes are overridden by excludes of the same names (exclude wins). The Adobe pipe exclude `begin with \com.adobe.reader.rna.;\mojo` uses a `;` list that `begin with` does not support.
- Registry excludes `\UserChoice\ProgId` and `\UserChoice\Hash`, which is where file-association hijacks show up.

## Validation

- Both files parse as XML. Before deploying, run `sysmon64.exe -c sysmon_config.xml` on a test host and `/var/ossec/bin/wazuh-logtest -t` on the manager.
- The changed rule regexes were checked against benign and malicious sample paths for 102300, 102301, 102302, 102333, 102336, 102338 and 102341.
- The Sysmon changes have **not** been run on a live host from this repo. Compare event-per-second figures per event ID for a day before and after rollout.
