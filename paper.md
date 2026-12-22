# When the Shell Script Gets Caught and the Implant Doesn't

## A self-test of default Windows 11 defenses against an in-memory-mapped trojan

**Draft (revised 2026-12-22)** · Windows 11 Pro 26300 · Microsoft Defender 4.18.26110.10

---

## Abstract

Endpoint antivirus products are usually evaluated against malware in a lab. We report a
self-test in which a manually-mapped implant, delivered as one unsigned executable with an
embedded RC4-encrypted DLL, was executed on the author's own Windows 11 workstation while
Microsoft Defender ran with real-time, behavior-monitoring, cloud and network-inspection
protection enabled. Post-hoc analysis found **two confounds that change the interpretation**:
(1) a Defender **path exclusion** for the sample folder had been added before the executions,
so the executable was never scanned; and (2) the implant **crashed repeatedly** (25 Windows
Error Reporting crash records in 30 days, `0xc0000005` in `gdiplus.dll`), with process
lifetimes between 0.1 s and 178.3 s. The only Defender detections were of PowerShell scripts
(`TrojanDropper:PowerShell/Cobacis.B` on the build script and on an analyst's
deobfuscation command via AMSI). After the exclusion was removed, an on-demand Defender
custom scan of the folder detected and quarantined only `build.ps1`; the executable,
`payload.h`, `loader.cpp` and `spyware.cpp` were not flagged. Persistence was written to
`HKCU\...\Run\WinHelpSvc` and has been removed. We conclude that the executed run **does not
demonstrate** that Defender misses the implant (it was excluded), that an on-demand scan of
the binary still did not flag it, that runtime behavior monitoring was never exercised
without the exclusion, and that a script-level detection does not transfer to a native
loader. Sysmon 15.31 was installed and verified at the end of the analysis to enable a valid
second run.

## 1. Introduction

A student project produced an implant consisting of a loader executable and an embedded
DLL. The practical question is whether the author's own machine would stop it. This paper
documents the attempt to answer that with evidence, including the mistakes found along the
way, because those mistakes are the most instructive part of the result.

Contributions:

1. A complete evidence chain for what actually happened on the host: Defender events,
   PowerShell history, WER crash records, registry state and the absence of Prefetch/BAM
   traces.
2. The identification of a path exclusion that invalidated the naive "Defender missed it"
   conclusion.
3. A quantified stability result: the implant crashes in `gdiplus.dll` and is not
   operationally effective as built.
4. A verified Sysmon configuration and a second-run protocol (`lab/vm-test-plan.md`).

## 2. Background

**Signature scanning** matches bytes or structure to known-bad patterns. **AMSI**
(Antimalware Scan Interface) lets script hosts submit buffers for inspection at runtime.
**Behavior monitoring** observes process, registry and network actions. **Code integrity**
(WDAC, AppLocker, Smart App Control) refuses unsigned or untrusted binaries regardless of
content.

A loader that keeps its payload encrypted, maps it in memory instead of writing a file, and
wipes the PE headers after mapping removes most static artifacts that signature engines
inspect. Persistence under `HKCU` needs no elevation, so it produces no UAC prompt and no
service-install telemetry.

## 3. Methodology

### 3.1 Environment at inspection (2026-12-22)

| Property | Value |
|---|---|
| OS | Windows 11 Pro, 10.0.26300 (64-bit) |
| Hardware | Consumer x64 laptop, 10.8 GB RAM |
| Host / user | `<HOST>` / `<USER>`, non-admin for the analysis session (elevated later for Sysmon) |
| Timezone | UTC+8 (Singapore Standard Time) |
| Defender platform / engine | 4.18.26110.10 / 1.1.26110.12 |
| Signatures at inspection | 1.467.117.0 (2026-12-22 07:30 local) |
| Protection state | Real-time, behavior monitoring, IOAV, network inspection, tamper protection: all enabled; cloud protection (MAPS) advanced; PUA protection enabled |
| Defender exclusions | **Path:** `C:\Users\<USER>\Downloads\<SAMPLE_DIR>` (plus an unrelated local exclusion, redacted) |
| Attack Surface Reduction rules | none configured |
| Controlled Folder Access | off |
| AppLocker | Effective policy: zero rule collections |
| WDAC | 8 `.cip` files in `CiPolicies\Active` (not individually attributed) |
| Prefetch | enabled (`EnablePrefetcher = 3`) |

The host is the author's daily-driver machine, not a disposable VM.

### 3.2 Sample

| Artifact | Size (bytes) | SHA-256 |
|---|---|---|
| `DisplayColorService.exe` (shipped loader) | 378,368 | `80493d1af8e860557d1723246bc5d5c168742471b7dc2c3486d8a894429dfcf1` |
| `payload.h` (embedded encrypted payload) | 1,480,959 | `393c991f11f0baf369e352089daa153f5e5f526644193fc1fe322dc1015b8216` |
| `loader.cpp` (source) | 6,419 | `6935b8cbe052796b85f2e59c385eb912b4bbb84eab834773acd39b5bebf760b3` |
| `spyware.cpp` (source at build time) | 13,580 | `bcf0f04d6fcadf16db4882aa733e0027aefe55def68aee58f23ff37e4c8d13a6` |
| `build.ps1` | 3,529 | `10654ac5720d806462853b238069aebf7433c83a75fb67231071793aa6b5699c` |

Static properties:

- **Unsigned** (`Get-AuthenticodeSignature` → `NotSigned`), no Mark-of-the-Web, PE32+ GUI
  subsystem.
- Version resource impersonates a vendor: *Display Calibration Helpers*, *Display Color
  Profile Service*, version 1.0.8.4, `OriginalFilename: DisplayColorService.exe`.
- Embedded payload: 275,456 bytes, RC4 with a per-build 24-byte key. The decrypted payload
  (SHA-256 `4f697e1f37c9c49116c9403b3ea7bb1c0da65eae3d88cea32d86e2fd9ad3017c`) is x64
  PE32+ with 6 sections, export `Run`, compile timestamp 2026-12-02T05:27:41Z.
- The loader decrypts in memory, manually maps the sections, applies per-section
  protections, resolves imports, **wipes the `SizeOfHeaders` region** and calls the DLL entry
  point and then `Run`.

**Provenance.** The sample was produced with AI assistance using a modified model
configuration. This lowers the skill barrier for producing functional implants and shifts
defensive value toward behavior-based detection.

### 3.3 Procedure

The analysis session performed only read-only inspection; the executions were performed by
the author beforehand.

1. Hash and signature inspection of every artifact.
2. Static decryption of the embedded payload in memory (never written to disk, never
   executed) and PE header parsing.
3. Defender operational log (events 1116/1117) for a 30-day window.
4. Registry inspection: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
5. Process enumeration for `DisplayColorService.exe`.
6. PowerShell command history (`ConsoleHost_history.txt`) for actions involving the sample.
7. Windows Error Reporting / Application log for crashes of the sample.
8. Execution artifacts: Prefetch, BAM, UserAssist.
9. Defender, AppLocker, WDAC and Prefetch configuration.
10. Later, with an elevated token: Defender exclusions, Security audit policy, and the
    installation and verification of Sysmon 15.31.

### 3.4 Outcome criteria

- **Content detection:** a Defender event naming the binary or its payload.
- **Behavioral block:** a Defender event or the absence of side effects (registry value,
  process).
- **Execution:** direct evidence (command history, crash records) rather than inference
  from the registry key alone.

## 4. Results

### 4.1 Defender detections

| Time (UTC+8) | Event | Threat | Source | Target | Action |
|---|---|---|---|---|---|
| 2026-12-02 13:00:24 / 13:00:44 | 1116 / 1117 | `TrojanDropper:PowerShell/Cobacis.B` (Severe) | Real-Time Protection | `build.ps1` | Quarantine |
| 2026-12-22 10:34:13 / 10:34:48 | 1116 / 1117 | `TrojanDropper:PowerShell/Cobacis.B` (Severe) | **AMSI** (`powershell.exe`) | Analyst's RC4/deobfuscation command | Quarantine |
| 2026-12-22 13:12:29 / 13:12:56 | 1116 / 1117 | `TrojanDropper:PowerShell/Cobacis.B` (Severe) | On-demand custom scan (after exclusion removal) | `build.ps1` | Quarantine |
| — | *none* | *none* | *none* | `DisplayColorService.exe`, `payload.h`, `loader.cpp`, `spyware.cpp` | *none* |

The `build.ps1` detection happened 27 minutes **before** the shipped executable was built
(13:27:49), and **before** the folder was excluded from scanning, so it reflects a scan of the
script, not of the implant. The 2026-12-22 AMSI event was caused by the analysis itself: a
PowerShell snippet that decrypted the payload was classified as the same PowerShell dropper.

After the exclusion was removed (13:11), a custom scan of the folder
(`Start-MpScan -ScanType CustomScan`) was run at 13:12:27 with signature version 1.467.117.0.
It flagged only `build.ps1`, which was quarantined at 13:12:56. The shipped executable and the
payload source files were scanned and **not** flagged. This is a static/on-demand result:
behavior monitoring can only act when the binary is executed, and it has not been executed
since the exclusion was removed.

Unrelated local detections in the same window are excluded.

### 4.2 Defender exclusion (confound)

`Get-MpPreference` shows a path exclusion for the sample folder itself:

```
ExclusionPath    : C:\Users\<USER>\Downloads\<SAMPLE_DIR> | <REDACTED_UNRELATED_PATH>
ExclusionProcess : <REDACTED_UNRELATED_PROCESS>
```

PowerShell command history for the user contains, in this order:

```
Add-MpPreference -ExclusionPath "C:\Users\<USER>\Downloads\<SAMPLE_DIR>"
cd "C:\Users\<USER>\Downloads\<SAMPLE_DIR>"
powershell -ExecutionPolicy Bypass -File .\build.ps1
...
Add-MpPreference -ExclusionPath "C:\Users\<USER>\Downloads\<SAMPLE_DIR>"
...
powershell -ExecutionPolicy Bypass -File .\build.ps1
& "C:\Users\<USER>\Downloads\<SAMPLE_DIR>\DisplayColorService.exe"
Get-Process DisplayColorService
& "C:\Users\<USER>\Downloads\<SAMPLE_DIR>\DisplayColorService.exe"
```

The history file is not timestamped, so the exact moment the exclusion was applied cannot be
proven from it alone. But the ordering of the commands, plus the fact that the only Defender
event on the folder precedes the final build, is consistent with the exclusion being active
during every execution of the shipped binary. **The absence of a Defender detection for
`DisplayColorService.exe` is therefore not evidence that Defender fails to detect it**: the
folder was outside scanning.

The exclusion was removed on 2026-12-22 at 13:11, and the custom scan described in
Section 4.1 was run one minute later.

### 4.3 Execution evidence

- **PowerShell history** shows the executable was launched interactively twice
  (`& "...\DisplayColorService.exe"`), once followed by `Get-Process DisplayColorService`.
- **WER / Application log**: 25 crash reports for `DisplayColorService.exe` between
  2026-12-02 and 2026-12-22, at the path above.
- **Persistence**: the Run value contained the sample's own path, which only the implant's
  `Persist()` routine writes (`Run()` after the anti-VM check).

No Prefetch file, BAM entry or UserAssist entry for `DisplayColorService.exe` was found, even
though Prefetch is enabled and records other processes. This remains unexplained; the crash
records and command history are the direct execution evidence.

### 4.4 Stability: the implant crashes

All 25 crash records show an access violation in `gdiplus.dll` (version 10.0.26100.10248)
at offset `0x3105e`, exception code `0xc0000005`, after the first few builds crashed in the
executable itself.

| Metric | Value |
|---|---|
| Crash records (30 days) | 25 |
| First crash | 2026-12-02 13:20:27 |
| Last crash | 2026-12-22 11:12:25 |
| Faulting module | `gdiplus.dll` (all later crashes) |
| Exception | `0xc0000005` (access violation) |
| Fault offset | `0x000000000003105e` |
| Process lifetime before crash | 0.1 s to 178.3 s (median 51 s, mean 53.3 s) |
| Typical active window | tens of seconds; the 180 s screenshot interval is usually never reached |

`gdiplus.dll` is used only by the implant's screen-capture routine. The lifetimes show the
process dying shortly after launch in most cases, which is consistent with the first
GDI+ bitmap operation failing. Because the HKCU Run value relaunches it at every logon, the
crash-and-restart cycle was repeated on each logon.

The practical effect: as built, the implant is not operationally effective. The keylogger and
clipboard listener existed only for the short lifetime of each crash-bound process.

### 4.5 Persistence

At inspection time:

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
  WinHelpSvc = C:\Users\<USER>\Downloads\<SAMPLE_DIR>\DisplayColorService.exe
```

No `DisplayColorService.exe` process was running. **The value was removed on 2026-12-22**
during analysis; the Run key now contains only the machine's six normal entries.

No exfiltration could have occurred as configured: the embedded C2 host is the placeholder
`c2.example.tld`, which does not resolve. This is an inference from configuration; no traffic
was captured.

### 4.6 Timeline

| Date/time (UTC+8) | Event |
|---|---|
| 2026-11-30 09:20 | Bundle archive timestamp |
| 2026-12-02 13:00:23 | `build.ps1` written |
| 2026-12-02 13:00:24 | Defender quarantines `build.ps1` (real-time protection) |
| 2026-12-02 13:20–13:27 | Build iterations; crashes in the executable itself |
| 2026-12-02 13:27:49 | Final `DisplayColorService.exe` built; `payload.h` 13:27:45 |
| 2026-12-22 10:34 | AMSI detects the analyst's PowerShell RC4 command |
| 2026-12-22 11:12 | Last crash record |
| 2026-12-22 12:23 | Read-only inspection: Run key present, no process, exclusions found |
| 2026-12-22 12:2x | `WinHelpSvc` Run value removed |
| 2026-12-22 12:32 | Sysmon 15.31 installed and verified with the lab config |
| 2026-12-22 13:11 | Defender path exclusion for the sample folder removed |
| 2026-12-22 13:12:27 | Custom Defender scan of the sample folder starts |
| 2026-12-22 13:12:29 | Defender detects `build.ps1` as `TrojanDropper:PowerShell/Cobacis.B` |
| 2026-12-22 13:12:56 | `build.ps1` quarantined; the executable and payload files remain unflagged |

### 4.7 Sysmon installation and verification

Sysmon 15.31 was installed with `lab/sysmon-lab.xml` and the config was verified to produce
Event 1 (process create), 3 (network connect), 7 (image load from user path), 10 (lsass
access), 11 (file create), 12/13 (registry), 16 (config change) and 22 (DNS query). Two
configuration facts were established empirically:

- An empty `<X onmatch="include" />` element includes **nothing**; an empty
  `<X onmatch="exclude" />` includes everything.
- `NetworkConnect` and `DnsQuery` are not logged unless their elements are present at all.

Both are encoded in `lab/sysmon-lab.xml` and documented in `lab/vm-test-plan.md`.

## 5. Discussion

### 5.1 What this self-test actually measured

Not what it first appeared to. With the folder excluded, Defender was never given the
binary, so the "unsigned implant slipped past Defender" reading is unsupported. The honest
result is: a **null result for the executed run**, a **negative on-demand scan** for the
binary after the exclusion was removed (Defender flagged only the build script), and a
positive result about the implant's stability. Runtime behavior monitoring was never
exercised without the exclusion, because the binary has not been executed since.

### 5.2 Script coverage did not transfer to native code

The only Defender hits were on PowerShell text: the builder and an analyst's command. AMSI
sees script buffers; a compiled loader is never submitted to it. This remains valid
regardless of the exclusion: the engine's sign of life was entirely script-based.

### 5.3 The implant is not operationally effective

22 of the 25 crashes occurred within two minutes of start (10 within ten seconds), and the
median lifetime was 51 seconds. The persistence entry kept relaunching it, but the process could not
sustain the 180 s screenshot cadence and repeatedly died in the GDI+ code path. A
crash-driven restart loop is itself a detectable pattern (repeated WER entries for the same
application).

### 5.4 What a valid second run needs

- Remove the Defender exclusion for the sample folder (and verify
  `Get-MpPreference | Select ExclusionPath` is empty).
- Use Hyper-V, because the sample's anti-VM check only looks for VirtualBox/VMware
  artifacts; on those guests `Run()` exits silently.
- Install Sysmon first (now available and verified), then run and capture events.
- Expect the process to crash; sample every few seconds with `find-private-exec.ps1` while it
  is alive.

## 6. Recommendations

| Layer | Control | Expected effect |
|---|---|---|
| Hygiene | Remove the sample-folder exclusion before any test | Makes the test meaningful |
| Code integrity | Smart App Control or WDAC policy for unsigned binaries in user-writable paths | Blocks the loader before execution |
| ASR | "Block executable files from running unless they meet prevalence, age, or trusted list criterion" | Blocks the low-prevalence unsigned binary |
| Telemetry | Sysmon 1, 3, 7, 10, 11, 13, 22 | Process chain, Run-key write, DNS query, network connect, memory access |
| Detection content | Sigma: Run-key write by a non-installer process; YARA in memory: wide strings `WinHelpSvc`, `ClipSink`, `gate.php`, `drop.php` | Catches the mapped payload while alive |
| Memory monitoring | Scan for `MEM_PRIVATE` executable regions with no file backing and no MZ header (`lab/find-private-exec.ps1`) | Detects the mapped payload |
| Resilience testing | Treat repeated WER crashes of the same binary as a signal | Catches crash-loop implants |
| Hardening | Remove `WinHelpSvc` (done); keep executables out of user-writable folders | Cleanup and reduced surface |

## 7. Limitations and threats to validity

- **Path exclusion** means the executed run says nothing about Defender's ability to detect
  the binary. The post-exclusion on-demand scan found only `build.ps1`; behavior monitoring
  at run time was not tested without the exclusion.
- **Single host, single engine**: no EDR product was evaluated.
- **The implant crashed**: behavior beyond the crash window (C2, harvesting) was not observed.
- **Exact first-execution time** is unknown; command history is not timestamped.
- **No network capture** was performed; the placeholder C2 makes exfiltration unlikely but
  unproven.
- **Missing Prefetch/BAM/UserAssist entries** are unexplained.
- **Defender log retention** (30 days) may not cover every event.
- **Analyst-induced events**: the 2026-12-22 AMSI detection was caused by the analysis.
- **Provenance**: AI-assisted local course material; no attribution attempted.

## 8. Ethics

The experiment ran on hardware owned by the author, with the author's own account, and no
third-party system was contacted. The C2 endpoint is a non-resolving placeholder. This paper
reports defensive observations and contains no operational code. The persistence entry was
removed; further handling should be in an isolated VM.

## 9. Conclusion

The first self-test produced a misleading-looking win for the implant, but the evidence shows
two things instead: the sample folder had been excluded from Defender scanning, and the
implant crashes repeatedly in `gdiplus.dll` (25 WER records, 0.1–178.3 s lifetimes). The only
Defender detections were on PowerShell scripts. After the exclusion was removed, an on-demand
custom scan flagged only `build.ps1` and quarantined it; the executable and payload files
were not flagged. A valid comparison requires an exclusion-free Hyper-V run with Sysmon
telemetry, which is now installed and verified on the host and described in
`lab/vm-test-plan.md`.

## Appendix A — Evidence commands

```powershell
Get-FileHash -Algorithm SHA256 .\DisplayColorService.exe
Get-AuthenticodeSignature .\DisplayColorService.exe | Select Status
Get-MpComputerStatus | Select RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected, AntivirusSignatureVersion
Get-MpPreference | Select AttackSurfaceReductionRules_Ids, EnableControlledFolderAccess, MAPSReporting, ExclusionPath, ExclusionProcess
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117}
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000} | Where-Object Message -match 'DisplayColorService'
Get-Content "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ChildItem 'C:\Windows\Prefetch' -Filter 'DISPLAYCOLOR*'
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
Get-AppLockerPolicy -Effective
```

## Appendix B — Decrypted payload properties

| Property | Value |
|---|---|
| Size | 275,456 bytes |
| Format | PE32+, x64, 6 sections |
| Export | `Run` |
| Compile timestamp | 2026-12-02T05:27:41Z |
| Decrypted SHA-256 | `4f697e1f37c9c49116c9403b3ea7bb1c0da65eae3d88cea32d86e2fd9ad3017c` |

## Appendix C — Second-run protocol

See `lab/vm-test-plan.md`. Key points: no Defender exclusions, Hyper-V (not VMware/VirtualBox),
Sysmon installed first, and sampling the process while it is alive because it crashes.

## References

1. MITRE ATT&CK. *T1056.001 Input Capture: Keylogging*; *T1115 Clipboard Data*; *T1113
   Screen Capture*; *T1005 Data from Local System*; *T1071.001 Web Protocols*; *T1547.001
   Registry Run Keys / Startup Folder*; *T1027 Obfuscated Files or Information*; *T1497
   Virtualization/Sandbox Evasion*; *T1055 Process Injection*. https://attack.mitre.org
2. Microsoft. *Antimalware Scan Interface (AMSI)*. Microsoft Learn.
3. Microsoft. *Windows Defender event IDs 1116 and 1117*. Microsoft Learn.
4. Microsoft. *LowLevelKeyboardProc* and *LowLevelHooksTimeout*. Microsoft Learn.
5. Microsoft. *Attack Surface Reduction rules reference*. Microsoft Learn.
6. Microsoft. *Application control for Windows (WDAC)* and *AppLocker policies*. Microsoft Learn.
7. Florian Roth et al. *Sigma* and *YARA* rule frameworks.
