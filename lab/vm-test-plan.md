# VM Test Plan — In-Memory Implant vs. Windows 11 Defenses

This is the protocol for the second run of the experiment in the paper: a controlled VM
execution with Sysmon telemetry, so the detection layer is measured instead of predicted.

**Host facts this plan is built around**

- Analysis host: Windows 11 Pro 26300, non-admin user `<USER>`, Defender fully enabled,
  no ASR rules, Controlled Folder Access off, AppLocker empty.
- Persistence from the earlier run (`HKCU\...\Run\WinHelpSvc`) has been removed.
- **Defender had a path exclusion for the sample folder on the host**, so the earlier run
  never tested Defender. A valid run requires an exclusion-free guest.
- **The implant crashes** in `gdiplus.dll` (access violation `0xc0000005`, offset `0x3105e`)
  within seconds to a few minutes. Expect the process to die; sample it while it is alive.
- The sample's anti-VM check only looks for **VirtualBox and VMware** artifacts (registry
  keys, guest DLLs, guest services). It does **not** check for Hyper-V.

> That last point decides the platform: on a VMware or VirtualBox guest the implant exits
> silently in `Run()` before doing anything, so the experiment would produce no events and
> a false "it did nothing" result. Use **Hyper-V** (or a spare physical machine).

## 1. Preconditions

- [ ] Hyper-V enabled, Windows 11 evaluation VM (22H2 or later), snapshot taken.
- [ ] No VMware Tools / VirtualBox guest additions installed in the guest.
- [ ] Standard (non-admin) local account in the guest, matching the real-world case.
- [ ] Host-only or internal network switch. If a DNS responder is available (e.g. dnsmasq
      logging queries), point the guest at it to record C2 lookups. **Never** point the
      sample at infrastructure you do not control.
- [ ] Defender left at its defaults in the guest (that is what the experiment measures).
- [ ] **No Defender exclusions for the sample folder**:
      `(Get-MpPreference).ExclusionPath` must not contain it (on the host it did).
- [ ] Sample copied into `C:\Users\<user>\Downloads\` (the path the paper reports).

## 2. Install telemetry (in the guest, elevated)

```powershell
# copy the lab folder into the guest, then:
cd C:\lab
.\install-sysmon.ps1
Get-Service Sysmon64            # must be Running
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5
```

Optional second sensor: `winget install --id Microsoft.Sysinternals.ProcessMonitor` and
start Procmon filtered on `DisplayColorService.exe`.

Sysmon 15.31 config notes (verified on the host):

- An empty `<X onmatch="include" />` includes **nothing**. Use an empty
  `<X onmatch="exclude" />` to include everything.
- `NetworkConnect` and `DnsQuery` are **not logged** unless their elements are present.
- `sysmon-lab.xml` already encodes both, and `install-sysmon.ps1` prints the active config.

## 3. Baseline

```powershell
# record hashes and the pre-run registry state
Get-FileHash .\DisplayColorService.exe -Algorithm SHA256
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
```

Expected SHA-256: `80493D1AF8E860557D1723246BC5D5C168742471B7DC2C3486D8A894429DFCF1`.

## 4. Execute

Double-click `DisplayColorService.exe` as the standard user, or from PowerShell:

```powershell
Start-Process .\DisplayColorService.exe
```

Then wait 5 minutes with the desktop unlocked (the keylogger and the 180 s screenshot
cadence only produce activity once there is input).

## 5. Observe while running

```powershell
Get-Process DisplayColorService | Select Id, StartTime, Path
.\find-private-exec.ps1 -ProcessName DisplayColorService
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
```

Type a few sentences into Notepad, copy something to the clipboard, and wait for the
screenshot interval. Those actions exercise the keylogger / clipboard / screen paths.

Because the implant crashes in `gdiplus.dll` (see the APPCRASH records in the Application
log), run a sampling loop in a second window so you catch the process while it is alive:

```powershell
1..60 | ForEach-Object {
  $p = Get-Process DisplayColorService -ErrorAction SilentlyContinue
  if ($p) { "t=$_ pid=$($p.Id) start=$($p.StartTime)"; .\find-private-exec.ps1 -ProcessId $p.Id | Out-File "C:\evidence\mem-$_.txt" }
  Start-Sleep -Seconds 2
}
```

Also record the crash events:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,1001} |
  Where-Object Message -match 'DisplayColorService' |
  Select-Object TimeCreated, Id, Message | Format-List
```

## 6. Collect evidence

```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\evidence\sysmon.evtx
wevtutil epl 'Microsoft-Windows-Windows Defender/Operational' C:\evidence\defender.evtx
reg export HKCU\Software\Microsoft\Windows\CurrentVersion\Run C:\evidence\run.reg /y
Get-Process DisplayColorService | Select Id, StartTime, Path | Out-File C:\evidence\process.txt
```

## 7. Expected event matrix (fill in Observed)

| Stage | Expected source | Event |
|---|---|---|
| Execution | Defender / SmartScreen | verdict on unsigned exe from Downloads |
| Execution | Sysmon 1 | `DisplayColorService.exe` process create, parent `explorer.exe` |
| Persistence | Sysmon 13 | `TargetObject` = `...\CurrentVersion\Run`, `Details` = exe path |
| Persistence | Sysmon 13 | value name `WinHelpSvc` |
| Hook install | Sysmon 1 / 10 / no event | no image load of the payload (manual map) |
| C2 poll | Sysmon 22 | DNS query for `c2.example.tld` every ~45 s |
| C2 poll | Sysmon 3 | connection attempt to the C2 (will fail to resolve) |
| Screenshot | Sysmon 11 / no event | no file written (capture is in-memory) |
| Clipboard | Sysmon 11 / no event | no file written |
| Memory | `find-private-exec.ps1` | private executable region, no MZ, no backing file |
| Analyst PowerShell | Defender AMSI | `TrojanDropper:PowerShell/Cobacis.B` (already observed) |

## 8. Analysis

- Which layer saw the sample first: Defender, Sysmon, or the analyst?
- Which stages produced **no** event at all (blind spots)?
- Time from execution to first event, per layer.
- Did Defender block at run time, or only the builder script as before?

Write these into the paper's results table.

## 9. Teardown

- [ ] Stop the process, delete the `WinHelpSvc` value, then **revert the snapshot**.
- [ ] Export the evidence folder to the host before reverting.
- [ ] Do not carry the sample back to the host.

## 10. Safety

- VM only, snapshot before execution, no bridged networking.
- The C2 host in this build is a placeholder, but treat any sample as if it isn't.
- Never submit the sample to a public multi-antivirus scanner if it is course material.
