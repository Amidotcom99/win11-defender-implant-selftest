# find-private-exec.ps1
# Enumerates executable memory regions in a process that are private (not backed by an image on disk).
# A manually mapped payload lives exactly there: MEM_PRIVATE + PAGE_EXECUTE_* and usually no MZ header.
#
# Usage:  .\find-private-exec.ps1 -ProcessId 1234
#         .\find-private-exec.ps1 -ProcessName DisplayColorService
# Read-only: only VirtualQueryEx / ReadProcessMemory / GetMappedFileNameW are used.

[CmdletBinding(DefaultParameterSetName = 'Id')]
param(
    [Parameter(ParameterSetName = 'Id', Mandatory = $true)]
    [int]$ProcessId,

    [Parameter(ParameterSetName = 'Name', Mandatory = $true)]
    [string]$ProcessName
)

$ErrorActionPreference = 'Stop'

if ($PSCmdlet.ParameterSetName -eq 'Name') {
    $proc = Get-Process -Name $ProcessName -ErrorAction Stop | Sort-Object StartTime | Select-Object -First 1
    $ProcessId = $proc.Id
} else {
    $proc = Get-Process -Id $ProcessId -ErrorAction Stop
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class MemScan
{
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint   AllocationProtect;
        public IntPtr RegionSize;
        public uint   State;
        public uint   Protect;
        public uint   Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualQueryEx(IntPtr hProcess, IntPtr address,
        out MEMORY_BASIC_INFORMATION info, IntPtr length);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr address,
        byte[] buffer, IntPtr size, out IntPtr bytesRead);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern uint K32GetMappedFileNameW(IntPtr hProcess, IntPtr address,
        StringBuilder name, uint size);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr handle);
}
'@

$PROCESS_QUERY_INFORMATION = 0x0400
$PROCESS_VM_READ = 0x0010
$MEM_COMMIT = 0x1000
$MEM_PRIVATE = 0x20000
$EXEC_PROTECTIONS = @{
    0x10 = 'PAGE_EXECUTE'
    0x20 = 'PAGE_EXECUTE_READ'
    0x40 = 'PAGE_EXECUTE_READWRITE'
    0x80 = 'PAGE_EXECUTE_WRITECOPY'
}

$handle = [MemScan]::OpenProcess($PROCESS_QUERY_INFORMATION -bor $PROCESS_VM_READ, $false, $ProcessId)
if ($handle -eq [IntPtr]::Zero) {
    throw "OpenProcess failed for PID $ProcessId (protected process or insufficient rights)"
}

$rows = New-Object System.Collections.Generic.List[object]
$address = [IntPtr]::Zero
$mbiSize = [Runtime.InteropServices.Marshal]::SizeOf([type][MemScan+MEMORY_BASIC_INFORMATION])

try {
    while ($true) {
        $mbi = New-Object MemScan+MEMORY_BASIC_INFORMATION
        $queried = [MemScan]::VirtualQueryEx($handle, $address, [ref]$mbi, [IntPtr]$mbiSize)
        if ($queried -eq [IntPtr]::Zero) { break }

        $protection = [int]$mbi.Protect -band 0xFF
        $isPrivate = ($mbi.State -eq $MEM_COMMIT) -and ($mbi.Type -eq $MEM_PRIVATE) -and $EXEC_PROTECTIONS.ContainsKey($protection)
        if ($isPrivate) {
            $buf = New-Object byte[] 2
            $read = [IntPtr]::Zero
            $ok = [MemScan]::ReadProcessMemory($handle, $mbi.BaseAddress, $buf, [IntPtr]2, [ref]$read)
            $sig = if ($ok -and $read.ToInt64() -eq 2) { '{0:X2}{1:X2}' -f $buf[0], $buf[1] } else { '??' }

            $nameBuf = New-Object System.Text.StringBuilder 1024
            $nameLen = [MemScan]::K32GetMappedFileNameW($handle, $mbi.BaseAddress, $nameBuf, 1024)
            $backing = if ($nameLen -gt 0) { $nameBuf.ToString() } else { '' }

            $rows.Add([pscustomobject]@{
                Base       = '0x{0:X}' -f $mbi.BaseAddress.ToInt64()
                Size       = $mbi.RegionSize.ToInt64()
                Protection = $EXEC_PROTECTIONS[$protection]
                FirstBytes = $sig
                Backing    = $backing
                Suspicion  = if ($sig -ne '4D5A' -and -not $backing) { 'HIGH (exec, private, no PE header)' } else { 'check' }
            })
        }

        $next = $mbi.BaseAddress.ToInt64() + $mbi.RegionSize.ToInt64()
        if ($next -le $address.ToInt64()) { break }
        $address = [IntPtr]$next
    }
} finally {
    [void][MemScan]::CloseHandle($handle)
}

"Process: $($proc.ProcessName) (PID $ProcessId)"
if ($rows.Count -eq 0) {
    'No private executable memory regions found.'
} else {
    $rows | Sort-Object { [Convert]::ToInt64($_.Base.Substring(2), 16) } |
        Format-Table -AutoSize | Out-String -Width 200
    'Note: JIT engines (.NET, V8, Lua) legitimately produce private executable memory.'
    'A mapped implant adds: no file backing, no MZ header, and often an export table inside the region.'
}
