param(
    [string]$ProcName = "",
    [switch]$All
)

Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public struct EwRect2 { public int Left; public int Top; public int Right; public int Bottom; }
public class EwWin2 {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr extra);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", EntryPoint = "GetWindowRect")] public static extern bool GetRect(IntPtr hWnd, out EwRect2 r);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
}
"@

$pidFilter = [uint32]0
if (-not $All -and $ProcName -ne "") {
    $proc = Get-Process $ProcName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $proc) { Write-Output "no process $ProcName"; exit 1 }
    $pidFilter = [uint32]$proc.Id
}

$fg = [EwWin2]::GetForegroundWindow()
Write-Output ("foreground=0x{0:X}" -f [int64]$fg)
if ($pidFilter -ne 0) { Write-Output "--- pid=$pidFilter ---" } else { Write-Output "--- all visible ---" }

$cb = [EwWin2+EnumProc]{
    param($hwnd, $lparam)
    if (-not [EwWin2]::IsWindowVisible($hwnd)) { return $true }
    $wpid = [uint32]0
    [void][EwWin2]::GetWindowThreadProcessId($hwnd, [ref]$wpid)
    $filter = [uint32]$lparam.ToInt64()
    if ($filter -ne 0 -and $wpid -ne $filter) { return $true }
    $cls = New-Object System.Text.StringBuilder 256
    [void][EwWin2]::GetClassName($hwnd, $cls, 256)
    $len = [EwWin2]::GetWindowTextLength($hwnd)
    $txt = New-Object System.Text.StringBuilder ($len + 2)
    [void][EwWin2]::GetWindowText($hwnd, $txt, $len + 2)
    $r = New-Object EwRect2
    [void][EwWin2]::GetRect($hwnd, [ref]$r)
    $name = ""
    try { $name = (Get-Process -Id $wpid -ErrorAction SilentlyContinue).ProcessName } catch {}
    $script:rows += ("hwnd=0x{0:X} pid={1}({2}) class={3} rect=[{4},{5}]-[{6},{7}] title={8}" -f [int64]$hwnd, $wpid, $name, $cls.ToString(), $r.Left, $r.Top, $r.Right, $r.Bottom, $txt.ToString())
    return $true
}
$script:rows = @()
$lp = [IntPtr]::new([int64]$pidFilter)
[void][EwWin2]::EnumWindows($cb, $lp)
foreach ($line in $script:rows) { Write-Output $line }
Write-Output ("total=" + $script:rows.Count)
