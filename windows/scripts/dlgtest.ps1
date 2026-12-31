param(
    [string]$Exe = "",
    [int]$WaitMs = 4500,
    [switch]$Cancel,
    [string]$Shot = "",
    [string]$AppArgs = ""
)

if ([string]::IsNullOrWhiteSpace($Exe)) {
    $Exe = Join-Path $PSScriptRoot "..\..\source\datasim-gpui\target\x86_64-pc-windows-gnu\release\datasim-gpui.exe"
}

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

Add-Type @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public struct DtRect { public int Left; public int Top; public int Right; public int Bottom; }
public class DtWin {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr extra);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", EntryPoint = "GetWindowRect")] public static extern bool GetRect(IntPtr hWnd, out DtRect r);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr v);
}
"@

[void][DtWin]::SetProcessDpiAwarenessContext([IntPtr](-4))

Write-Output ("dpiAware=" + [DtWin]::SetProcessDpiAwarenessContext([IntPtr](-4)))

if ($AppArgs -ne "") { $p = Start-Process -FilePath $Exe -ArgumentList $AppArgs -PassThru } else { $p = Start-Process -FilePath $Exe -PassThru }
Start-Sleep -Milliseconds $WaitMs
$p.Refresh()
Write-Output ("pid=" + $p.Id + " exited=" + $p.HasExited)

# 列出该进程的可见窗口
$script:rows = @()
$targetPid = [uint32]$p.Id
$cb = [DtWin+EnumProc]{
    param($hwnd, $lparam)
    $vis = [DtWin]::IsWindowVisible($hwnd)
    $wpid = [uint32]0
    [void][DtWin]::GetWindowThreadProcessId($hwnd, [ref]$wpid)
    if ($wpid -ne $targetPid) { return $true }
    $cls = New-Object System.Text.StringBuilder 256
    [void][DtWin]::GetClassName($hwnd, $cls, 256)
    $tl = [DtWin]::GetWindowTextLength($hwnd)
    $txt = New-Object System.Text.StringBuilder ($tl + 2)
    [void][DtWin]::GetWindowText($hwnd, $txt, $tl + 2)
    $rc = New-Object DtRect
    [void][DtWin]::GetRect($hwnd, [ref]$rc)
    $script:rows += ("hwnd=0x{0:X} visible={1} class={2} rect=[{3},{4}]-[{5},{6}] title={7}" -f [int64]$hwnd, $vis, $cls.ToString(), $rc.Left, $rc.Top, $rc.Right, $rc.Bottom, $txt.ToString())
    return $true
}
[void][DtWin]::EnumWindows($cb, [IntPtr]::Zero)
foreach ($line in $script:rows) { Write-Output $line }
Write-Output ("windowCount=" + $script:rows.Count)

if ($Shot -ne "") {
    $scr = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $scr.Width, $scr.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($scr.Left, $scr.Top, 0, 0, (New-Object System.Drawing.Size $scr.Width, $scr.Height))
    $bmp.Save($Shot, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    Write-Output ("shot=" + $Shot)
}

if ($Cancel) {
    # 找对话框句柄：#32770 或标题里含 exe 文件名
    $script:dlg = [IntPtr]::Zero
    $cb2 = [DtWin+EnumProc]{
        param($hwnd, $lparam)
        $vis = [DtWin]::IsWindowVisible($hwnd)
        $wpid = [uint32]0
        [void][DtWin]::GetWindowThreadProcessId($hwnd, [ref]$wpid)
        if ($wpid -ne $targetPid) { return $true }
        $cls = New-Object System.Text.StringBuilder 256
        [void][DtWin]::GetClassName($hwnd, $cls, 256)
        if ($cls.ToString() -eq "#32770") { $script:dlg = $hwnd; return $false }
        return $true
    }
    [void][DtWin]::EnumWindows($cb2, [IntPtr]::Zero)
    Write-Output ("dialogHwnd=0x{0:X}" -f [int64]$script:dlg)
    if ($script:dlg -ne [IntPtr]::Zero) {
        [void][DtWin]::PostMessage($script:dlg, 0x0100, [IntPtr]0x1B, [IntPtr]::Zero)  # WM_KEYDOWN VK_ESCAPE
        Start-Sleep -Milliseconds 120
        [void][DtWin]::PostMessage($script:dlg, 0x0101, [IntPtr]0x1B, [IntPtr]::Zero)  # WM_KEYUP
        Write-Output "escape posted"
    } else {
        Write-Output "no dialog window found"
    }
    Start-Sleep -Milliseconds 2200
    $p.Refresh()
    Write-Output ("afterCancel exited=" + $p.HasExited)
}
