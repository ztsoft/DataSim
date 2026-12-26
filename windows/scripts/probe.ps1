param(
    [Parameter(Mandatory = $true)][string]$Page,
    [Parameter(Mandatory = $true)][string]$Out,
    [int]$WaitMs = 4200,
    [string]$Theme = "dark",
    [string]$PrependPath = "",
    [int]$ClickX = -1,
    [int]$ClickY = -1,
    [int]$AfterClickMs = 3500,
    [string]$Clicks = "",
    [int]$Wheel = 0,
    [switch]$KeepCursor
)

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

Add-Type @"
using System;
using System.Runtime.InteropServices;
public struct WbRect { public int Left; public int Top; public int Right; public int Bottom; }
public class WbWin {
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out WbRect r);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr value);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
}
"@

[void][WbWin]::SetProcessDpiAwarenessContext([IntPtr](-4))

$exe = Join-Path $PSScriptRoot "datasim-gpui\target\x86_64-pc-windows-gnu\release\datasim-gpui.exe"
if (-not (Test-Path $exe)) { throw "missing exe: $exe" }

Get-Process datasim-gpui -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

$env:DATASIM_PAGE = $Page
$env:DATASIM_THEME = $Theme
if ($PrependPath -ne "") { $env:PATH = $PrependPath + ";" + $env:PATH }
$p = Start-Process -FilePath $exe -PassThru
Start-Sleep -Milliseconds $WaitMs

$p.Refresh()
$h = $p.MainWindowHandle
if ($h -eq [IntPtr]::Zero) { $p.Kill(); throw "no window" }

[void][WbWin]::SetForegroundWindow($h)
# 置于最前：否则截图可能拍到被其它窗口遮住的位置
[void][WbWin]::ShowWindow($h, 9)
[void][WbWin]::SetWindowPos($h, [IntPtr](-1), 0, 0, 0, 0, 0x0043)
[void][WbWin]::SetForegroundWindow($h)
Start-Sleep -Milliseconds 900

$r = New-Object WbRect
[void][WbWin]::GetWindowRect($h, [ref]$r)
if ($Wheel -ne 0) {
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WbWheel {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
}
"@
    $w0 = $r.Right - $r.Left
    $h0 = $r.Bottom - $r.Top
    [void][WbWheel]::SetCursorPos($r.Left + [int]($w0 / 2), $r.Top + [int]($h0 * 0.6))
    Start-Sleep -Milliseconds 250
    $notches = [Math]::Abs($Wheel)
    $delta = [uint32](4294967296 - 120)
    if ($Wheel -lt 0) { $delta = [uint32]120 }
    for ($i = 0; $i -lt $notches; $i++) {
        [WbWheel]::mouse_event(0x0800, 0, 0, $delta, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 90
    }
    [void][WbWheel]::SetCursorPos($r.Left + 8, $r.Bottom - 8)
    Start-Sleep -Milliseconds 500
}

if ($ClickX -ge 0 -and $ClickY -ge 0) {
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WbMouse {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
}
"@
    [void][WbMouse]::SetCursorPos($r.Left + $ClickX, $r.Top + $ClickY)
    Start-Sleep -Milliseconds 250
    [WbMouse]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 80
    [WbMouse]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds $AfterClickMs
    # 鼠标移开，避免 hover 高亮影响观感
    [void][WbMouse]::SetCursorPos($r.Left + 8, $r.Bottom - 8)
    Start-Sleep -Milliseconds 300
}

if ($Clicks -ne "") {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WbMouse2 {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
}
"@
    foreach ($step in $Clicks.Split(";")) {
        if ($step.StartsWith("type:")) {
            [System.Windows.Forms.SendKeys]::SendWait($step.Substring(5))
            Start-Sleep -Milliseconds 500
            continue
        }
        $parts = $step.Split(",")
        if ($parts.Count -lt 3) { continue }
        $cx = [int]$parts[0]
        $cy = [int]$parts[1]
        $delay = [int]$parts[2]
        [void][WbMouse2]::SetCursorPos($r.Left + $cx, $r.Top + $cy)
        Start-Sleep -Milliseconds 140
        # SetCursorPos 不产生 WM_MOUSEMOVE，GPUI 不知道指针已移过来，
        # 命中测试会落在旧位置。用相对移动 1px 再移回，强制补一次移动消息。
        [WbMouse2]::mouse_event(0x0001, 1, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 70
        [WbMouse2]::mouse_event(0x0001, -1, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 200
        [WbMouse2]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 120
        [WbMouse2]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds $delay
    }
    if (-not $KeepCursor) {
        [void][WbMouse2]::SetCursorPos($r.Left + 8, $r.Bottom - 8)
        Start-Sleep -Milliseconds 400
    }
}
$scr = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$w = $scr.Width
$hh = $scr.Height
$bmp = New-Object System.Drawing.Bitmap $w, $hh
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($scr.Left, $scr.Top, 0, 0, (New-Object System.Drawing.Size $w, $hh))
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose()
$bmp.Dispose()

Write-Output ("saved " + $Out + " " + $w + "x" + $hh)
