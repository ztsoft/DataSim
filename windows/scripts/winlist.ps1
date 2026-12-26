Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public struct WRect { public int Left; public int Top; public int Right; public int Bottom; }
public class WList {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out WRect r);
}
"@

$script:rows = New-Object System.Collections.ArrayList
$cb = [WList+EnumProc] {
    param($h, $l)
    if ([WList]::IsWindowVisible($h)) {
        $sb = New-Object System.Text.StringBuilder 512
        [void][WList]::GetWindowTextW($h, $sb, 512)
        $t = $sb.ToString()
        if ($t.Length -gt 0) {
            $r = New-Object WRect
            [void][WList]::GetWindowRect($h, [ref]$r)
            [void]$script:rows.Add(("0x{0:X} [{1},{2}]-[{3},{4}] {5}" -f $h.ToInt64(), $r.Left, $r.Top, $r.Right, $r.Bottom, $t))
        }
    }
    return $true
}
[void][WList]::EnumWindows($cb, [IntPtr]::Zero)
$script:rows | ForEach-Object { Write-Output $_ }
