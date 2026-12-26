param([int]$X, [int]$Y, [int]$Count = 1)

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class AbClick {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
}
"@

for ($i = 0; $i -lt $Count; $i++) {
    [void][AbClick]::SetCursorPos($X, $Y)
    Start-Sleep -Milliseconds 200
    [AbClick]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 100
    [AbClick]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}
Write-Output ("clicked " + $X + "," + $Y)
