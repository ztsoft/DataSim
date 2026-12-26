param([string]$Keys = "{ESC}")

Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.SendKeys]::SendWait($Keys)
Start-Sleep -Milliseconds 600
Write-Output ("sent " + $Keys)
