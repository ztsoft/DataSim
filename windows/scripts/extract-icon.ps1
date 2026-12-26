param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Out
)

Add-Type -AssemblyName System.Drawing

$ico = [System.Drawing.Icon]::ExtractAssociatedIcon($Exe)
if ($null -eq $ico) { throw "no icon resource found in $Exe" }
$bmp = $ico.ToBitmap()
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
$size = $bmp.Size
$bmp.Dispose()
$ico.Dispose()
Write-Output ("icon extracted: " + $size.Width + "x" + $size.Height + " -> " + $Out)
