param(
    [string]$Ico = "",
    [string]$Preview = "",
    [string]$Png256 = ""
)

Add-Type -AssemblyName System.Drawing

function New-IconBitmap([int]$s) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $S = [float]$s
    $r = [float]($S * 0.225)

    # rounded square
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = [float]($r * 2)
    $path.AddArc(0, 0, $d, $d, 180, 90)
    $path.AddArc($S - $d, 0, $d, $d, 270, 90)
    $path.AddArc($S - $d, $S - $d, $d, $d, 0, 90)
    $path.AddArc(0, $S - $d, $d, $d, 90, 90)
    $path.CloseFigure()

    $c1 = [System.Drawing.ColorTranslator]::FromHtml('#2E3949')
    $c2 = [System.Drawing.ColorTranslator]::FromHtml('#12161d')
    $rect = New-Object System.Drawing.RectangleF 0, 0, $S, $S
    $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $c1, $c2, ([float]58)
    $g.FillPath($bg, $path)

    # hairline inner edge (skip on tiny sizes)
    if ($s -ge 64) {
        $edgePen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(42, 255, 255, 255)), ([float]([Math]::Max(1.0, $S * 0.006)))
        $g.DrawPath($edgePen, $path)
        $edgePen.Dispose()
    }

    # pulse polyline, coordinates designed on a 256 grid
    $k = $S / 256.0
    $raw = @(
        @(52, 132), @(88, 132), @(112, 82), @(142, 178), @(164, 114), @(204, 114)
    )
    $pts = New-Object 'System.Drawing.PointF[]' $raw.Count
    for ($i = 0; $i -lt $raw.Count; $i++) {
        $pts[$i] = New-Object System.Drawing.PointF ([float]($raw[$i][0] * $k)), ([float]($raw[$i][1] * $k))
    }

    $accent = [System.Drawing.ColorTranslator]::FromHtml('#4CC2FF')

    # glow (only where it will read)
    if ($s -ge 48) {
        $glow = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(52, 18, 96, 170)), ([float](22 * $k))
        $glow.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        $glow.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $glow.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $g.DrawLines($glow, $pts)
        $glow.Dispose()
    }

    $w = $S * 0.055
    if ($s -le 24) { $w = [Math]::Max(2.2, $S * 0.085) }
    elseif ($s -le 40) { $w = [Math]::Max(2.6, $S * 0.07) }

    $pen = New-Object System.Drawing.Pen $accent, ([float]$w)
    $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawLines($pen, $pts)
    $pen.Dispose()

    $g.Dispose()
    return $bmp
}

function Get-PngBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    # leading comma keeps PowerShell from unrolling the byte[] into 9k pipeline items
    return , $bytes
}

$sizes = @(16, 20, 24, 32, 40, 48, 64, 128, 256)
$pngs = @()
foreach ($s in $sizes) {
    $bmp = New-IconBitmap $s
    $pngs += , (Get-PngBytes $bmp)
    if ($Png256 -ne "" -and $s -eq 256) { $bmp.Save($Png256, [System.Drawing.Imaging.ImageFormat]::Png) }
    $bmp.Dispose()
}

if ($Ico -ne "") {
    $buf = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $buf
    $bw.Write([uint16]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $s = $sizes[$i]
        $dim = if ($s -ge 256) { 0 } else { $s }
        $bw.Write([byte]$dim)
        $bw.Write([byte]$dim)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([uint16]1)
        $bw.Write([uint16]32)
        $bw.Write([uint32]$pngs[$i].Length)
        $bw.Write([uint32]$offset)
        $offset += $pngs[$i].Length
    }
    foreach ($p in $pngs) { $bw.Write($p) }
    $bw.Flush()
    [System.IO.File]::WriteAllBytes($Ico, $buf.ToArray())
    $bw.Dispose(); $buf.Dispose()
    Write-Output ("ico written: " + $Ico + " (" + (Get-Item $Ico).Length + " bytes, " + $sizes.Count + " sizes)")
}

# contact sheet for review: sizes on transparent background
if ($Preview -ne "") {
    $sheetW = 360; $sheetH = 120
    $sheet = New-Object System.Drawing.Bitmap $sheetW, $sheetH
    $sg = [System.Drawing.Graphics]::FromImage($sheet)
    $sg.Clear([System.Drawing.ColorTranslator]::FromHtml('#202020'))
    $x = 12
    foreach ($s in @(16, 24, 32, 48, 64, 96)) {
        $b = New-IconBitmap $s
        $y = [int](($sheetH - $s) / 2)
        $sg.DrawImage($b, $x, $y, $s, $s)
        $x += $s + 12
        $b.Dispose()
    }
    $sg.Dispose()
    $sheet.Save($Preview, [System.Drawing.Imaging.ImageFormat]::Png)
    $sheet.Dispose()
    Write-Output ("preview written: " + $Preview)
}
