param(
    [string]$OutputIcoPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'src\GlassGuard.App\Assets\GlassGuard.ico'),
    [string]$PreviewPngPath = ''
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

function New-RoundedRectPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    [float]$d = $r * 2.0
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc([float]($x + $w - $d), $y, $d, $d, 270, 90)
    $path.AddArc([float]($x + $w - $d), [float]($y + $h - $d), $d, $d, 0, 90)
    $path.AddArc($x, [float]($y + $h - $d), $d, $d, 90, 90)
    $path.CloseFigure()
    return ,$path
}

function Render-BrandBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.Clear([System.Drawing.Color]::Transparent)

    [float]$pad = $size * 0.04
    [float]$box = $size - ($pad * 2.0)
    [float]$rad = $box * 0.28
    [float]$endX = $pad + $box
    [float]$endY = $pad + $box

    $bgPath = New-RoundedRectPath $pad $pad $box $box $rad
    $p1 = New-Object System.Drawing.PointF($pad, $pad)
    $p2 = New-Object System.Drawing.PointF($endX, $endY)
    $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        $p1, $p2,
        [System.Drawing.Color]::FromArgb(255, 251, 146, 60),
        [System.Drawing.Color]::FromArgb(255, 250, 204, 21))
    $blend = New-Object System.Drawing.Drawing2D.ColorBlend(3)
    $blend.Colors = @(
        [System.Drawing.Color]::FromArgb(255, 251, 146, 60),
        [System.Drawing.Color]::FromArgb(255, 245, 158, 11),
        [System.Drawing.Color]::FromArgb(255, 250, 204, 21)
    )
    $blend.Positions = [float[]]@(0.0, 0.52, 1.0)
    $grad.InterpolationColors = $blend
    $g.FillPath($grad, $bgPath)

    [float]$rimW = [Math]::Max(1.0, $size * 0.032)
    $rimPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(90, 255, 255, 255), $rimW)
    $g.DrawPath($rimPen, $bgPath)

    [float]$innerPad = $pad + ($box * 0.17)
    [float]$innerSpan = $box * 0.66
    $pt = {
        param([float]$vx, [float]$vy)
        [float]$px = $innerPad + ($vx / 24.0) * $innerSpan
        [float]$py = $innerPad + ($vy / 24.0) * $innerSpan
        return New-Object System.Drawing.PointF($px, $py)
    }

    $shieldPath = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shieldPath.AddBezier((& $pt 12 22), (& $pt 12 22), (& $pt 20 18), (& $pt 20 12))
    $shieldPath.AddLine((& $pt 20 12), (& $pt 20 5))
    $shieldPath.AddLine((& $pt 20 5), (& $pt 12 2))
    $shieldPath.AddLine((& $pt 12 2), (& $pt 4 5))
    $shieldPath.AddLine((& $pt 4 5), (& $pt 4 12))
    $shieldPath.AddBezier((& $pt 4 12), (& $pt 4 18), (& $pt 12 22), (& $pt 12 22))
    $shieldPath.CloseFigure()

    [float]$strokeW = [Math]::Max(1.4, $size * 0.082)
    $whitePen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, $strokeW)
    $whitePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $whitePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $whitePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    $fillShield = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(34, 255, 255, 255))
    $g.FillPath($fillShield, $shieldPath)
    $g.DrawPath($whitePen, $shieldPath)

    [System.Drawing.PointF[]]$pulsePts = @(
        (& $pt 7.2 12),
        (& $pt 9.4 12),
        (& $pt 11.0 8.8),
        (& $pt 13.0 15.2),
        (& $pt 14.6 12),
        (& $pt 16.8 12)
    )
    $g.DrawLines($whitePen, $pulsePts)

    $fillShield.Dispose()
    $whitePen.Dispose()
    $shieldPath.Dispose()
    $rimPen.Dispose()
    $grad.Dispose()
    $bgPath.Dispose()
    $g.Dispose()
    return $bmp
}

$outDir = Split-Path -Parent $OutputIcoPath
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$pngBlobs = @()
foreach ($sz in $sizes) {
    $bmp = Render-BrandBitmap $sz
    if ($sz -eq 256 -and -not [string]::IsNullOrWhiteSpace($PreviewPngPath)) {
        $pDir = Split-Path -Parent $PreviewPngPath
        if (-not (Test-Path $pDir)) { New-Item -ItemType Directory -Force -Path $pDir | Out-Null }
        $bmp.Save($PreviewPngPath, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngBlobs += [pscustomobject]@{ Size = $sz; Bytes = $ms.ToArray() }
    $ms.Dispose()
    $bmp.Dispose()
}

$fs = New-Object System.IO.FileStream($OutputIcoPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]$pngBlobs.Count)

$offset = 6 + (16 * $pngBlobs.Count)
foreach ($entry in $pngBlobs) {
    [byte]$dim = if ($entry.Size -ge 256) { 0 } else { [byte]$entry.Size }
    $bw.Write($dim)
    $bw.Write($dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]32)
    $bw.Write([UInt32]$entry.Bytes.Length)
    $bw.Write([UInt32]$offset)
    $offset += $entry.Bytes.Length
}
foreach ($entry in $pngBlobs) {
    $bw.Write($entry.Bytes)
}
$bw.Flush()
$bw.Dispose()
$fs.Dispose()
Write-Host "Generated $OutputIcoPath ($((Get-Item $OutputIcoPath).Length) bytes, frames: $($sizes -join ','))"
