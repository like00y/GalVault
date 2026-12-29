using namespace System.Drawing
using namespace System.Drawing.Drawing2D
using namespace System.Drawing.Imaging

<#
.SYNOPSIS
    内置 Win98 图标或外部方形 JPG / PNG，一次生成 GalVault 的桌面、托盘和前端图标。
.EXAMPLE
    .\scripts\build-app-icons.ps1 -Win98BuiltIn
.EXAMPLE
    .\scripts\build-app-icons.ps1 -Source .\disc.jpg -PaddingRatio 0.04
#>
[CmdletBinding(DefaultParameterSetName = 'Source')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Source', Position = 0)][string]$Source,
    [Parameter(ParameterSetName = 'Source', Position = 1)][double]$InsetRatio = 0.0,
    [Parameter(ParameterSetName = 'Source', Position = 2)][double]$PaddingRatio = 0.04,
    [Parameter(ParameterSetName = 'Source', Position = 3)][double]$SquircleExponent = 4.6,
    [Parameter(Mandatory, ParameterSetName = 'Win98')][switch]$Win98BuiltIn
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
if ($InsetRatio -lt 0 -or $InsetRatio -ge 0.5 -or $PaddingRatio -lt 0 -or $PaddingRatio -ge 0.5 -or $SquircleExponent -lt 1) {
    throw '内缩和留白比例须在 [0, 0.5) 内，超椭圆指数须至少为 1。'
}

# 从外向内取中轴附近一条窄带的平均亮度。柔影逐渐变暗，进入白瓷边缘时才会突然变亮。
function Get-CardInset([Bitmap]$Image, [switch]$Vertical, [switch]$Reverse, [int]$Start = 0) {
    $mid = [int][Math]::Floor($Image.Width / 2)
    $span = [int]($Image.Width / 64)
    $previous = 0
    for ($i = $Start; $i -lt $mid; $i++) {
        $p = if ($Reverse) { $Image.Width - 1 - $i } else { $i }
        $sum = 0
        for ($j = $mid - $span; $j -le $mid + $span; $j++) {
            $color = if ($Vertical) { $Image.GetPixel($j, $p) } else { $Image.GetPixel($p, $j) }
            $sum += $color.R + $color.G + $color.B
        }
        $level = $sum / (3 * (2 * $span + 1))
        if ($i -gt $Start -and $level - $previous -ge 6) { return $i }
        $previous = $level
    }
    return 0
}

function Get-IconCrop([Bitmap]$Image) {
    $size = $Image.Width
    $last = $size - 1
    $trim = 0
    if ($Image.GetPixel(0, 0).A -lt 10 -and $Image.GetPixel($last, 0).A -lt 10 -and
        $Image.GetPixel(0, $last).A -lt 10 -and $Image.GetPixel($last, $last).A -lt 10) {
        # 透明源图保持原始比例。以长边为准向短边补透明像素，保留原有半透明轮廓。
        $left = $top = $size
        $right = $bottom = -1
        for ($y = 0; $y -lt $size; $y++) {
            for ($x = 0; $x -lt $size; $x++) {
                if ($Image.GetPixel($x, $y).A -lt 10) { continue }
                if ($x -lt $left) { $left = $x }
                if ($x -gt $right) { $right = $x }
                if ($y -lt $top) { $top = $y }
                $bottom = $y
            }
        }
        if ($right -lt 0) { throw '源图中没有可见像素。' }
        $side = [Math]::Max($right - $left + 1, $bottom - $top + 1)
    } else {
        $left = Get-CardInset $Image
        $rightInset = Get-CardInset $Image -Reverse
        $top = Get-CardInset $Image -Vertical
        $tolerance = [int]($size * 0.04)
        if ($left -and $rightInset -and $top -and [Math]::Abs($left - $rightInset) -le $tolerance -and
            [Math]::Abs($left - $top) -le $tolerance) {
            # 只在上、左、右推算出的底边附近找突变，越过外扩的底部阴影。
            $expected = [int](($left + $rightInset + $top) / 3)
            $bottomInset = Get-CardInset $Image -Vertical -Reverse -Start ([Math]::Max(0, $expected - $tolerance))
            if (!$bottomInset -or [Math]::Abs($bottomInset - $expected) -gt $tolerance) { $bottomInset = $top }
            $right = $last - $rightInset
            $bottom = $last - $bottomInset
            $trim = [Math]::Max(1, [int]($size / 512))
        } else {
            Write-Warning '未识别到居中的浅色卡片，按整张方图处理。'
            $left = $top = 0
            $right = $bottom = $last
        }
        $side = [Math]::Min($right - $left + 1, $bottom - $top + 1)
    }
    $side -= 2 * ($trim + [int]($side * $InsetRatio))
    if ($side -le 0) { throw '内缩后裁剪区域为空。' }
    return [Rectangle]::new([int](($left + $right + 1 - $side) / 2), [int](($top + $bottom + 1 - $side) / 2), $side, $side)
}

function Set-SquircleMask([Bitmap]$Image) {
    # 最终分辨率下每个像素采 4×4 个子像素。预计算一维幂，四个象限共用覆盖率。
    $size = $Image.Width
    $half = $size / 2
    $radius = $size * (0.5 - $PaddingRatio)
    $clear = [Color]::FromArgb(0)
    $power = [double[]]::new($half * 4)
    for ($i = 0; $i -lt $power.Length; $i++) {
        $power[$i] = [Math]::Pow(($half - ($i + 0.5) / 4) / $radius, $SquircleExponent)
    }
    for ($y = 0; $y -lt $half; $y++) {
        for ($x = 0; $x -lt $half; $x++) {
            if ($power[4 * $x] + $power[4 * $y] -le 1) { break }
            $inside = 0
            for ($sy = 0; $sy -lt 4; $sy++) {
                for ($sx = 0; $sx -lt 4; $sx++) {
                    if ($power[4 * $x + $sx] + $power[4 * $y + $sy] -le 1) { $inside++ }
                }
            }
            foreach ($px in $x, ($size - 1 - $x)) {
                foreach ($py in $y, ($size - 1 - $y)) {
                    if ($inside -eq 0) {
                        $Image.SetPixel($px, $py, $clear)
                        continue
                    }
                    $color = $Image.GetPixel($px, $py)
                    $alpha = [int]($color.A * $inside / 16)
                    $Image.SetPixel($px, $py, [Color]::FromArgb($alpha, $color))
                }
            }
        }
    }
}

function New-IconPng([Bitmap]$Card, [int]$Size) {
    $canvas = [Bitmap]::new($Size, $Size, [PixelFormat]::Format32bppArgb)
    $stream = [IO.MemoryStream]::new()
    try {
        $graphics = [Graphics]::FromImage($canvas)
        $attributes = [ImageAttributes]::new()
        try {
            $graphics.CompositingMode = [CompositingMode]::SourceCopy
            $graphics.InterpolationMode = [InterpolationMode]::HighQualityBicubic
            $graphics.SmoothingMode = [SmoothingMode]::HighQuality
            $graphics.PixelOffsetMode = [PixelOffsetMode]::HighQuality
            $attributes.SetWrapMode([WrapMode]::TileFlipXY)
            $margin = [int][Math]::Floor($Size * $PaddingRatio)
            $side = $Size - 2 * $margin
            $target = [Rectangle]::new($margin, $margin, $side, $side)
            $graphics.DrawImage($Card, $target, 0, 0, $Card.Width, $Card.Height, [GraphicsUnit]::Pixel, $attributes)
        } finally {
            $attributes.Dispose()
            $graphics.Dispose()
        }
        Set-SquircleMask $canvas
        $canvas.Save($stream, [ImageFormat]::Png)
        return ,$stream.ToArray()
    } finally {
        $stream.Dispose()
        $canvas.Dispose()
    }
}

function New-IconContainer([hashtable]$Frames, [int[]]$Sizes) {
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        # BinaryWriter 按小端序写入 ICONDIR、每帧 16 字节的目录项和原始 PNG。
        $writer.Write([uint16]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]$Sizes.Length)
        $offset = 6 + 16 * $Sizes.Length
        foreach ($size in $Sizes) {
            $dim = [byte]($size % 256)
            $writer.Write($dim)
            $writer.Write($dim)
            $writer.Write([uint16]0)
            $writer.Write([uint16]1)
            $writer.Write([uint16]32)
            $writer.Write([uint32]$Frames[$size].Length)
            $writer.Write([uint32]$offset)
            $offset += $Frames[$size].Length
        }
        foreach ($size in $Sizes) { $writer.Write([byte[]]$Frames[$size]) }
        return ,$stream.ToArray()
    } finally {
        $writer.Dispose()
        $stream.Dispose()
    }
}

# 标题栏与任务栏逐像素排版。每档单独留出盘孔、书脊和对勾，外圈保留一像素透明边。
function Set-Win98Pixels([Bitmap]$Canvas) {
    $colors = @{
        '#' = '#15202C'; W = '#FFFFFF'; M = '#DFE8F0'; S = '#A4AFBF'; D = '#637185'
        B = '#08206B'; A = '#295CAC'; C = '#B2EFF4'; V = '#CAC2EC'; P = '#F7D8E6'
        L = '#56F6C2'; G = '#05C789'; T = '#008866'; H = '#00574E'; O = '#8784A5B9'
    }
    $rows = switch ($Canvas.Width) {
        16 {
            '................'
            '....####........'
            '.###WWWM#.......'
            '.#W#BAAA####....'
            '.#S#BBBB#SCW##..'
            '.#M#WWWW#MWWM#..'
            '.#M#WMMW#SVCMS#.'
            '.#S#WMWM##O#SD#.'
            '.#S###WW#W.#SM#.'
            '.##LGT###SOWMP#.'
            '.#LGTTW###SVM#..'
            '.#GWTWT##MWW#...'
            '.#GTWTT#.###....'
            '..#TTT#.........'
            '...###..........'
            '................'
        }
        24 {
            '........................'
            '.......#####............'
            '..#####WWWWM#...........'
            '..#WWMSS####D#..........'
            '..#MD###BBAAA#####......'
            '..#SD#BBAAABB#SSMC##....'
            '..#MD#BBBMWWW#SSMWMW#...'
            '..#WD#WWWWMMS#SVCWWWS#..'
            '..#WD#WMSSSSM#MMWWCMS#..'
            '..#MD#WSWWWSM#WMSVSSSD#.'
            '..#MD#WSWWWSM##OWDSSSD#.'
            '..#MD#WSWMWMS#O..#DSMM#.'
            '..#SD##SWWWSM#O..#SSMP#.'
            '..###LL##WWSM#WSOWMMPM#.'
            '.##WLGGTT##SM###SMVMW#..'
            '.#LLGGTTWW#WM#MSWWWM#...'
            '.#LGGGTWWT#WM#MSSMS#....'
            '.#GGWTWWTT#SS#####......'
            '.#TGWWWTTH###...........'
            '..#TTWTTH##.............'
            '..#TGTTTH#..............'
            '...##TH##...............'
            '.....##.................'
            '........................'
        }
        32 {
            '................................'
            '..........######................'
            '.....#####WWWWWM#...............'
            '..###WWWWWMMMSSSM#..............'
            '..#WWMSSSSS###DD##..............'
            '..#MWM#####BAAAAB#######........'
            '..#SMD#BBAAAAAABB#SMMSCC##......'
            '..#SWD#BWWAWWAWAB#DSSSMCWM##....'
            '..#MWD#BBBBBBMMMW#DSSVCWWWWM#...'
            '..#MWD#WWWWWWWWWM#SMMVCWWWWWS#..'
            '..#MWD#WWMMSSSSWM#MCMWWWWCMSD#..'
            '..#MWD#WMSSMWWSWM#MWMMMCCMMSSD#.'
            '..#MSD#WMSWWWWSWM#WWWMSVSSSSSD#.'
            '..#SSD#WMSWWWWSWM##DD#MSSSSSSD#.'
            '..#MWD#WMSWWMWSWM#OWWSD#SSSSSD#.'
            '..#MWD#WMSWSSWSWM#W..WODSSSMMD#.'
            '..#MWD#WMSWWMWSWM#W..OMDSSMMMD#.'
            '..#MWD#WMSWWWWSWM#MWWO#WMMMPVD#.'
            '..#MWD##MSWWWWSWM##DS#WWMMVMMW#.'
            '..#M##LL##WWMSSWM#MSWMSSMWMWWM#.'
            '..##WLLLGT##SMMWM#MMSMWWWWWWM#..'
            '.#WWLLGGGGTT#WWWM#SSMWWWWWMC#...'
            '.#LLGGGGTTWW#WWMM#SMWWMMCM##....'
            '.#LGGGGTTWWT#MMMS#MWWMMS##......'
            '.#GGWWGTWWTT#SDD##MSMM##........'
            '.#GGGWWWWTTH###...####..........'
            '..#GGTWWTTH#....................'
            '..#TGGGTTTH#....................'
            '...#TGGTTH#.....................'
            '....##TT##......................'
            '......##........................'
            '................................'
        }
    }
    if ($rows.Length -ne $Canvas.Height -or ($rows | Where-Object { $_.Length -ne $Canvas.Width })) {
        throw "像素稿尺寸错误 $($Canvas.Width)px"
    }
    for ($y = 0; $y -lt $Canvas.Height; $y++) {
        for ($x = 0; $x -lt $Canvas.Width; $x++) {
            $pixel = [string]$rows[$y][$x]
            if ($pixel -ne '.') { $Canvas.SetPixel($x, $y, [Color]$colors[$pixel]) }
        }
    }
}

# 轮廓与材质共用 256 单位画布。线宽由最终像素尺寸决定，色块直接在透明层上合成。
function Draw-IconShape(
    [Graphics]$G, [single[]]$XY, [Color[]]$Fill, [single]$Angle = 90,
    [single]$Width = 0, [Color]$Edge = '#131C28', [switch]$Line, [switch]$Oval
) {
    $path = [GraphicsPath]::new()
    $brush = $pen = $null
    try {
        if ($Oval) {
            $path.AddEllipse($XY[0], $XY[1], $XY[2], $XY[3])
        } else {
            for ($i = 2; $i -lt $XY.Length; $i += 2) {
                $path.AddLine($XY[$i-2], $XY[$i-1], $XY[$i], $XY[$i+1])
            }
            if (!$Line) { $path.CloseFigure() }
        }
        if ($Fill) {
            if ($Fill.Length -eq 1) {
                $brush = [SolidBrush]::new($Fill[0])
            } else {
                $brush = [LinearGradientBrush]::new($path.GetBounds(), $Fill[0], $Fill[1], $Angle)
            }
            $G.FillPath($brush, $path)
        }
        if ($Width) {
            $pen = [Pen]::new($Edge, $Width)
            $pen.LineJoin = [LineJoin]::Round
            $G.DrawPath($pen, $path)
        }
    } finally {
        if ($pen) { $pen.Dispose() }
        if ($brush) { $brush.Dispose() }
        $path.Dispose()
    }
}

function Draw-IconLabel([Graphics]$G, [string]$Text, [RectangleF]$Bounds, [Color]$Color) {
    # 将字形轮廓放进纸封坐标系，随封面一起投影，不受桌面 DPI 和字体抗锯齿设置影响。
    $path = [GraphicsPath]::new()
    $font = [FontFamily]::new('Tahoma')
    $brush = [SolidBrush]::new($Color)
    $format = [StringFormat]::GenericTypographic
    $state = $G.Save()
    try {
        $path.AddString($Text, $font, [int][FontStyle]::Bold, 32, [PointF]::Empty, $format)
        $box = $path.GetBounds()
        $G.TranslateTransform($Bounds.X, $Bounds.Y)
        $G.ScaleTransform(($Bounds.Width / $box.Width), ($Bounds.Height / $box.Height))
        $G.TranslateTransform(-$box.X, -$box.Y)
        $G.FillPath($brush, $path)
    } finally {
        $G.Restore($state)
        $format.Dispose()
        $brush.Dispose()
        $font.Dispose()
        $path.Dispose()
    }
}

function Draw-SilverDisc([Graphics]$G, [int]$Size, [single]$Stroke) {
    # 两侧反光共用半周的色标。只按方位角插值，青、紫、粉色仅出现在白光两翼。
    $degrees = 0, 9, 16, 21, 26, 35, 58, 86, 105, 130, 145, 151, 157, 164, 171, 180
    $colors = [Color[]]@(
        '#FFFFFF', '#FFFFFF', '#F2FCFF', '#B2EFF7', '#C7CEE8', '#9AA9BD', '#58667B', '#ADBACA',
        '#E4EEF5', '#7788A0', '#B1B9CD', '#D9CCF2', '#FFDCE6', '#FFF4D6', '#FFFFFF', '#FFFFFF'
    )
    $rim = [PointF[]]::new(360)
    $silver = [Color[]]::new(360)
    $stop = 0
    for ($i = 0; $i -lt 360; $i++) {
        $radians = ($i - 71) * [Math]::PI / 180
        $rim[$i] = [PointF]::new((164 + 84 * [Math]::Cos($radians)), (124 + 84 * [Math]::Sin($radians)))
        $a = $i % 180
        if (!$a) { $stop = 0 }
        if ($a -eq $degrees[$stop + 1]) { $stop++ }
        $t = ($a - $degrees[$stop]) / ($degrees[$stop + 1] - $degrees[$stop])
        $t = $t * $t * (3 - 2 * $t)
        $c = $colors[$stop]
        $d = $colors[$stop + 1]
        $silver[$i] = [Color]::FromArgb(($c.R + ($d.R - $c.R) * $t),
            ($c.G + ($d.G - $c.G) * $t), ($c.B + ($d.B - $c.B) * $t))
    }
    $metal = [PathGradientBrush]::new($rim)
    try {
        $metal.CenterColor = [Color]'#ECF2F9'
        $metal.SurroundColors = $silver
        $blend = [Blend]::new(3)
        $blend.Positions = [single[]](0, .28, 1)
        $blend.Factors = [single[]](0, .045, 1)
        $metal.Blend = $blend
        $G.FillEllipse($metal, 80, 40, 168, 168)
    } finally { $metal.Dispose() }

    $edge = [Math]::Max(1.8, $Stroke * .62)
    Draw-IconShape $G (83,43,162,162) -Oval -Width $edge -Edge White
    Draw-IconShape $G (80,40,168,168) -Oval -Width $Stroke
    # 半透明夹环覆盖银层，轴孔直接挖空。小尺寸放大轴孔以抵消抗锯齿的影响。
    $hole = if ($Size -le 64) { 150,110,28,28 } else { 153,113,22,22 }
    $lip = if ($Size -le 64) { 148,108,32,32 } else { 151,111,26,26 }
    $G.CompositingMode = [CompositingMode]::SourceCopy
    Draw-IconShape $G (138,98,52,52) -Oval -Fill '#B1F3FBFF','#79657992' -Angle 50
    Draw-IconShape $G $hole -Oval -Fill '#00000000'
    $G.CompositingMode = [CompositingMode]::SourceOver
    Draw-IconShape $G (138,98,52,52) -Oval -Width $edge -Edge '#495669'
    Draw-IconShape $G (141,101,46,46) -Oval -Width $edge -Edge White
    Draw-IconShape $G $lip -Oval -Width $edge -Edge White
    Draw-IconShape $G $hole -Oval -Width $edge -Edge '#37465B'
}

function Draw-DvdCase([Graphics]$G, [int]$Size, [single]$Stroke) {
    $fine = [Math]::Max(1.4, $Stroke * .56)
    # 白色注塑书脊、折边和上盖，最后沿外轮廓一次描黑。
    Draw-IconShape $G (16,26,36,37,36,227,16,213) '#F7FCFF','#798799' 0
    Draw-IconShape $G (19,31,24,34,24,213,19,210) '#FFFFFF','#B6C3D0' 0
    Draw-IconShape $G (32,36,32,221) -Line -Width $fine -Edge '#586374'
    Draw-IconShape $G (16,26,126,7,146,17,36,37) White,'#BBC8D6' 80 -Width $fine -Edge '#515E71'
    Draw-IconShape $G (25,26,125,9,137,15,37,33) '#FFFFFF','#DAE3EF' 60
    Draw-IconShape $G (32,28,131,12) -Line -Width $fine -Edge '#94A0B1'

    $state = $G.Save()
    $front = [Matrix]::new(1, (-20/110), 0, 1, 36, 37)
    try {
        $G.MultiplyTransform($front)
        Draw-IconShape $G (0,0,110,0,110,190,0,190) White,'#9EABBB' 45 -Width $fine -Edge '#475264'
        Draw-IconShape $G (4,4,105,4,105,184,4,184) White,'#E4E8EE' 55 -Width $fine -Edge '#8D9AAA'
        Draw-IconShape $G (5,6,104,6,104,33,5,33) '#071A63','#396BB2' 0
        if ($Size -ge 128) {
            Draw-IconLabel $G 'PC DVD-ROM' ([RectangleF]::new(11,14,87,11)) White
            Draw-IconShape $G (6,35,104,35) -Line -Width 1.5 -Edge '#5279A5'
        } else {
            Draw-IconLabel $G 'PC' ([RectangleF]::new(12,12,24,15)) White
            Draw-IconShape $G (46,17,95,17) -Line -Width 4 -Edge '#EBF6FF'
            Draw-IconShape $G (46,24,80,24) -Line -Width 3 -Edge '#BBDEFF'
        }
        # 典藏纸封的双道压线与菱形角饰，在 48 / 64 像素只留一道框。
        Draw-IconShape $G (15,49,94,49,94,165,15,165) -Width $fine -Edge '#778CA4'
        if ($Size -ge 128) {
            Draw-IconShape $G (27,54,82,54,89,61,89,153,82,160,27,160,20,153,20,61) -Width 1 -Edge '#9BAEC0'
            foreach ($y in 54, 160) {
                Draw-IconShape $G (49,$y,55,($y-4),61,$y,55,($y+4)) '#5C7695'
            }
            Draw-IconLabel $G 'GV' ([RectangleF]::new(34,92,42,22)) '#425F82'
            Draw-IconShape $G (35,122,74,122) -Line -Width 1.5 -Edge '#748CA4'
            Draw-IconShape $G (49,122,55,118,61,122,55,126) '#597797'
        } else {
            Draw-IconShape $G (37,104,55,90,73,104,55,118) '#6381A4'
        }
        Draw-IconShape $G (1,1,108,1,108,3,3,3,3,186,1,186) White
        Draw-IconShape $G (7,6,27,6,17,183,7,183) '#2AFFFFFF','#00FFFFFF' 0
    } finally {
        $G.Restore($state)
        $front.Dispose()
    }
    Draw-IconShape $G (16,26,126,7,146,17,146,207,36,227,16,213) -Width $Stroke
}

function Draw-SecurityShield([Graphics]$G, [single]$Stroke) {
    $outline = 51,153,72,163,95,169,94,196,91,211,85,223,74,235,61,244,51,249,
        41,244,28,235,17,223,11,211,8,196,7,169,30,163
    Draw-IconShape $G $outline '#EBFFF9','#006452' 60
    Draw-IconShape $G (51,159,71,168,90,173,88,199,84,213,76,226,64,236,51,243,34,232,21,218,14,198,12,173,31,168) '#6BFFD9','#00A984' 75
    Draw-IconShape $G (51,166,70,174,84,178,82,198,78,211,70,223,60,231,51,236,37,226,26,213,21,199,18,178,32,174) '#13D993','#008F64' 95
    Draw-IconShape $G (51,166,70,174,84,178,82,198,78,211,70,223,60,231,51,236) '#009D76','#005846' 85
    Draw-IconShape $G (17,200,15,175,32,171,51,163,70,171,87,175) -Line -Width 3.2 -Edge White
    Draw-IconShape $G $outline -Width $Stroke
    # 实心折线保证小尺寸下对勾仍有连续的白色笔画。
    Draw-IconShape $G (24,200,32,192,45,204,70,178,79,186,45,222) '#005746'
    Draw-IconShape $G (24,197,32,189,45,201,70,175,79,183,45,218) White
}

function New-Win98Png([int]$Size) {
    $canvas = [Bitmap]::new($Size, $Size, [PixelFormat]::Format32bppArgb)
    $stream = [IO.MemoryStream]::new()
    try {
        if ($Size -le 32) {
            Set-Win98Pixels $canvas
        } else {
            # 按目标分辨率加粗外轮廓。只对当前尺寸做超采样，透明边缘不混入底色。
            $side = $Size * 3
            $stroke = [Math]::Max(3.2, 256.0 / $Size)
            $art = [Bitmap]::new($side, $side, [PixelFormat]::Format32bppPArgb)
            $g = [Graphics]::FromImage($art)
            $output = [Graphics]::FromImage($canvas)
            try {
                $g.SmoothingMode = [SmoothingMode]::AntiAlias
                $g.PixelOffsetMode = [PixelOffsetMode]::Half
                $margin = if ($Size -le 64) { 3 } else { 0 }
                $scale = ($side - 2 * $margin) / 256
                $g.TranslateTransform($margin, $margin)
                $g.ScaleTransform($scale, $scale)
                Draw-SilverDisc $g $Size $stroke
                Draw-DvdCase $g $Size $stroke
                Draw-SecurityShield $g $stroke
                $output.InterpolationMode = [InterpolationMode]::HighQualityBilinear
                $output.PixelOffsetMode = [PixelOffsetMode]::Half
                $output.DrawImage($art, 0, 0, $Size, $Size)
            } finally {
                $output.Dispose()
                $g.Dispose()
                $art.Dispose()
            }
        }
        $canvas.Save($stream, [ImageFormat]::Png)
        return ,$stream.ToArray()
    } finally {
        $stream.Dispose()
        $canvas.Dispose()
    }
}

function New-SourceFrames([Bitmap]$Image, [int[]]$Sizes) {
    $frames = @{}
    if ($image.Width -ne $image.Height) { throw '请输入方形源图。' }
    $crop = Get-IconCrop $image
    Write-Host "源图 $($image.Width)×$($image.Height)  裁剪 $crop"
    $card = [Bitmap]::new($crop.Width, $crop.Height, [PixelFormat]::Format32bppArgb)
    try {
        # 先隔离裁剪区域，防止双三次缩小采样到原图的背景或投影。
        $graphics = [Graphics]::FromImage($card)
        try {
            # 显式指定像素宽高，否则 300 DPI 的 JPG 会按物理尺寸缩小。
            $graphics.CompositingMode = [CompositingMode]::SourceCopy
            $graphics.DrawImage($image, -$crop.X, -$crop.Y, $image.Width, $image.Height)
        } finally {
            $graphics.Dispose()
        }
        foreach ($size in $Sizes) { $frames[$size] = New-IconPng $card $size }
        return $frames
    } finally {
        $card.Dispose()
    }
}

function Assert-IconPng([Bitmap]$Image, [int]$Size) {
    if ($Image.RawFormat.Guid -ne [ImageFormat]::Png.Guid -or $Image.Width -ne $Size -or
        $Image.Height -ne $Size -or $Image.PixelFormat -ne [PixelFormat]::Format32bppArgb) {
        throw "PNG 尺寸或像素格式有误 ${Size}px"
    }
    if (!$Win98BuiltIn) { return }
    # 检查整圈透明留白，避免抗锯齿或描边在最外一行被截断。
    $end = $Size - 1
    for ($i = 0; $i -lt $Size; $i++) {
        if ($Image.GetPixel($i, 0).A -or $Image.GetPixel(0, $i).A -or
            $Image.GetPixel($i, $end).A -or $Image.GetPixel($end, $i).A) {
            throw "图标外围不透明 ${Size}px"
        }
    }
    if ($Image.GetPixel($Size / 2, $Size / 2).A -ne 255) { throw "缺少不透明盒身 ${Size}px" }
    $holeY = if ($Size -le 32) { $Size / 2 } else { [Math]::Floor(124 * $Size / 256) }
    if ($Image.GetPixel([Math]::Floor(164 * $Size / 256), $holeY).A -ne 0) {
        throw "盘芯孔不透明 ${Size}px"
    }
}

$icoSizes = @(16, 24, 32, 48, 64, 128, 256)
if ($Win98BuiltIn) {
    $frames = @{}
    foreach ($size in ($icoSizes + 512)) { $frames[$size] = New-Win98Png $size }
} else {
    $image = [Bitmap]::new((Get-Item -LiteralPath $Source).FullName)
    try { $frames = New-SourceFrames $image ($icoSizes + 512) }
    finally { $image.Dispose() }
}

$app = Join-Path (Split-Path -Parent $PSScriptRoot) 'apps\host-app'
$icons = Join-Path $app 'src-tauri\icons'
$assets = Join-Path $app 'src\assets'
[void][IO.Directory]::CreateDirectory($icons)
[void][IO.Directory]::CreateDirectory($assets)
$pngFiles = [ordered]@{
    'src-tauri\icons\32x32.png' = 32
    'src-tauri\icons\64x64.png' = 64
    'src-tauri\icons\128x128.png' = 128
    'src-tauri\icons\128x128@2x.png' = 256
    'src-tauri\icons\icon.png' = 512
    'src\assets\brand-icon.png' = 128
}
foreach ($entry in $pngFiles.GetEnumerator()) {
    $path = Join-Path $app $entry.Key
    $size = $entry.Value
    [IO.File]::WriteAllBytes($path, $frames[$size])
    $check = [Bitmap]::new($path)
    try {
        Assert-IconPng $check $size
        Write-Host "$([IO.Path]::GetFileName($path))  $((Get-Item -LiteralPath $path).Length) bytes  ${size}×${size} ARGB OK"
    } finally {
        $check.Dispose()
    }
}

$path = Join-Path $icons 'icon.ico'
[IO.File]::WriteAllBytes($path, (New-IconContainer $frames $icoSizes))
$reader = [IO.BinaryReader]::new([IO.File]::OpenRead($path))
try {
    if ($reader.ReadUInt16() -ne 0 -or $reader.ReadUInt16() -ne 1 -or $reader.ReadUInt16() -ne $icoSizes.Length) {
        throw 'ICO 文件头有误。'
    }
    $offset = 6 + 16 * $icoSizes.Length
    foreach ($size in $icoSizes) {
        $dim = $size % 256
        if ($reader.ReadByte() -ne $dim -or $reader.ReadByte() -ne $dim -or $reader.ReadUInt16() -ne 0 -or
            $reader.ReadUInt16() -ne 1 -or $reader.ReadUInt16() -ne 32 -or
            $reader.ReadUInt32() -ne $frames[$size].Length -or $reader.ReadUInt32() -ne $offset) {
            throw "ICO 目录项有误 ${size}px"
        }
        $offset += $frames[$size].Length
    }
    if ($offset -ne $reader.BaseStream.Length) { throw 'ICO 数据长度有误。' }
    # 按已验证的连续偏移读回 ICO 正文，逐帧解码，避免只校验目录。
    foreach ($size in $icoSizes) {
        $stream = [IO.MemoryStream]::new($reader.ReadBytes($frames[$size].Length))
        try {
            $check = [Bitmap]::new($stream)
            try { Assert-IconPng $check $size }
            finally { $check.Dispose() }
        } finally { $stream.Dispose() }
    }
    Write-Host "$([IO.Path]::GetFileName($path))  $offset bytes  $($icoSizes -join '/') px PNG-in-ICO OK"
} finally {
    $reader.Dispose()
}
