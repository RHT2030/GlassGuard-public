$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$propsXml = [xml](Get-Content (Join-Path $repoRoot "Directory.Build.props"))
$appVersion = [string]$propsXml.Project.PropertyGroup.Version
if ([string]::IsNullOrWhiteSpace($appVersion)) { $appVersion = "1.1.1" }

$testsProj = Join-Path $repoRoot "tests\GlassGuard.Tests\GlassGuard.Tests.csproj"
$serviceProj = Join-Path $repoRoot "src\GlassGuard.Service\GlassGuard.Service.csproj"
$appProj = Join-Path $repoRoot "src\GlassGuard.App\GlassGuard.App.csproj"
$packageDir = Join-Path $repoRoot ("dist\Package-" + [guid]::NewGuid().ToString('N'))
$installerOutDir = Join-Path $repoRoot "dist\installer\$appVersion"
$issPath = Join-Path $repoRoot "installer\GlassGuard.iss"

Write-Host "==> 1. Building GlassGuard v$appVersion regression suite (Release)..." -ForegroundColor Cyan
dotnet build $testsProj -c Release -m:1 -p:UseSharedCompilation=false
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> 2. Running unit tests..." -ForegroundColor Cyan
dotnet test $testsProj -c Release --no-build --verbosity normal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> 3. Publishing unified self-contained package (win-x64)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $packageDir -Force | Out-Null
New-Item -ItemType Directory -Path $installerOutDir -Force | Out-Null

dotnet publish $serviceProj -c Release -r win-x64 --self-contained true -m:1 -p:UseSharedCompilation=false -o $packageDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

dotnet publish $appProj -c Release -r win-x64 --self-contained true -m:1 -p:UseSharedCompilation=false -o $packageDir
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

foreach ($req in @("GlassGuard.App.exe", "GlassGuard.Service.exe", "wwwroot\index.html", "Assets\GlassGuard.ico")) {
    $full = Join-Path $packageDir $req
    if (-not (Test-Path $full)) { throw "Missing published artifact: $full" }
}

Write-Host "==> 4. Creating portable ZIP archive..." -ForegroundColor Cyan
$portableZip = Join-Path $installerOutDir "GlassGuard-$appVersion-win-x64-portable.zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archiveTemp = "$packageDir.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($packageDir, $archiveTemp, [IO.Compression.CompressionLevel]::Optimal, $false)
[IO.File]::Move($archiveTemp, $portableZip, $true)

Write-Host "==> 5. Compiling Windows Setup Installer via Inno Setup 6 (ISCC.exe)..." -ForegroundColor Cyan
$isccCandidates = @(
    (Get-Command "ISCC.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
    (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
) | Where-Object { $_ -and (Test-Path $_) }

$iscc = $isccCandidates | Select-Object -First 1
if (-not $iscc) {
    throw "ISCC.exe (Inno Setup 6) not found. Install via: winget install JRSoftware.InnoSetup --scope user"
}

& $iscc "/Q" "/DPackageDir=$packageDir" "/DMyAppVersion=$appVersion" "/O$installerOutDir" $issPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> 6. Cleaning temporary staging folder and generating SHA256SUMS.txt..." -ForegroundColor Cyan
$stage = Get-Item -LiteralPath $packageDir
$distRoot = (Get-Item -LiteralPath (Join-Path $repoRoot 'dist')).FullName
if ($stage.Parent.FullName -eq $distRoot -and $stage.Name -match '^Package-[0-9a-f]{32}$' -and
    -not ($stage.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
    (Test-Path -LiteralPath (Join-Path $stage.FullName 'GlassGuard.App.exe'))) {
    Remove-Item -LiteralPath $stage.FullName -Recurse -Force
}
$checksumFile = Join-Path $installerOutDir "SHA256SUMS.txt"
Get-ChildItem -Path $installerOutDir -File |
    Where-Object { $_.Extension -in @(".exe", ".zip") } |
    Sort-Object Name |
    ForEach-Object {
        $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash *$($_.Name)"
    } | Set-Content -Path $checksumFile -Encoding UTF8

Get-ChildItem -Path $installerOutDir -File | Select-Object Name, Length | Format-Table -AutoSize
Get-Content $checksumFile
