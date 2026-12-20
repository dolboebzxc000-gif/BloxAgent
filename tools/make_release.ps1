<#
.SYNOPSIS
  Собирает переносимый каталог и ZIP с BloxAgent.
.DESCRIPTION
  build.ps1 -> release\BloxAgent-<версия>\ (бинарники, GUI, SDK, доки, SHA256SUMS.txt)
  -> release\BloxAgent-<версия>.zip. Версия берётся из файла VERSION.
.EXAMPLE
  .\tools\make_release.ps1
  .\tools\make_release.ps1 -SkipBuild -KeepFolder
#>
[CmdletBinding()]
param(
  [switch]$SkipBuild,
  [switch]$KeepFolder
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$releaseRoot = Join-Path $root "release"

$version = "0.0.0"
$versionFile = Join-Path $root "VERSION"
if (Test-Path $versionFile) { $version = (Get-Content $versionFile -Raw).Trim() }
$name = "BloxAgent-$version"
$stage = Join-Path $releaseRoot $name
$zip = Join-Path $releaseRoot "$name.zip"

if (-not $SkipBuild) {
  Write-Host "[release] сборка..." -ForegroundColor Cyan
  & (Join-Path $root "build.ps1")
  if ($LASTEXITCODE -ne 0) { Write-Host "[release] build.ps1 упал с кодом $LASTEXITCODE" -ForegroundColor Red; exit 1 }
}

foreach ($f in @("build\bin\blox-inject.exe", "build\bin\bloxagent.dll", "build\bin\bloxagent.offsets.json")) {
  $p = Join-Path $root $f
  if (-not (Test-Path $p)) { Write-Host "[release] нет файла: $f (собери без -SkipBuild)" -ForegroundColor Red; exit 1 }
}

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage "build\bin") -Force | Out-Null

Copy-Item (Join-Path $root "build\bin\*") (Join-Path $stage "build\bin") -Force
Remove-Item (Join-Path $stage "build\bin\*.exp"), (Join-Path $stage "build\bin\*.lib") -ErrorAction SilentlyContinue

foreach ($item in @("start.ps1", "README.md", "STATUS_RU.md", "mcp.example.json", "VERSION")) {
  $p = Join-Path $root $item
  if (Test-Path $p) { Copy-Item $p $stage -Force }
}

# Каталоги кода и доков: без кешей и временных файлов.
foreach ($dir in @("gui", "agent", "docs", "tools")) {
  $src = Join-Path $root $dir
  if (-not (Test-Path $src)) { continue }
  $dst = Join-Path $stage $dir
  Copy-Item $src $dst -Recurse -Force
}
Get-ChildItem $stage -Recurse -Directory | Where-Object { $_.Name -eq "__pycache__" } | Remove-Item -Recurse -Force
Get-ChildItem $stage -Recurse -File -Include "*.pyc" | Remove-Item -Force

# offsetlab и integration нужны только разработчику, в релиз не идут.
Remove-Item (Join-Path $stage "tools\make_release.ps1") -ErrorAction SilentlyContinue

$files = Get-ChildItem $stage -Recurse -File | Sort-Object FullName
$lines = foreach ($f in $files) {
  $rel = $f.FullName.Substring($stage.Length + 1).Replace("\", "/")
  $hash = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
  "$hash  $rel"
}
$sums = Join-Path $stage "SHA256SUMS.txt"
Set-Content -Path $sums -Value $lines -Encoding ASCII

$total = ($files | Measure-Object Length -Sum).Sum
Write-Host ("[release] {0}: {1} файлов, {2:N1} КиБ" -f $name, $files.Count, ($total / 1KB)) -ForegroundColor Green

if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
$zipSize = (Get-Item $zip).Length
Write-Host ("[release] ZIP: {0} ({1:N1} КиБ)" -f $zip, ($zipSize / 1KB)) -ForegroundColor Green
Write-Host ("[release] распакованный каталог: {0}" -f $stage)
if (-not $KeepFolder) { Write-Host "[release] каталог оставлен для проверки; удали вручную после теста" -ForegroundColor DarkGray }
exit 0