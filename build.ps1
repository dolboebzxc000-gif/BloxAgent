#Requires -Version 5.1
<#
.SYNOPSIS
  Releases x64 build of blox-inject.exe + bloxagent.dll into build\bin.
.DESCRIPTION
  Finds vcvars64.bat itself (explicit param, VCVARS64 env, the known
  C:\VisualStudioBuild layout, then vswhere), imports that environment into
  this PowerShell session and drives cmake + ninja (or NMake as fallback).
  No cmd round-trip for the actual build: the workspace path contains
  non-ASCII characters.
#>
[CmdletBinding()]
param(
  [string]$Configuration = "Release",
  [string]$VcVars = "",
  [string]$BuildDir = "",
  [string]$KeyFile = "",
  [string]$PubFile = "",
  [string]$SignerScript = "",
  [string]$LoaderPayloadH = "",
  [switch]$SkipSign,
  [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Definition
if (-not $BuildDir) { $BuildDir = Join-Path $root "build" }

function Find-VcVars {
  param([string]$Explicit)
  $candidates = New-Object System.Collections.Generic.List[string]
  if ($Explicit) { $candidates.Add($Explicit) }
  if ($env:VCVARS64) { $candidates.Add($env:VCVARS64) }
  $candidates.Add("C:\VisualStudioBuild\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat")
  $candidates.Add("C:\VisualStudioBuild\2022\Community\VC\Auxiliary\Build\vcvars64.bat")
  $candidates.Add("C:\VisualStudioBuild\2022\Professional\VC\Auxiliary\Build\vcvars64.bat")
  $candidates.Add("C:\VisualStudioBuild\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat")
  foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if ($pf) {
      $candidates.Add((Join-Path $pf "Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"))
      $candidates.Add((Join-Path $pf "Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"))
      $candidates.Add((Join-Path $pf "Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"))
      $candidates.Add((Join-Path $pf "Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"))
    }
  }
  $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
  if (Test-Path $vswhere) {
    $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if ($found) { $candidates.Add((Join-Path $found.Trim() "VC\Auxiliary\Build\vcvars64.bat")) }
  }
  foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
  return $null
}

$vcvars = Find-VcVars -Explicit $VcVars
if (-not $vcvars) {
  Write-Error "vcvars64.bat not found. Pass -VcVars <path> or set VCVARS64."
  exit 1
}
Write-Host "[build] vcvars: $vcvars"

# Import the MSVC environment produced by vcvars64.bat into this process.
$envDump = & cmd.exe /c "call `"$vcvars`" >nul 2>&1 && set"
if ($LASTEXITCODE -ne 0) { Write-Error "vcvars64.bat failed with exit code $LASTEXITCODE"; exit 1 }
foreach ($line in $envDump) {
  if ($line -match "^([^=]+)=(.*)$") {
    $name = $matches[1]
    $value = $matches[2]
    if ($name -and -not $name.StartsWith("=")) { Set-Item -Path ("env:" + $name) -Value $value }
  }
}

# English compiler output: CMake only filters the localized "including file:"
# notes when it can parse them, and CL's diagnostics stay greppable.
$env:VSLANG = "1033"

$cmake = "cmake"
if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
  $cmake = "C:\Program Files\CMake\bin\cmake.exe"
  if (-not (Test-Path $cmake)) { Write-Error "cmake not found"; exit 1 }
}

if ($Clean -and (Test-Path -LiteralPath $BuildDir)) {
  Write-Host "[build] cleaning $BuildDir"
  Remove-Item -LiteralPath $BuildDir -Recurse -Force
}

$ninja = Get-Command ninja -ErrorAction SilentlyContinue
$genArgs = @()
if ($ninja) {
  Write-Host "[build] generator: Ninja ($($ninja.Source))"
  $genArgs = @("-G", "Ninja")
} else {
  Write-Host "[build] generator: NMake Makefiles"
  $genArgs = @("-G", "NMake Makefiles")
}

$configure = @("-S", $root, "-B", $BuildDir) + $genArgs + @("-DCMAKE_BUILD_TYPE=$Configuration")
Write-Host "[build] cmake $($configure -join "" "")"
& $cmake @configure
if ($LASTEXITCODE -ne 0) { Write-Error "configure failed"; exit $LASTEXITCODE }

& $cmake --build $BuildDir --config $Configuration --parallel
if ($LASTEXITCODE -ne 0) { Write-Error "build failed"; exit $LASTEXITCODE }

$bin = Join-Path $BuildDir "bin"
$exe = Join-Path $bin "blox-inject.exe"
$dll = Join-Path $bin "bloxagent.dll"
$probe = Join-Path $bin "pipeprobe.exe"
$missing = @()
foreach ($f in @($exe, $dll, $probe)) { if (-not (Test-Path -LiteralPath $f)) { $missing += $f } }
if ($missing.Count -gt 0) { Write-Error ("missing artifacts: " + ($missing -join ", ")); exit 1 }

# ---------------------------------------------------------------- signing
# The injector refuses a payload without a valid sidecar signature and refuses to run at
# all when its own .slcsig no longer matches .text, so a release build is not finished
# until both are stamped. -SkipSign exists for builds made without the private key; such
# a binary prints "unsigned development build" and cannot inject anything.
$sig = $dll + ".sig"

# ECDSA is randomized, so signing the same .text again changes the .sig bytes and with
# them the artifact hashes. Keep an existing signature that already verifies: the loader
# ships its own copy of both (payload.h) and a churning sidecar only creates noise.
# verify writes its refusal to stderr, and PowerShell 5.1 turns native stderr into an
# ErrorRecord that $ErrorActionPreference=Stop would promote to a terminating error.
function Invoke-Verify([string]$Path, [string]$SigPath = "") {
  $eap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    if ($SigPath) {
      $text = (& $exe verify --dll $Path --sig $SigPath --json 2>$null) -join " "
    } else {
      $text = (& $exe verify --dll $Path --json 2>$null) -join " "
    }
    return @{ code = $LASTEXITCODE; text = $text }
  } finally {
    $ErrorActionPreference = $eap
  }
}

function Test-PayloadSig([string]$Path) {
  if (-not (Test-Path -LiteralPath ($Path + ".sig"))) { return $false }
  $r = Invoke-Verify $Path
  return ($r.code -eq 0 -and $r.text -match '"ok":true')
}

if (-not $SkipSign) {
  if (-not $KeyFile -or -not $PubFile -or -not $SignerScript) {
    Write-Error "signing needs -KeyFile, -PubFile and -SignerScript from the loader repo (use -SkipSign for an unsigned build)"
    exit 1
  }
  if (-not (Test-Path -LiteralPath $KeyFile)) { Write-Error "private key not found: $KeyFile (use -SkipSign for an unsigned build)"; exit 1 }
  if (-not (Test-Path -LiteralPath $PubFile)) { Write-Error "public key not found: $PubFile"; exit 1 }
  if (-not (Test-Path -LiteralPath $SignerScript)) { Write-Error "signer script not found: $SignerScript"; exit 1 }
  if (Test-PayloadSig $dll) {
    Write-Host "[build] payload signature is valid for this .text, keeping $sig"
  } else {
    Write-Host "[build] signing $dll"
    $global:LASTEXITCODE = 0
    & (Join-Path $root "injector\sign_payload.ps1") -Dll $dll -Key $KeyFile
    # $LASTEXITCODE is whatever the verify call above left behind, so the freshly written
    # signature is what decides, not the exit code of the signer.
    if (-not (Test-PayloadSig $dll)) { Write-Error "payload signing failed"; exit 1 }
  }
  # probe.dll is the test payload; the injector checks it like the real one.
  $probeDll = Join-Path $bin "probe.dll"
  if (Test-Path -LiteralPath $probeDll) {
    if (Test-PayloadSig $probeDll) {
      Write-Host "[build] probe signature is valid, keeping it"
    } else {
      $global:LASTEXITCODE = 0
      & (Join-Path $root "injector\sign_payload.ps1") -Dll $probeDll -Key $KeyFile
      if (-not (Test-PayloadSig $probeDll)) { Write-Error "probe signing failed"; exit 1 }
    }
  }
  Write-Host "[build] stamping $exe"
  & $SignerScript -exe $exe -key $KeyFile -pubfile $PubFile
  if ($LASTEXITCODE -ne 0) { Write-Error "injector signing failed"; exit 1 }
  $self = & $exe list --json 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Error ("signed injector does not start: " + ($self -join " ")); exit 1 }
  if (($self -join " ") -notmatch '"ok":true') { Write-Error ("self-signature check failed: " + ($self -join " ")); exit 1 }

  # The loader carries its own copy of the DLL and of the signature: pack.exe embeds the
  # encrypted image plus the 64 bytes of .sig into src/payload.h. Rebuilding the DLL with
  # different .text leaves that pair stale, and the operator would first find out when the
  # loader refuses the payload at stage=verify. Check it here instead of guessing.
  if ($LoaderPayloadH -and (Test-Path -LiteralPath $LoaderPayloadH)) {
    $hdr = Get-Content -LiteralPath $LoaderPayloadH -Raw
    $sigMatch = [regex]::Match($hdr, 'kPayloadSig\[64\]\s*=\s*\{([^}]*)\}')
    $sizeMatch = [regex]::Match($hdr, 'kPlainSize\s*=\s*(\d+)')
    if ($sigMatch.Success) {
      $bytes = [byte[]]([regex]::Matches($sigMatch.Groups[1].Value, '0x([0-9A-Fa-f]{2})') | ForEach-Object { [Convert]::ToByte($_.Groups[1].Value, 16) })
      $cSig = Join-Path ([System.IO.Path]::GetTempPath()) ("blox-sigcheck-" + [guid]::NewGuid().ToString("N") + ".sig")
      [System.IO.File]::WriteAllBytes($cSig, $bytes)
      $loaderRes = Invoke-Verify $dll $cSig
      $loaderOk = ($loaderRes.code -eq 0 -and $loaderRes.text -match '"ok":true')
      Remove-Item -LiteralPath $cSig -Force
      if ($loaderOk) {
        Write-Host "[build] loader payload.h: embedded signature matches this .text"
        if ($sizeMatch.Success -and [int]$sizeMatch.Groups[1].Value -ne (Get-Item -LiteralPath $dll).Length) {
          Write-Warning ("loader payload.h was packed from a " + $sizeMatch.Groups[1].Value + "-byte DLL, the current one is " + (Get-Item -LiteralPath $dll).Length + " bytes: repack before shipping")
        }
      } else {
        Write-Warning "loader payload.h embeds a signature for a DIFFERENT .text: the loader will be refused at stage=verify"
        Write-Warning ("repack and relink: tools/build/pack.exe '" + $dll + "' @bapeCode src/payload.h 150000 '" + $sig + "'")
      }
    }
  }
} else {
  Write-Host "[build] -SkipSign: payload and injector stay unsigned"
}

Write-Host ""
Write-Host "[build] ok"
foreach ($f in @($exe, $dll, $probe)) {
  $item = Get-Item -LiteralPath $f
  Write-Host ("  {0}  {1} bytes" -f $item.FullName, $item.Length)
}
if (-not $SkipSign) {
  foreach ($f in @($exe, $dll, $sig)) {
    $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
    Write-Host ("  sha256 {0}  {1}" -f $h.ToLower(), (Split-Path -Leaf $f))
  }
}
exit 0
