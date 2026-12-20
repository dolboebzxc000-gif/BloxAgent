<#
.SYNOPSIS
  Снятие Luau-оффсетов BloxAgent одной командой: dump -> scan -> emit.
.DESCRIPTION
  Читает память живого RobloxPlayerBeta.exe через offsetlab (только PROCESS_VM_READ),
  проверяет, что клиент уже в игре, снимает образ EXE (и DLL для справки), сканирует
  набор сигнатур из scripts\luau_signatures.json и пишет build\offsets.json.

  В процесс ничего не пишет, ничего не инжектит и не убивает. Пока клиент на экране
  логина, Luau в памяти не расшифрован и ловить нечего: скрипт скажет об этом и выйдет
  с кодом 2, не тратя время на дамп.

  Коды возврата:
    0 — offsets.json записан;
    1 — ошибка (нет offsetlab, дамп/emit упали, ничего не нашлось);
    2 — нет подходящего процесса или клиент не в игре.
.PARAMETER ProcessName
  Имя процесса клиента. По умолчанию RobloxPlayerBeta.exe.
.PARAMETER TargetPid
  Конкретный pid, если клиентов несколько. 0 — выбрать самому.
.PARAMETER Force
  Не проверять наличие Luau в памяти и идти дальше, даже если dump вернул код 3.
.PARAMETER FromImage
  Готовый образ (.image.bin или .merged.bin): пропустить поиск процесса, пробу и дамп,
  сразу scan + emit. Нужен, когда правишь сигнатуры и не хочешь дампать заново.
.PARAMETER OutDir
  Корень дампов offsetlab. По умолчанию build\offsetdump.
.PARAMETER OffsetsPath
  Куда писать offsets.json. По умолчанию build\offsets.json.
.PARAMETER SignaturesPath
  Файл сигнатур. По умолчанию scripts\luau_signatures.json.
.PARAMETER EmitModule
  По образу какого модуля делать emit: RobloxPlayerBeta.exe (по умолчанию) или .dll.
.PARAMETER LuaStateRva
  RVA ячейки с lua_State (hex). Если задан, уходит в emit как --lua-state-rva и попадает в globals.
.PARAMETER WaitMs
  Бюджет опроса расшифровки в dump, мс (счётчик опросов, не реальное время). По умолчанию 30000.
.PARAMETER IntervalMs
  Пауза между опросами в dump, мс. По умолчанию 10000.
.PARAMETER Stable
  Сколько одинаковых опросов подряд считать стабильностью. По умолчанию 2.
.PARAMETER SkipDll
  Не дампать RobloxPlayerBeta.dll (он всё равно зашифрован до входа в игру).
.PARAMETER AllowPartial
  Разрешить emit с неполным набором (пишет offsets.json без обязательных символов).
.EXAMPLE
  .\scripts\capture_offsets.ps1
  .\scripts\capture_offsets.ps1 -Force -WaitMs 120000
  .\scripts\capture_offsets.ps1 -FromImage build\offsetdump\version-xxxx\RobloxPlayerBeta.exe.merged.bin
  .\scripts\capture_offsets.ps1 -ProcessName NoSuchGame.exe   # проверка кода 2
#>
[CmdletBinding()]
param(
  [string]$ProcessName = "RobloxPlayerBeta.exe",
  [int]$TargetPid = 0,
  [switch]$Force,
  [string]$FromImage,
  [string]$OutDir = "build\offsetdump",
  [string]$OffsetsPath = "build\offsets.json",
  [string]$SignaturesPath = "scripts\luau_signatures.json",
  [string]$EmitModule = "RobloxPlayerBeta.exe",
  [string]$LuaStateRva = "",
  [int]$WaitMs = 30000,
  [int]$IntervalMs = 10000,
  [int]$Stable = 2,
  [switch]$SkipDll,
  [switch]$AllowPartial
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$script:Root = Split-Path -Parent $PSScriptRoot
$script:Olab = Join-Path $script:Root "offsetlab\bin\offsetlab.exe"

# ------------------------------------------------------------------ вывод
function Write-Head([string]$text) { Write-Host ""; Write-Host ("== " + $text) -ForegroundColor Cyan }
function Write-Info([string]$text) { Write-Host ("   " + $text) }
function Write-Ok([string]$text) { Write-Host ("   OK  " + $text) -ForegroundColor Green }
function Write-Note([string]$text) { Write-Host ("   !!  " + $text) -ForegroundColor Yellow }
function Write-Fail([string]$text) { Write-Host ("   XX  " + $text) -ForegroundColor Red }

function Resolve-UnderRoot([string]$PathText) {
  if ([string]::IsNullOrWhiteSpace($PathText)) { throw "пустой путь" }
  if ([IO.Path]::IsPathRooted($PathText)) { return [IO.Path]::GetFullPath($PathText) }
  return [IO.Path]::GetFullPath((Join-Path $script:Root $PathText))
}

function Format-MiB([double]$Bytes) { "{0:N1} МиБ" -f ($Bytes / 1MB) }

# ------------------------------------------------------------------ offsetlab
function Invoke-Olab {
  param(
    [string[]]$ArgList,
    [switch]$Quiet
  )
  $collected = New-Object System.Collections.Generic.List[string]
  & $script:Olab @ArgList 2>&1 | ForEach-Object {
    $line = [string]$_
    $collected.Add($line)
    if (-not $Quiet) { Write-Host ("   | " + $line) -ForegroundColor DarkGray }
  }
  $code = $LASTEXITCODE
  return [pscustomobject]@{
    Code = $code
    Lines = $collected.ToArray()
    Text = [string]::Join([string][char]10, $collected)
  }
}

function Get-ScanCounts([string]$Text) {
  $m = [regex]::Match($Text, "hits=(\d+)\s+accepted=(\d+)")
  if (-not $m.Success) { return $null }
  return [pscustomobject]@{
    Hits = [int]$m.Groups[1].Value
    Accepted = [int]$m.Groups[2].Value
  }
}

function Get-SignaturePatterns($Signature) {
  if ($Signature.patterns) { return @($Signature.patterns) }
  if ($Signature.pattern) { return @($Signature.pattern) }
  return @()
}

# ------------------------------------------------------------------ процесс
function Select-TargetProcess($ProcessList) {
  if ($TargetPid -ne 0) {
    return ($ProcessList | Where-Object { $_.Id -eq $TargetPid } | Select-Object -First 1)
  }
  $withWindow = @($ProcessList | Where-Object { $_.MainWindowHandle -ne 0 })
  $pool = if ($withWindow.Count -gt 0) { $withWindow } else { $ProcessList }
  return ($pool | Sort-Object -Property @{ Expression = { try { $_.StartTime } catch { [datetime]::MinValue } } } -Descending | Select-Object -First 1)
}

function Invoke-Probe {
  param([int]$ProbePid, [string]$Module, $Signatures)
  $probes = New-Object System.Collections.Generic.List[object]
  foreach ($wanted in @("lua_gettop", "luau_load")) {
    $sig = @($Signatures.signatures | Where-Object { $_.name -eq $wanted }) | Select-Object -First 1
    if (-not $sig) { continue }
    $pats = @(Get-SignaturePatterns $sig)
    if ($pats.Count -eq 0) { continue }
    $probes.Add([pscustomobject]@{ Name = $wanted; Pattern = [string]$pats[0] })
  }
  if ($probes.Count -eq 0) { throw "в файле сигнатур нет ни одной пробы (lua_gettop/luau_load)" }
  foreach ($probe in $probes) {
    $probeWatch = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Olab -ArgList @("scan", "--pid", "$ProbePid", "--module", $Module, "--pattern", $probe.Pattern) -Quiet
    $counts = Get-ScanCounts -Text $r.Text
    if (-not $counts) {
      Write-Fail ("offsetlab scan не отработал (код " + $r.Code + "): " + $r.Text.Trim())
      return $null
    }
    Write-Host ("   проба {0,-12} hits={1} accepted={2} ({3:N0} с)" -f $probe.Name, $counts.Hits, $counts.Accepted, $probeWatch.Elapsed.TotalSeconds)
    if ($counts.Hits -gt 0) { return $true }
  }
  return $false
}

function Invoke-Dump {
  param([int]$DumpPid, [string]$Module, [string]$OutRoot)
  Write-Info ("dump " + $Module + " (wait " + $WaitMs + " мс, interval " + $IntervalMs + " мс)")
  $r = Invoke-Olab -ArgList @(
    "dump", "--pid", "$DumpPid", "--module", $Module, "--out", $OutRoot,
    "--wait", "$WaitMs", "--interval", "$IntervalMs", "--stable", "$Stable", "--no-shadow"
  )
  $m = [regex]::Match($r.Text, "(?m)^\s+image\s+(.+?)\s+\(\d+ bytes, sha256")
  $image = $null
  if ($m.Success) { $image = $m.Groups[1].Value.Trim() }
  return [pscustomobject]@{ Code = $r.Code; Image = $image; Text = $r.Text }
}

function Show-DumpStats([string]$ImagePath) {
  if (-not $ImagePath) { return }
  $manifestPath = [regex]::Replace($ImagePath, "\.image\.bin$", ".manifest.json")
  if (-not (Test-Path -LiteralPath $manifestPath)) {
    Write-Note ("манифест не найден: " + $manifestPath)
    return
  }
  try { $m = Get-Content -LiteralPath $manifestPath -Raw -Encoding utf8 | ConvertFrom-Json }
  catch { Write-Note ("манифест не парсится: " + $_.Exception.Message); return }
  $imageSize = 0
  try { $imageSize = [Convert]::ToInt64([string]$m.size, 16) } catch { }
  $page = 4096
  $readPages = [int64][math]::Floor([double]$m.readable_bytes / $page)
  $allPages = if ($imageSize -gt 0) { [int64][math]::Floor([double]$imageSize / $page) } else { 0 }
  $share = if ($allPages -gt 0) { 100.0 * $readPages / $allPages } else { 0 }
  Write-Info ("образ    " + $ImagePath)
  if ($allPages -gt 0) {
    Write-Info ("страниц  читаемо {0} из {1} ({2:N1}%), это {3}" -f $readPages, $allPages, $share, (Format-MiB ([double]$m.readable_bytes)))
  } else {
    Write-Info ("страниц  читаемо {0}" -f (Format-MiB ([double]$m.readable_bytes)))
  }
  Write-Info ("код      читаемо {0} из {1}, расшифровано {2}, блоков {3}" -f (Format-MiB ([double]$m.code_readable)), (Format-MiB ([double]$m.code_total)), (Format-MiB ([double]$m.code_changed)), $m.readable_blocks)
  if ($m.sha256) { Write-Info ("sha256   " + $m.sha256) }
}

# ------------------------------------------------------------------ scan / emit
function Invoke-ScanSet {
  param([string]$ImagePath, $Signatures)
  $results = New-Object System.Collections.Generic.List[object]
  foreach ($sig in $Signatures.signatures) {
    $pats = @(Get-SignaturePatterns $sig)
    $required = $true
    if ($null -ne $sig.required) { $required = [bool]$sig.required }
    $best = $null
    $attempts = 0
    foreach ($pat in $pats) {
      $attempts++
      $r = Invoke-Olab -ArgList @("scan", "--image", $ImagePath, "--pattern", [string]$pat) -Quiet
      $counts = Get-ScanCounts -Text $r.Text
      if (-not $counts) {
        Write-Note ("scan " + $sig.name + " (p" + ($attempts - 1) + "): " + $r.Text.Trim())
        continue
      }
      if (-not $best -or $counts.Hits -gt $best.Hits) {
        $best = [pscustomobject]@{ Hits = $counts.Hits; Accepted = $counts.Accepted; PatternIndex = ($attempts - 1) }
      }
      if ($counts.Hits -gt 0) { break }
    }
    if (-not $best) { $best = [pscustomobject]@{ Hits = 0; Accepted = 0; PatternIndex = -1 } }
    $color = if ($best.Hits -gt 0) { "Green" } else { "DarkGray" }
    Write-Host ("   {0,-18} hits={1,-3} accepted={2,-3} паттернов={3}" -f $sig.name, $best.Hits, $best.Accepted, $attempts) -ForegroundColor $color
    $results.Add([pscustomobject]@{
      Name = [string]$sig.name
      Required = $required
      Hits = $best.Hits
      Accepted = $best.Accepted
      PatternIndex = $best.PatternIndex
      Patterns = $attempts
    })
  }
  return $results.ToArray()
}

function Read-EmitResult([string]$Text) {
  $rows = New-Object System.Collections.Generic.List[object]
  foreach ($line in ($Text -split "\r?\n")) {
    $m = [regex]::Match($line, "^\s{2}(\S+)\s+.*?->\s+(rva\s+(0x[0-9a-fA-F]+)|missing|ambiguous)")
    if (-not $m.Success) { continue }
    $state = $m.Groups[2].Value
    $rva = $null
    if ($m.Groups[3].Success) { $rva = $m.Groups[3].Value }
    $rows.Add([pscustomobject]@{ Name = $m.Groups[1].Value; State = $state; Rva = $rva })
  }
  return $rows.ToArray()
}

# ------------------------------------------------------------------ main
function Invoke-Capture {
  $started = Get-Date
  $sigPath = Resolve-UnderRoot $SignaturesPath
  $offsetsPath = Resolve-UnderRoot $OffsetsPath
  $outRoot = Resolve-UnderRoot $OutDir

  Write-Head "BloxAgent: снятие оффсетов Luau"
  Write-Info ("корень     " + $script:Root)
  Write-Info ("offsetlab  " + $script:Olab)
  Write-Info ("сигнатуры  " + $sigPath)
  Write-Info ("offsets    " + $offsetsPath)

  if (-not (Test-Path -LiteralPath $script:Olab)) {
    Write-Fail ("нет offsetlab.exe: " + $script:Olab)
    Write-Info "собери его: powershell -NoProfile -ExecutionPolicy Bypass -File offsetlab\build.ps1"
    return 1
  }
  if (-not (Test-Path -LiteralPath $sigPath)) {
    Write-Fail ("нет файла сигнатур: " + $sigPath)
    return 1
  }
  try { $signatures = Get-Content -LiteralPath $sigPath -Raw -Encoding utf8 | ConvertFrom-Json }
  catch { Write-Fail ("сигнатуры не парсятся: " + $_.Exception.Message); return 1 }
  if (-not $signatures.signatures -or @($signatures.signatures).Count -eq 0) {
    Write-Fail "в файле сигнатур нет ни одной записи"
    return 1
  }
  $moduleName = "RobloxPlayerBeta.exe"
  if ($signatures.game_module) { $moduleName = [string]$signatures.game_module }

  $exeImage = $null
  $dllImage = $null

  if ($FromImage) {
    $exeImage = Resolve-UnderRoot $FromImage
    if (-not (Test-Path -LiteralPath $exeImage)) { Write-Fail ("нет образа: " + $exeImage); return 1 }
    Write-Note "-FromImage: процесс не трогаем, работаем по готовому образу"
  }
  else {
    $procName = [IO.Path]::GetFileNameWithoutExtension($ProcessName)
    $procs = @(Get-Process -Name $procName -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
      Write-Fail ("процесс " + $ProcessName + " не найден — клиент не запущен")
      return 2
    }
    $target = Select-TargetProcess $procs
    if (-not $target) {
      Write-Fail ("нет процесса с pid " + $TargetPid)
      return 2
    }
    Write-Ok ("клиент найден: pid " + $target.Id + " (" + $ProcessName + ")")
    if ($procs.Count -gt 1) { Write-Note ("процессов " + $procs.Count + ", взят самый свежий; нужен другой — -TargetPid") }

    if ($Force) {
      Write-Note "проверка «клиент в игре» пропущена (-Force)"
    }
    else {
      Write-Head "Проверка: клиент уже в игре?"
      $inGame = Invoke-Probe -ProbePid $target.Id -Module $moduleName -Signatures $signatures
      if ($null -eq $inGame) { Write-Fail "не удалось прочитать память процесса"; return 2 }
      if (-not $inGame) {
        Write-Fail "сигнатуры Luau в памяти не видны — похоже, клиент ещё на экране логина"
        Write-Info "Luau инициализируется при входе в игру; до этого код не расшифрован и искать нечего"
        Write-Info "зайди в игру и запусти снова (или -Force, если уверен, что уже в игре)"
        return 2
      }
      Write-Ok "сигнатуры в памяти есть — идём дальше"
    }

    Write-Head "dump: RobloxPlayerBeta.exe"
    $exeDump = Invoke-Dump -DumpPid $target.Id -Module "RobloxPlayerBeta.exe" -OutRoot $outRoot
    if ($exeDump.Code -eq 1) { Write-Fail "dump: процесс или модуль RobloxPlayerBeta.exe не найден"; return 2 }
    if ($exeDump.Code -eq 3) {
      if (-not $Force) { Write-Fail "код модуля не расшифрован (dump код 3) — клиент не в игре"; return 2 }
      Write-Note "код не расшифрован (dump код 3), но -Force: продолжаем, находок, скорее всего, не будет"
    }
    if ($exeDump.Code -ne 0 -and $exeDump.Code -ne 3) { Write-Fail ("dump RobloxPlayerBeta.exe упал с кодом " + $exeDump.Code); return 1 }
    if (-not $exeDump.Image) { Write-Fail "dump не сообщил путь к образу"; return 1 }
    $exeImage = $exeDump.Image
    Show-DumpStats $exeImage

    if (-not $SkipDll) {
      Write-Head "dump: RobloxPlayerBeta.dll (для справки)"
      $dllDump = Invoke-Dump -DumpPid $target.Id -Module "RobloxPlayerBeta.dll" -OutRoot $outRoot
      if ($dllDump.Code -eq 0 -and $dllDump.Image) {
        $dllImage = $dllDump.Image
        Show-DumpStats $dllImage
      }
      elseif ($dllDump.Code -eq 3) {
        Write-Note "DLL зашифрован (dump код 3) — для логин-скрина это норма, на emit не влияет"
      }
      else {
        Write-Note ("dump RobloxPlayerBeta.dll код " + $dllDump.Code + " — пропускаем")
      }
    }
  }

  $emitImage = $exeImage
  if ($EmitModule -match "\.dll$") {
    $emitImage = $dllImage
    if (-not $emitImage) { Write-Fail ("emit по " + $EmitModule + ": нет образа DLL (дампай без -SkipDll)"); return 1 }
  }
  if ($moduleName -ne $EmitModule) {
    Write-Note ("в сигнатурах game_module=" + $moduleName + ", emit по " + $EmitModule + ": offsets.json получит game_module из сигнатур")
  }

  Write-Head "scan: сигнатуры по образу"
  $scan = @(Invoke-ScanSet -ImagePath $emitImage -Signatures $signatures)

  Write-Head "emit"
  $offsetsDir = Split-Path -Parent $offsetsPath
  if ($offsetsDir -and -not (Test-Path -LiteralPath $offsetsDir)) {
    New-Item -ItemType Directory -Force -Path $offsetsDir | Out-Null
  }
  $emitArgs = @("emit", "--image", $emitImage, "--signatures", $sigPath, "--offsets", $offsetsPath)
  if ($LuaStateRva) { $emitArgs += @("--lua-state-rva", $LuaStateRva) }
  if ($AllowPartial) { $emitArgs += "--allow-partial" }
  $emitRun = Invoke-Olab -ArgList $emitArgs
  $emitRows = @(Read-EmitResult $emitRun.Text)
  $wrote = [regex]::Match($emitRun.Text, "wrote\s+(.+?)\s+\((\d+)/(\d+) patterns resolved, (\d+) ambiguous\)")
  $resolved = 0
  $totalSigs = @($signatures.signatures).Count
  if ($wrote.Success) { $resolved = [int]$wrote.Groups[2].Value }

  $missing = @()
  foreach ($line in ($emitRun.Text -split "\r?\n")) {
    $m = [regex]::Match($line, "^\s+missing:\s+(\S+)")
    if ($m.Success) { $missing += $m.Groups[1].Value }
  }

  Write-Head "СВОДКА"
  Write-Info ("образ      " + $emitImage)
  $requiredNames = @($scan | Where-Object { $_.Required } | Select-Object -ExpandProperty Name)
  $found = @($emitRows | Where-Object { $_.State -like "rva*" }).Count
  $requiredOk = @($emitRows | Where-Object { $_.State -like "rva*" -and ($requiredNames -contains $_.Name) }).Count
  Write-Info ("сигнатуры  найдено {0} из {1}, из обязательных {2} из {3}" -f $found, $totalSigs, $requiredOk, $requiredNames.Count)
  Write-Host ""
  Write-Host ("   {0,-18} {1,-9} {2,-9} {3}" -f "символ", "required", "найдено", "итог") -ForegroundColor DarkGray
  foreach ($row in $scan) {
    $emitRow = @($emitRows | Where-Object { $_.Name -eq $row.Name }) | Select-Object -First 1
    $verdict = "не дошли до emit"
    $color = "DarkGray"
    if ($emitRow) {
      if ($emitRow.State -like "rva*") { $verdict = "да, " + $emitRow.Rva; $color = "Green" }
      elseif ($emitRow.State -eq "ambiguous") { $verdict = "ambiguous: паттерн слишком общий"; $color = "Yellow" }
      else { $verdict = "нет"; $color = "DarkGray" }
    }
    Write-Host ("   {0,-18} {1,-9} {2,-9} {3}" -f $row.Name, $(if ($row.Required) { "да" } else { "нет" }), $row.Hits, $verdict) -ForegroundColor $color
  }

  if ($wrote.Success) {
    Write-Host ""
    Write-Ok ("offsets.json записан: " + $offsetsPath + " (" + $wrote.Groups[2].Value + "/" + $wrote.Groups[3].Value + ", ambiguous " + $wrote.Groups[4].Value + ")")
  }
  elseif ($emitRun.Code -eq 5) {
    Write-Host ""
    Write-Fail "emit отказался писать offsets.json: обязательные сигнатуры не найдены или неоднозначны"
    if ($missing.Count -gt 0) { Write-Info ("не хватает: " + ($missing -join ", ")) }
    if (-not $AllowPartial) { Write-Info "для чернового файла есть -AllowPartial, но он не делает executor готовым" }
  }
  else {
    Write-Host ""
    Write-Fail ("emit упал с кодом " + $emitRun.Code)
  }

  $elapsed = (Get-Date) - $started
  Write-Host ""
  Write-Info ("время: {0:N1} с" -f $elapsed.TotalSeconds)

  if ($wrote.Success) {
    if ($resolved -eq 0) {
      Write-Note "файл записан, но ни одна сигнатура не сработала — executor готовым не станет"
      return 1
    }
    Write-Info ("дальше: python tools\offsets_doctor.py  (проверит, чего не хватает)")
    return 0
  }
  return 1
}

$exitCode = 1
try {
  $exitCode = Invoke-Capture
}
catch {
  Write-Host ""
  Write-Fail ("непредвиденная ошибка: " + $_.Exception.Message)
  $exitCode = 1
}
exit $exitCode
