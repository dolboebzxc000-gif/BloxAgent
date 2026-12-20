<#
.SYNOPSIS
  Запуск дашборда BloxAgent.
.DESCRIPTION
  При отсутствии build\bin\blox-inject.exe или bloxagent.dll собирает проект
  (кроме -Mock: моку бинари не нужны), проверяет порт и стартует gui\server.py.
  Ctrl+C останавливает и сервер, и этот скрипт с кодом 0.
.EXAMPLE
  .\start.ps1
  .\start.ps1 -Mock -NoBrowser -Port 45101
  .\start.ps1 -Build -Port 45102
#>
[CmdletBinding()]
param(
  [ValidateRange(0, 65535)]
  [int]$Port = 45101,
  [switch]$Mock,
  [switch]$NoBrowser,
  [switch]$Build
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Возвращает код процесса. Отдельная функция нужна, чтобы return не выходил
# из скрипта до finally/Pop-Location и код ошибки реально доходил до оболочки.
function Start-Dashboard {
  $python = Get-Command python -ErrorAction SilentlyContinue
  if (-not $python) {
    Write-Host "[blox] python не найден в PATH (нужен Python 3.10+)" -ForegroundColor Red
    return 1
  }

  if ($Port -ne 0) {
    $listener = $null
    try {
      $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
      $listener.Start()
    } catch {
      Write-Host "[blox] порт $Port занят: выбери другой через -Port" -ForegroundColor Red
      return 1
    } finally {
      if ($listener) { try { $listener.Stop() } catch { } }
    }
  }

  $exe = Join-Path $root "build\bin\blox-inject.exe"
  $dll = Join-Path $root "build\bin\bloxagent.dll"
  $needBuild = (-not $Mock) -and ($Build -or -not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath $dll))
  if ($needBuild) {
    Write-Host "[blox] сборка (нет бинарей или указан -Build)..." -ForegroundColor Cyan
    & (Join-Path $root "build.ps1")
    if ($LASTEXITCODE -ne 0) {
      Write-Host "[blox] build.ps1 упал с кодом $LASTEXITCODE" -ForegroundColor Red
      return 1
    }
  } elseif (-not $Mock -and (-not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath $dll))) {
    Write-Host "[blox] нет собранных бинарей; запусти .\build.ps1" -ForegroundColor Red
    return 1
  }

  $pyArgs = @((Join-Path $root "gui\server.py"), "--port", "$Port")
  if ($Mock) { $pyArgs += "--mock" }
  if ($NoBrowser) { $pyArgs += "--no-browser" }
  if ($VerbosePreference -ne "SilentlyContinue") { $pyArgs += "--verbose" }

  $env:PYTHONIOENCODING = "utf-8"
  $env:PYTHONUNBUFFERED = "1"
  if ($Port -eq 0) {
    Write-Host "[blox] дашборд: порт выберет сервер (см. строку ниже)" -ForegroundColor Green
  } else {
    Write-Host "[blox] дашборд: http://127.0.0.1:$Port" -ForegroundColor Green
  }
  if (-not $Mock) {
    Write-Host "[blox] MCP:     python agent\run_mcp.py --scripts scripts" -ForegroundColor DarkGray
  }
  Write-Host "[blox] Ctrl+C — остановить" -ForegroundColor DarkGray

  & $python.Source @pyArgs
  $code = $LASTEXITCODE
  # Ctrl+C в консоли приходит как 0xC000013A / 130: это штатная остановка.
  if ($code -eq -1073741510 -or $code -eq 3221225786 -or $code -eq 130) {
    return 0
  }
  return $code
}

Push-Location $root
$exitCode = 0
try {
  $exitCode = Start-Dashboard
} catch {
  Write-Host ("[blox] ошибка: " + $_.Exception.Message) -ForegroundColor Red
  $exitCode = 1
} finally {
  Pop-Location
}
exit $exitCode
