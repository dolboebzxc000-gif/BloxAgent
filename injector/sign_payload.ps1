# Signs a payload DLL: sha256(.text) -> ECDSA P-256 -> <dll>.sig (64 bytes, r||s).
# The injector verifies this sidecar against its pinned key before mapping.
param([Parameter(Mandatory=$true)][string]$Dll,[Parameter(Mandatory=$true)][string]$Key)
$ErrorActionPreference = 'Stop'
$b = [System.IO.File]::ReadAllBytes($Dll)
$e = [BitConverter]::ToInt32($b, 0x3C)
if ($b[$e] -ne 0x50 -or $b[$e+1] -ne 0x45) { throw 'not a PE' }
$nsec = [BitConverter]::ToInt16($b, $e + 6)
$opt  = [BitConverter]::ToInt16($b, $e + 20)
$secOff = $e + 24 + $opt
$textOff = 0; $textSize = 0
for ($i = 0; $i -lt $nsec; $i++) {
  $o = $secOff + $i * 40
  $name = [System.Text.Encoding]::ASCII.GetString($b, $o, 8).Trim([char]0)
  if ($name -eq '.text') { $textOff = [BitConverter]::ToInt32($b, $o + 20); $textSize = [BitConverter]::ToInt32($b, $o + 16) }
}
if ($textOff -eq 0 -or $textSize -eq 0) { throw 'no .text' }
$kv = @{}
Get-Content $Key | ForEach-Object { $i = $_.IndexOf('='); if ($i -gt 0) { $kv[$_.Substring(0, $i)] = $_.Substring($i + 1) } }
$curve = [System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256')
$ecdsa = [System.Security.Cryptography.ECDsa]::Create($curve)
$par = New-Object System.Security.Cryptography.ECParameters
$par.Curve = $curve
$par.D = [Convert]::FromBase64String($kv['D'])
$q = New-Object System.Security.Cryptography.ECPoint
$q.X = [Convert]::FromBase64String($kv['X'])
$q.Y = [Convert]::FromBase64String($kv['Y'])
$par.Q = $q
$ecdsa.ImportParameters($par)
$sha = [System.Security.Cryptography.SHA256]::Create()
$hash = $sha.ComputeHash($b[$textOff..($textOff + $textSize - 1)])
$raw = $ecdsa.SignHash($hash)
if ($raw.Length -eq 64) { $sig = $raw } else {
  if ($raw[0] -ne 0x30) { throw ('unknown signature format: ' + $raw.Length) }
  function To32([byte[]]$d, [int]$pos, [int]$len) {
    $v = $d[$pos..($pos + $len - 1)]
    $i = 0; while ($i -lt $v.Length - 1 -and $v[$i] -eq 0) { $i++ }
    $out = New-Object byte[] 32
    $n = $v.Length - $i
    [Array]::Copy($v, $i, $out, 32 - $n, $n)
    return $out }
  $p = 1; $len = $raw[$p]; $p++
  if ($len -band 0x80) { $nb = $len -band 0x7F; $p += $nb }
  $p++; $rl = $raw[$p]; $p++; $r = To32 $raw $p $rl; $p += $rl
  $p++; $sl = $raw[$p]; $p++; $s = To32 $raw $p $sl
  $sig = New-Object byte[] 64
  [Array]::Copy($r, 0, $sig, 0, 32)
  [Array]::Copy($s, 0, $sig, 32, 32)
}
$out = $Dll + '.sig'
[System.IO.File]::WriteAllBytes($out, $sig)
$hashHex = ($hash | ForEach-Object { $_.ToString('X2') }) -join ''
Write-Output ('signed ' + [System.IO.Path]::GetFileName($Dll) + ' text=' + $textSize + ' sha256=' + $hashHex + ' sig=' + $out)