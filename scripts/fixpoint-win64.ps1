param(
  [string]$SeedCompiler = 'D:\projects\pascal\blaise\build\pascal.exe',
  [string]$Opt = '-Oz',
  [string]$OutDir = '',
  [string]$Define = 'WIN64_ONLY',
  [switch]$KeepTemp
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$CompSrc  = Join-Path $RepoRoot 'compiler\src\main\pascal'
$StdSrc   = Join-Path $RepoRoot 'stdlib\src\main\pascal'
$MainPas  = Join-Path $CompSrc 'Blaise.pas'

if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path $env:TEMP 'blaise_fixpoint_win64'
}

if (-not (Test-Path $SeedCompiler)) {
  throw "Seed compiler not found: $SeedCompiler"
}

if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
$SeedDir  = Join-Path $OutDir 'seed'
$S1Dir    = Join-Path $OutDir 'stage1'
$S2Dir    = Join-Path $OutDir 'stage2'
$S3CDir   = Join-Path $OutDir 'stage3_cold'
$S3WDir   = Join-Path $OutDir 'stage3_warm'
$CacheS1  = Join-Path $OutDir 'u_s1'
$CacheS2  = Join-Path $OutDir 'u_s2'
$CacheS3C = Join-Path $OutDir 'u_s3_cold'

New-Item -ItemType Directory -Force $SeedDir,$S1Dir,$S2Dir,$S3CDir,$S3WDir,$CacheS1,$CacheS2,$CacheS3C | Out-Null
$SeedCopy = Join-Path $SeedDir 'pascal.exe'
Copy-Item -Force $SeedCompiler $SeedCopy

function Invoke-SelfHostBuild {
  param(
    [string]$CompilerBin,
    [string]$OutputExe,
    [string]$UnitCacheDir,
    [string]$Label
  )
  $argsList = @(
    '--source', $MainPas,
    '--rtl-src', $CompSrc,
    '--unit-path', $CompSrc,
    '--unit-path', $StdSrc,
    '--unit-cache', $UnitCacheDir,
    '--output', $OutputExe,
    $Opt
  )
  if (-not [string]::IsNullOrWhiteSpace($Define)) {
    $argsList += @('-d', $Define)
  }
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  & $CompilerBin @argsList
  $ec = $LASTEXITCODE
  $sw.Stop()
  if ($ec -ne 0) {
    throw "$Label failed with exit code $ec"
  }
  $sec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
  $sz  = (Get-Item $OutputExe).Length
  Write-Host ("[{0}] {1}s | {2} bytes -> {3}" -f $Label, $sec, $sz, $OutputExe)
  return $sw.Elapsed.TotalSeconds
}

try {
  Write-Host "=== Win64 Fixpoint Verification (Opt=$Opt) ==="
  $t1  = Invoke-SelfHostBuild $SeedCopy (Join-Path $S1Dir 'pascal.exe') $CacheS1 'Stage 1 (seed -> s1)'
  $t2  = Invoke-SelfHostBuild (Join-Path $S1Dir 'pascal.exe') (Join-Path $S2Dir 'pascal.exe') $CacheS2 'Stage 2 cold (s1 -> s2)'
  $t3c = Invoke-SelfHostBuild (Join-Path $S2Dir 'pascal.exe') (Join-Path $S3CDir 'pascal.exe') $CacheS3C 'Stage 3 cold (s2 -> s3_cold)'
  $t3w = Invoke-SelfHostBuild (Join-Path $S2Dir 'pascal.exe') (Join-Path $S3WDir 'pascal.exe') $CacheS3C 'Stage 3 warm (s2 -> s3_warm)'

  $h2  = (Get-FileHash (Join-Path $S2Dir 'pascal.exe') -Algorithm SHA256).Hash
  $h3c = (Get-FileHash (Join-Path $S3CDir 'pascal.exe') -Algorithm SHA256).Hash
  $h3w = (Get-FileHash (Join-Path $S3WDir 'pascal.exe') -Algorithm SHA256).Hash

  Write-Host "SHA256 stage2      : $h2"
  Write-Host "SHA256 stage3_cold : $h3c"
  Write-Host "SHA256 stage3_warm : $h3w"

  if ($h2 -ne $h3c) {
    throw "Cold binary fixpoint mismatch! stage2 != stage3_cold"
  }

  $sz3c = (Get-Item (Join-Path $S3CDir 'pascal.exe')).Length
  $sz3w = (Get-Item (Join-Path $S3WDir 'pascal.exe')).Length
  if ($sz3c -ne $sz3w) {
    throw "Warm cache binary size mismatch! cold=$sz3c warm=$sz3w"
  }

  $probeDir = Join-Path $OutDir 'warm_probe'
  New-Item -ItemType Directory -Force $probeDir | Out-Null
  $probePas = Join-Path $probeDir 'probe.pas'
  $probeExe = Join-Path $probeDir 'probe.exe'
  Set-Content -Path $probePas -Value "program warm_probe;`nbegin`n  WriteLn('WARMCACHE_OK');`nend."
  & (Join-Path $S3WDir 'pascal.exe') --source $probePas --rtl-src $CompSrc --output $probeExe
  if ($LASTEXITCODE -ne 0) { throw "Warm-cache stage3_warm failed to compile probe" }
  $probeOut = (& $probeExe | Out-String).Trim()
  if ($LASTEXITCODE -ne 0 -or $probeOut -ne 'WARMCACHE_OK') {
    throw "Warm-cache stage3_warm probe run failed: '$probeOut'"
  }

  $ratio = if ($t3w -gt 0.01) { [Math]::Round($t3c / $t3w, 2) } else { 0 }
  Write-Host ("Warm cache speedup : {0}x ({1}s cold -> {2}s warm), behavioural probe=WARMCACHE_OK" -f $ratio, [Math]::Round($t3c, 2), [Math]::Round($t3w, 2))
  Write-Host "WIN64_FIXPOINT_OK"
} finally {
  if (-not $KeepTemp) {
    Remove-Item -Recurse -Force $OutDir -ErrorAction SilentlyContinue
  }
}
