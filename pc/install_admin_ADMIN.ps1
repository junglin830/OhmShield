# OhmSecGuard - install the read-only SYSTEM helper SAFELY. Run elevated (one UAC click).
# v2 (1.5.0): the helper script and its output live in %ProgramData%\OhmSecGuard, writable only by Administrators/SYSTEM.
# Why: a SYSTEM task that runs a script from a folder normal programs can write to lets ANY program become SYSTEM
#      just by editing that script. The old install pointed the task at the working copy; this one copies it to a locked folder.
# What the helper collects (read-only): Defender exclusions, hidden scheduled tasks, WMI persistence, VSS shadow copies,
#      and high-privilege tasks that run files from user-writable locations.
param([string]$TaskName = 'OhmSecGuard_Admin', [string]$Source = (Join-Path $PSScriptRoot 'admin_collect.ps1'))
$ErrorActionPreference = 'Stop'
$dst = Join-Path $env:ProgramData 'OhmSecGuard'
$log = Join-Path $dst 'install.log'
try {
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  # Lock the folder first. SIDs are language independent: S-1-5-18 SYSTEM, S-1-5-32-544 Administrators, S-1-5-32-545 Users.
  & icacls.exe $dst /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE)" }
  $script = Join-Path $dst 'admin_collect.ps1'
  Copy-Item -LiteralPath $Source -Destination $script -Force
  $tr = 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $script + '"'
  & schtasks.exe /create /tn $TaskName /sc DAILY /st 10:20 /ru SYSTEM /rl HIGHEST /tr $tr /f | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "schtasks failed ($LASTEXITCODE)" }
  $t = Get-ScheduledTask -TaskName $TaskName
  $t.Settings.StartWhenAvailable = $true
  $t.Settings.ExecutionTimeLimit = 'PT5M'
  $t | Set-ScheduledTask | Out-Null
  Start-ScheduledTask -TaskName $TaskName
  Start-Sleep -Seconds 10
  $h = (Get-FileHash $script -Algorithm SHA256).Hash
  $ok = Test-Path (Join-Path $dst 'admin_facts.json')
  "$(Get-Date -f s) OK task=$TaskName daily 10:20 script=$script sha256=$h first_result=$ok" | Add-Content $log
  Write-Host "OK: $TaskName now runs $script (locked folder). First result written: $ok"
} catch {
  try { "$(Get-Date -f s) FAIL $($_.Exception.Message)" | Add-Content $log } catch {}
  Write-Host "FAILED: $($_.Exception.Message)"
  exit 1
}
