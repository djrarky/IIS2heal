<#
.SYNOPSIS
    One Datto component for the December 2026 IIS flaws: installs the NemesIIS, IIS2Bleed and CVE-2026-105519
    fixes, waits for the reboot, then checks ASP.NET machine keys and rotates them if you say so. Run it again
    after each reboot until it reports COMPLETE.

.DESCRIPTION
    Each run does the next step that's due, then stops:
      1. NemesIIS (CVE-2026-142748): check; if not patched, install the .NET fix and check again.
      2. Windows fixes: check IIS2Bleed (CVE-2026-145705) and the IIS access bypass (CVE-2026-105519).
         If CVE-2026-105519 isn't fixed, install the December 10 out-of-band cumulative update, which fixes
         both. Otherwise, if only IIS2Bleed isn't fixed, install the December 8 cumulative update.
         Server 2016 isn't affected by IIS2Bleed but is affected by CVE-2026-105519.
      3. Reboot: if any fix needs one, restart with a 5-minute warning (RESTART_SCHEDULED), or stop and report
         WAITING_FOR_REBOOT.
           In a console:          asks at the very start, before anything installs, so you can answer and walk away.
           As a Datto component:  restarts only with RebootAfter = true.
      4. Machine keys: once all fixes are in effect, the rotation script reports what's on the server.
           In a console:          shows the report and asks before rotating.
           As a Datto component:  rotates only with Apply = true. Otherwise KEYS_TO_REVIEW when configuration
                                  holds keys/passwords or an earlier rotation is incomplete or outdated.
                                  Unresolved key inventories return NEEDS_REVIEW without changing keys.

    Every step downloads its script fresh from the IIS2heal repository on GitHub (raw.githubusercontent.com,
    branch main) and runs it as a separate 64-bit PowerShell process, so each script's own exit code and
    RESULT line are used. Step output is printed as it runs; the summary RESULT line comes last.

    Result              Exit  Meaning / next step
    COMPLETE            0     all fixes in effect; keys rotated, or no inspected configuration needs rotation
    RESTART_SCHEDULED   0     an update is installed and the restart is scheduled (RebootAfter = true); run this
                              again after the restart
    FAILED              1     an install or the rotation failed; see the step output
    WAITING_FOR_REBOOT  2     an update is installed and needs a restart nobody scheduled: restart, then run this
                              again. Non-zero on purpose, so Datto shows Failure and someone restarts the server
    OUT_OF_SCOPE        3     not Windows Server 2016-2025
    ERROR               4     a script could not be downloaded or run
    NEEDS_REVIEW        5     a check result needs a person (for example REVIEW from a verify script)
    KEYS_TO_REVIEW      6     all fixes in effect; configuration holds keys/passwords or an earlier rotation is
                              incomplete/outdated. Review exposure; rotate with Apply = true, change passwords by hand
    ALREADY_RUNNING     7     another run is still going on this server; this one did nothing. Check that run's
                              result. Two runs at once would share the download folder and break each other

    Datto RMM marks every non-zero exit as Failure. So a Failure there means "read the RESULT line", not always
    "broken": WAITING_FOR_REBOOT, KEYS_TO_REVIEW and ALREADY_RUNNING need a person, not a fix.

    In a console it asks everything it needs; no variables required. Run PowerShell as administrator, then:
      irm a.xon.ac/iis2heal | iex          (short link; works from inside the US only)
      irm https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main/Secure-IISServer.ps1 | iex

    Options (Datto RMM component variables; in a console they skip the matching question):
      RebootAfter = true|false      restart 5 minutes after an install that needs it (Datto default: don't restart)
      Apply       = true|false      true: rotate without asking. false: never rotate or ask. Not set: ask in a
                                    console, report only as a Datto component
      KeyMode     = Remove|Replace  passed to the rotation script (default: Remove)
      Force       = true            passed to the rotation script (rotate again, or on Server 2016/23H2)
      ResultUDF   = 1..30           write the summary line to that Datto RMM UDF

    Anyone who can change the scripts in the repository can run code as SYSTEM on every server this runs on.
    Keep the GitHub repository and the short-link service locked down.

.NOTES
    Version 1.7, 2026-12-11. 1.7: propagates unresolved key inventories and incomplete or outdated rotations.
    1.6: RESTART_SCHEDULED (exit 0) when RebootAfter scheduled the restart, so Datto shows
    Success; WAITING_FOR_REBOOT (exit 2, Failure in Datto) only when nobody scheduled one. Only one run at a time
    per server (ALREADY_RUNNING); that run doesn't write the UDF, so the real result isn't overwritten.
    1.5: adds CVE-2026-105519 (IIS access bypass); one out-of-band update fixes it and
    IIS2Bleed together. 1.4: downloads the step scripts straight from GitHub instead of the a.xon.ac short
    links, so it works outside the US. 1.3: status line before each step, script output shown live with timings.
    1.2: in a console, asks at the start whether to restart automatically.
    1.1: asks before rotating in a console; KEYS_TO_REVIEW only where web.config holds a key or password;
    step output printed as it runs.
    Windows PowerShell 5.1 or later, run as administrator or SYSTEM. 32-bit hosts are handled.
    Set the Datto component timeout to at least 120 minutes: one run can install the .NET and Windows updates.
#>

$Base = 'https://raw.githubusercontent.com/axoncs/IIS2heal/refs/heads/main'   # GitHub raw files: work from any country
$Urls = @{
    CheckNemesIIS = "$Base/Verify-CVE-2026-142748.ps1"
    FixNemesIIS   = "$Base/Remediate-CVE-2026-142748.ps1"
    CheckBleed    = "$Base/Verify-CVE-2026-145705.ps1"
    FixBleed      = "$Base/Remediate-CVE-2026-145705.ps1"
    CheckBypass   = "$Base/Verify-CVE-2026-105519.ps1"
    FixBypass     = "$Base/Remediate-CVE-2026-105519.ps1"
    RotateKeys    = "$Base/Rotate-IISMachineKey.ps1"
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Test-Truthy { param($Value) [string]$Value -match '^(1|true|yes)$' }

function Test-Interactive {
    # True only where someone can answer: not a Datto component (SYSTEM service) and not a -NonInteractive run
    if (-not [Environment]::UserInteractive) { return $false }
    if ($Host.Name -notin 'ConsoleHost', 'Windows PowerShell ISE Host') { return $false }
    foreach ($a in [Environment]::GetCommandLineArgs()) { if ($a -match '^-noni') { return $false } }
    $true
}

function Invoke-Step {
    # Downloads one script, runs it in its own PowerShell process with its output shown live,
    # and returns its RESULT status and output
    param([string]$Name, [string]$PsExe, [string]$WorkDir, [string]$Status)
    $ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar on
    Write-Host ''
    Write-Host ('[{0:HH:mm}] {1}' -f (Get-Date), $Status)
    $file = Join-Path $WorkDir "$Name.ps1"
    $step = [pscustomobject]@{ Name = $Name; Status = 'ERROR'; Code = 4; Line = ''; Output = '' }
    try {
        Invoke-WebRequest -Uri $Urls[$Name] -OutFile $file -UseBasicParsing -ErrorAction Stop
    } catch {
        $step.Output = "Download of $($Urls[$Name]) failed: $($_.Exception.Message)"
        Write-Host "    $($step.Output)"
        return $step
    }
    if ((Get-Content -LiteralPath $file -Raw) -notmatch 'RESULT:') {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        $step.Output = "$($Urls[$Name]) did not return one of the scripts (check the file in the IIS2heal repository)."
        Write-Host "    $($step.Output)"
        return $step
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $t0    = Get-Date
    & $PsExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file | ForEach-Object {
        $l = [string]$_
        $lines.Add($l)
        Write-Host "    $l"
    }
    $step.Code = $LASTEXITCODE
    Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    $out = ($lines -join "`n").TrimEnd()
    $step.Output = $out
    $m = [regex]::Match($out, 'RESULT:\s*([A-Z_]+)[^\r\n]*')
    if ($m.Success) { $step.Status = $m.Groups[1].Value; $step.Line = $m.Value.Trim() }
    else            { $step.Status = 'ERROR'; Write-Host '    (no RESULT line in the output)' }
    Write-Host ('[{0:HH:mm}] {1}: {2} after {3:N0} min (exit {4})' -f (Get-Date), $Name, $step.Status, ((Get-Date) - $t0).TotalMinutes, $step.Code)
    $step
}

# Scripts run as their own 64-bit process, so their exit codes and $PSCommandPath work
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $psExe = "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" }
else                                                                              { $psExe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" }

$work = Join-Path $env:windir 'Temp\IISSecure'
New-Item -ItemType Directory -Path $work -Force | Out-Null

# One run at a time per server: two runs would share the download folders and wusa, and break each other.
# A run that was killed leaves the lock abandoned, which the next run takes over.
$lock     = $null
$haveLock = $false
try {
    $lock = New-Object System.Threading.Mutex($false, 'Global\IIS2heal')
    try   { $haveLock = $lock.WaitOne(0) }
    catch [System.Threading.AbandonedMutexException] { $haveLock = $true }
} catch {
    $lock = $null; $haveLock = $true   # no lock to be had (e.g. not run as administrator): carry on without one
}

# The wrapper handles restarts, the UDF and the rotation prompt itself; the child scripts must not see these
$wantReboot = Test-Truthy $env:RebootAfter
$udfSlot    = $env:ResultUDF
$ask        = [string]::IsNullOrWhiteSpace($env:Apply) -and (Test-Interactive)
$savedEnv   = @{ RebootAfter = $env:RebootAfter; ResultUDF = $env:ResultUDF; Apply = $env:Apply }

# Ask up front, before anything long runs, so whoever started it can walk away
if ($haveLock -and [string]::IsNullOrWhiteSpace($env:RebootAfter) -and (Test-Interactive)) {
    $answer     = Read-Host "If an update needs a restart, restart $env:COMPUTERNAME automatically (5-minute warning to signed-in users)? [y/N]"
    $wantReboot = $answer -match '^\s*(y|yes)\s*$'
    if ($wantReboot) { Write-Output 'OK: will restart automatically if needed. Run this again after the restart for the key check.' }
    else             { Write-Output 'OK: no automatic restart. If one is needed, restart by hand and run this again.' }
}
Remove-Item -Path Env:\RebootAfter, Env:\ResultUDF -ErrorAction SilentlyContinue

$state  = [ordered]@{ NemesIIS = '-'; IIS2Bleed = '-'; Bypass = '-'; Keys = '-' }
$final  = $null
$detail = ''
$needReboot = $false

try {
    do {
        if (-not $haveLock) {
            $final  = 'ALREADY_RUNNING'
            $detail = 'another iis2heal run is still going on this server; this one did nothing. Check that run''s result when it finishes'
            break
        }

        # ---- 1. NemesIIS ----
        $s = Invoke-Step 'CheckNemesIIS' $psExe $work 'Checking the NemesIIS fix (.NET update)...'; $state.NemesIIS = $s.Status
        if ($s.Status -eq 'OUT_OF_SCOPE') { $final = 'OUT_OF_SCOPE'; $detail = 'not Windows Server 2016-2025'; break }
        if ($s.Status -eq 'REVIEW')       { $final = 'NEEDS_REVIEW'; $detail = 'NemesIIS check says REVIEW'; break }
        if ($s.Status -eq 'ERROR')        { $final = 'ERROR'; $detail = 'NemesIIS check could not run'; break }
        if ($s.Status -eq 'PENDING_REBOOT') { $needReboot = $true }
        if ($s.Status -eq 'NOT_PATCHED') {
            $f = Invoke-Step 'FixNemesIIS' $psExe $work 'Installing the NemesIIS fix (.NET update): usually a few minutes, up to 90 on Server 2016...'; $state.NemesIIS = "fix $($f.Status)"
            if ($f.Status -in 'FAILED', 'ERROR') { $final = 'FAILED'; $detail = "NemesIIS fix $($f.Status)"; break }
            if ($f.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
            else {
                $s = Invoke-Step 'CheckNemesIIS' $psExe $work 'Checking the NemesIIS fix (.NET update)...'; $state.NemesIIS = $s.Status
                if ($s.Status -eq 'PENDING_REBOOT') { $needReboot = $true }
                elseif ($s.Status -ne 'PATCHED') { $final = 'NEEDS_REVIEW'; $detail = "NemesIIS still $($s.Status) after the fix"; break }
            }
        }

        # ---- 2. Windows fixes: IIS2Bleed and CVE-2026-105519 ----
        $bleedText  = 'Checking the IIS2Bleed fix (December 8 Windows update)...'
        $bypassText = 'Checking the CVE-2026-105519 fix (December 10 out-of-band Windows update)...'
        $b = Invoke-Step 'CheckBleed' $psExe $work $bleedText; $state.IIS2Bleed = $b.Status
        if ($b.Status -eq 'REVIEW') { $final = 'NEEDS_REVIEW'; $detail = 'IIS2Bleed check says REVIEW'; break }
        if ($b.Status -eq 'ERROR')  { $final = 'ERROR'; $detail = 'IIS2Bleed check could not run'; break }
        $c = Invoke-Step 'CheckBypass' $psExe $work $bypassText; $state.Bypass = $c.Status
        if ($c.Status -eq 'REVIEW') { $final = 'NEEDS_REVIEW'; $detail = 'CVE-2026-105519 check says REVIEW'; break }
        if ($c.Status -eq 'ERROR')  { $final = 'ERROR'; $detail = 'CVE-2026-105519 check could not run'; break }
        $bleedApplies = $b.Status -ne 'OUT_OF_SCOPE'
        if ($b.Status -eq 'PENDING_REBOOT' -or $c.Status -eq 'PENDING_REBOOT') { $needReboot = $true }

        # The out-of-band update is cumulative and carries the IIS2Bleed fix, so when it is missing it is the one
        # to install: one download and one restart instead of two
        if ($c.Status -eq 'NOT_PATCHED') {
            $fixName  = 'FixBypass'; $fixLabel = 'CVE-2026-105519 fix'
            $fixText  = 'Installing the December 10 out-of-band cumulative update (fixes CVE-2026-105519 and IIS2Bleed): download, then 30-60 minutes to install, up to 90 on Server 2016...'
        } elseif ($b.Status -eq 'NOT_PATCHED') {
            $fixName  = 'FixBleed';  $fixLabel = 'IIS2Bleed fix'
            $fixText  = 'Installing the IIS2Bleed fix (December Windows cumulative update): download, then 30-60 minutes to install...'
        } else {
            $fixName  = $null
        }

        if ($fixName) {
            $f = Invoke-Step $fixName $psExe $work $fixText
            if ($fixName -eq 'FixBypass') { $state.Bypass = "fix $($f.Status)" } else { $state.IIS2Bleed = "fix $($f.Status)" }
            if ($f.Status -in 'FAILED', 'ERROR') {
                # With a restart already pending (e.g. from the .NET fix), retry after the restart before calling it failed
                if ($needReboot) {
                    if ($fixName -eq 'FixBypass') { $state.Bypass = "fix $($f.Status), retry after restart" } else { $state.IIS2Bleed = "fix $($f.Status), retry after restart" }
                } else {
                    $final = 'FAILED'; $detail = "$fixLabel $($f.Status)"; break
                }
            }
            elseif ($f.Status -eq 'REBOOT_REQUIRED') { $needReboot = $true }
            else {
                # Installed without needing a restart (or already in): check both again
                $b = Invoke-Step 'CheckBleed'  $psExe $work $bleedText;  $state.IIS2Bleed = $b.Status
                $c = Invoke-Step 'CheckBypass' $psExe $work $bypassText; $state.Bypass    = $c.Status
                if ($b.Status -eq 'PENDING_REBOOT' -or $c.Status -eq 'PENDING_REBOOT') { $needReboot = $true }
                $ok = 'PATCHED', 'OUT_OF_SCOPE', 'PENDING_REBOOT'
                if ($b.Status -notin $ok -or $c.Status -notin $ok) {
                    $final = 'NEEDS_REVIEW'; $detail = "after the $fixLabel, IIS2Bleed is $($b.Status) and CVE-2026-105519 is $($c.Status)"; break
                }
            }
        }

        # ---- 3. Reboot ----
        if ($needReboot) {
            # RESTART_SCHEDULED (exit 0): nothing for a person to do. WAITING_FOR_REBOOT (exit 2): Datto shows Failure
            # on purpose, so someone restarts the server
            $final = 'WAITING_FOR_REBOOT'
            if ($wantReboot) {
                & shutdown.exe /r /t 300 /d p:2:17 /c 'Restarting in 5 minutes to finish the December 2026 IIS security updates.'
                if ($LASTEXITCODE -eq 0) { $final = 'RESTART_SCHEDULED'; $detail = 'restart scheduled in 5 minutes (cancel: shutdown /a); run this again after it is back' }
                else                     { $detail = "a restart is needed and couldn't be scheduled (shutdown.exe returned $LASTEXITCODE; one may already be pending): restart, then run this again" }
            } elseif (Test-Interactive) {
                $detail = 'restart the server, then run this again'
            } else {
                $detail = 'update installed, restart needed (RebootAfter was not true): restart, then run this again. Datto shows Failure so this gets looked at'
            }
            break
        }

        # ---- 4. Machine keys ----
        if (-not $bleedApplies -and -not (Test-Truthy $env:Force)) {
            $state.Keys = 'not needed'; $final = 'COMPLETE'
            $detail = "all fixes in effect; IIS2Bleed doesn't affect this Windows version, so no key rotation"
            break
        }
        $k = Invoke-Step 'RotateKeys' $psExe $work 'Checking ASP.NET machine keys...'; $state.Keys = $k.Status

        if ($k.Status -eq 'REPORT_ONLY') {
            $keys  = [int]([regex]::Match($k.Line, 'explicit keys in (\d+)').Groups[1].Value)
            $pwds  = [int]([regex]::Match($k.Line, 'passwords in (\d+)').Groups[1].Value)
            $rotationRequired = $k.Line -match 'rotation required: yes'
            $found = $keys -gt 0 -or $pwds -gt 0 -or $rotationRequired

            if ($ask) {
                if ($rotationRequired) { $advice = 'the previous rotation is incomplete or does not cover the current configuration; rotate again to establish a complete inventory' }
                elseif ($found) { $advice = "configuration holds $keys machineKey file(s) and $pwds password(s): review exposure and rotate affected secrets" }
                else        { $advice = 'no machineKey or password in the inspected configuration: rotate only if attacker code ran on this server (e.g. a Huntress NemesIIS incident)' }
                Write-Output ''
                Write-Output "Recommendation: $advice."
                $answer = Read-Host "Rotate the machine keys on $env:COMPUTERNAME now? IIS restarts for a few seconds and everyone signed in to these sites is signed out [y/N]"
                if ($answer -match '^\s*(y|yes)\s*$') {
                    $env:Apply = 'true'
                    $k = Invoke-Step 'RotateKeys' $psExe $work 'Rotating ASP.NET machine keys (IIS restarts for a few seconds)...'; $state.Keys = $k.Status
                } else {
                    $state.Keys = 'not rotated (declined)'
                    $final  = 'COMPLETE'
                    $detail = 'all fixes in effect; key rotation declined'
                    if ($pwds -gt 0) { $detail += "; $pwds connection-string password(s) in web.config to review" }
                    break
                }
            } elseif ($found) {
                $state.Keys = 'not rotated'
                $final  = 'KEYS_TO_REVIEW'
                $detail = "all fixes in effect; configuration holds $keys machineKey file(s) and $pwds password(s). Review exposure and rotate affected secrets"
                if ($rotationRequired) { $detail = 'all fixes in effect; the previous rotation is incomplete or does not cover the current configuration. Rerun with Apply = true' }
                break
            } else {
                $state.Keys = 'not rotated'
                $final  = 'COMPLETE'
                $detail = 'all fixes in effect; no machineKey or password in the inspected configuration (rotate with Apply = true only if attacker code ran here)'
                break
            }
        }

        if     ($k.Status -in 'DONE', 'ALREADY_DONE') { $final = 'COMPLETE'; $detail = 'all fixes in effect; machine keys rotated' }
        elseif ($k.Status -eq 'OUT_OF_SCOPE')         { $final = 'COMPLETE'; $detail = 'all fixes in effect; rotation not run: ' + ($k.Line -replace '^.*\|\s*', '') }
        elseif ($k.Status -eq 'BLOCKED')              { $final = 'NEEDS_REVIEW'; $detail = 'checks passed but the rotation script says BLOCKED' }
        elseif ($k.Status -eq 'NEEDS_REVIEW')         { $final = 'NEEDS_REVIEW'; $detail = 'key inventory is incomplete; resolve the items reported by the rotation script and rerun' }
        else                                          { $final = 'FAILED'; $detail = "key rotation $($k.Status)" }
    } while ($false)
} catch {
    $final  = 'ERROR'
    $detail = $_.Exception.Message
} finally {
    if ($lock) {
        if ($haveLock) { try { $lock.ReleaseMutex() } catch { } }
        $lock.Dispose()
    }
    # Put the variables back as they were (matters when run in a console)
    foreach ($n in $savedEnv.Keys) {
        if ($null -ne $savedEnv[$n]) { Set-Item -Path "Env:\$n" -Value $savedEnv[$n] }
        else                         { Remove-Item -Path "Env:\$n" -ErrorAction SilentlyContinue }
    }
}

$exitCodes = @{ COMPLETE = 0; RESTART_SCHEDULED = 0; FAILED = 1; WAITING_FOR_REBOOT = 2; OUT_OF_SCOPE = 3; ERROR = 4
                NEEDS_REVIEW = 5; KEYS_TO_REVIEW = 6; ALREADY_RUNNING = 7 }
$line = 'RESULT: {0} | Host: {1} | NemesIIS: {2} | IIS2Bleed: {3} | CVE-2026-105519: {4} | keys: {5} | {6}' -f $final, $env:COMPUTERNAME, $state.NemesIIS, $state.IIS2Bleed, $state.Bypass, $state.Keys, $detail
Write-Output ''
Write-Output $line

# A run that found another one going leaves the UDF alone, so it can't overwrite that run's result
if ($udfSlot -match '^([1-9]|[12][0-9]|30)$' -and $final -ne 'ALREADY_RUNNING') {
    try {
        $udf = ($line -replace '^RESULT: ', '') + (' | {0:yyyy-MM-dd HH:mm}' -f (Get-Date))
        if ($udf.Length -gt 255) { $udf = $udf.Substring(0, 255) }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        $key  = $base.CreateSubKey('SOFTWARE\CentraStage')
        $key.SetValue("Custom$udfSlot", $udf, [Microsoft.Win32.RegistryValueKind]::String)
        $key.Close()
    } catch {
        Write-Output "Could not write UDF ${udfSlot}: $($_.Exception.Message)"
    }
}

# Exit code only when run as a script file, so pasting into a console doesn't close it
if ($PSCommandPath) { exit $exitCodes[$final] }
