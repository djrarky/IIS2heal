<#
.SYNOPSIS
    Deploy IIS2heal with automatic continuation after reboot, or collect its result for N-sight RMM.
.DESCRIPTION
    Upload this script as a native PowerShell script. Run -Deploy -Apply -RebootAfter once, then run
    -StatusOnly as a separate recurring status task/check. No arguments defaults to status collection.
    Deployment starts a SYSTEM scheduled task immediately and at startup (with a two-minute delay).
    The worker runs Secure-IISServer.ps1, resumes after reboot, and removes its task on completion/failure.
    It allows at most three automatic reboots and four worker attempts within three hours total.
    The deadline is fixed at deployment start, includes reboot time, and is enforced during worker execution.
    Task output and state are retained under %ProgramData%\IIS2heal for reporting.

    COMPLETE and COMPLETE_NO_IIS return exit 0. Incomplete/failure results return codes above 1000 for N-sight.
    A launcher result cannot be updated after reboot: collect the final result with -StatusOnly.
    Saved results describe the last deployment, with its ID and UTC timestamp, not a live health check.
.PARAMETER Deploy
    Create and start a deployment. Repeated launches leave an active deployment and its options intact.
.PARAMETER Apply
    Rotate keys after the patch checks pass. Without this switch, an unrotated inventory reports KEYS_TO_REVIEW.
.PARAMETER RebootAfter
    Permit required restarts with a five-minute warning. Without it, resume after a manual restart.
.PARAMETER KeyMode
    Remove (default) or Replace explicit keys. Web farms still require coordinated manual rotation.
.PARAMETER Force
    Repeat a previously completed rotation. Do not use for routine deployment retries.
.PARAMETER StatusOnly
    Read the saved deployment result without downloading scripts, patching, rotating or rebooting.
.NOTES
    Version 1.1, 2026-12-11. Adds COMPLETE_NO_IIS for verified patching without IIS.
    Windows PowerShell 5.1; run as administrator or SYSTEM.
    Worker is an internal scheduled-task entry point, not a deployment option.
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Deploy')][switch]$Deploy,
    [Parameter(ParameterSetName = 'Deploy')][switch]$Apply,
    [Parameter(ParameterSetName = 'Deploy')][switch]$RebootAfter,
    [Parameter(ParameterSetName = 'Deploy')][ValidateSet('Remove', 'Replace')][string]$KeyMode = 'Remove',
    [Parameter(ParameterSetName = 'Deploy')][switch]$Force,
    [Parameter(ParameterSetName = 'Status')][switch]$StatusOnly,
    [Parameter(Mandatory = $true, ParameterSetName = 'Worker', DontShow = $true)][switch]$Worker
)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'IIS2heal'
$taskName = 'IIS2heal-Resume'
$stateFile = Join-Path $root 'Result.json'
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $psExe = "$env:windir\Sysnative\WindowsPowerShell\v1.0\powershell.exe" }
else { $psExe = "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" }

function Get-DeploymentCode([string]$Status) {
    $codes = @{ COMPLETE = 0; COMPLETE_NO_IIS = 0; FAILED = 1001; WAITING_FOR_REBOOT = 1002; OUT_OF_SCOPE = 1003; ERROR = 1004
        NEEDS_REVIEW = 1005; KEYS_TO_REVIEW = 1006; ALREADY_RUNNING = 1007; RUNNING = 1008
        QUEUED = 1009; RESTART_SCHEDULED = 1010; NOT_STARTED = 1011; INTERRUPTED = 1012; EXPIRED = 1013 }
    if ($codes.ContainsKey($Status)) { return $codes[$Status] }
    return 1004
}

function Test-DeploymentActive($State) {
    $State -and $State.Status -in 'QUEUED', 'RUNNING', 'RESTART_SCHEDULED', 'WAITING_FOR_REBOOT'
}

function ConvertTo-DeploymentUtc($Value) {
    # PowerShell 7 can deserialize ISO dates as DateTime; 5.1 leaves them as strings.
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime() }
    [DateTime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}

function Assert-DeploymentOwnedPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing reparse point: $Path" }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-32-544', 'S-1-5-18') { throw "Refusing non-administrator-owned deployment path: $Path" }
}

function Set-DeploymentFileOwner([string]$Path) {
    # An elevated user's default owner may be their own SID rather than the Administrators group.
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Read-DeploymentState {
    if (-not (Test-Path -LiteralPath $stateFile)) { return $null }
    # A user-created result directory must not be accepted as an RMM success record.
    Assert-DeploymentOwnedPath $root
    Assert-DeploymentOwnedPath $stateFile
    $value = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
    if ($value.Schema -ne 1 -or -not $value.RunId -or -not $value.Status) { throw 'Invalid deployment state; inspect Result.json.' }
    $value
}

function Save-DeploymentState($State) {
    $State.UpdatedUtc = [DateTime]::UtcNow.ToString('o')
    $temp = Join-Path $root ([guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temp, ($State | ConvertTo-Json -Depth 5))
        Set-DeploymentFileOwner $temp
        if ([IO.File]::Exists($stateFile)) { [IO.File]::Replace($temp, $stateFile, [NullString]::Value) }
        else { [IO.File]::Move($temp, $stateFile) }
    } finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }
    }
}

function Get-DeploymentReport($State) {
    if (-not $State) {
        return [pscustomobject]@{ Status = 'NOT_STARTED'; Line = 'RESULT: NOT_STARTED | no saved IIS2heal deployment'; Code = 1011 }
    }
    $status = $State.Status
    $detail = $State.Detail
    if (Test-DeploymentActive $State) {
        if (([DateTime]::UtcNow - (ConvertTo-DeploymentUtc $State.StartedUtc)).TotalHours -ge 3) {
            $status = 'EXPIRED'; $detail = 'three-hour total deployment deadline reached; inspect the local log and redeploy'
        } else {
            $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            if (-not $task -or $task.State -eq 'Disabled' -or ($status -eq 'RUNNING' -and $task.State -ne 'Running')) {
                $status = 'INTERRUPTED'; $detail = 'worker is not running or cannot resume; inspect the local log and redeploy'
            }
        }
    }
    $line = 'RESULT: {0} | Host: {1} | Run: {2} | UTC: {3} | {4}' -f $status, $State.HostName, $State.RunId, (ConvertTo-DeploymentUtc $State.UpdatedUtc).ToString('o'), $detail
    [pscustomobject]@{ Status = $status; Line = $line; Code = (Get-DeploymentCode $status) }
}

function Initialize-DeploymentDirectory {
    # The scheduled task executes files here as SYSTEM. Refuse user-owned paths and junctions.
    $admin = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admin)
    foreach ($sid in $admin, $system) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    if (Test-Path -LiteralPath $root) {
        $items = @((Get-Item -LiteralPath $root)) + @(Get-ChildItem -LiteralPath $root -Force)
        foreach ($item in $items) {
            Assert-DeploymentOwnedPath $item.FullName
            if ($item.PSIsContainer -and $item.FullName -ne $root) { throw "Unexpected deployment subdirectory: $($item.FullName)" }
        }
        Set-Acl -LiteralPath $root -AclObject $acl
        # Reset existing files too, removing any explicit grants to unprivileged accounts.
        foreach ($item in $items | Where-Object { -not $_.PSIsContainer }) {
            $fileAcl = New-Object Security.AccessControl.FileSecurity
            $fileAcl.SetAccessRuleProtection($true, $false)
            $fileAcl.SetOwner($admin)
            foreach ($sid in $admin, $system) {
                $fileAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')))
            }
            Set-Acl -LiteralPath $item.FullName -AclObject $fileAcl
        }
    } else {
        $null = [IO.Directory]::CreateDirectory($root, $acl)
    }
}

function Remove-DeploymentTask {
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
    }
}

function Register-DeploymentTask([DateTime]$DeadlineUtc) {
    $action = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Worker' -f (Join-Path $root 'Deploy-IIS2Heal.ps1'))
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $trigger.Delay = 'PT2M'
    # Task Scheduler also enforces expiry if the worker cannot read its state or execute cleanup.
    $trigger.EndBoundary = $DeadlineUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 3) -DeleteExpiredTaskAfter (New-TimeSpan -Hours 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $null = Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force -ErrorAction Stop
}

function Start-Deployment {
    param([string]$SourcePath, [bool]$ApplyKeys, [bool]$AllowReboot, [string]$Mode, [bool]$ForceKeys)
    $previous = Read-DeploymentState
    if (Test-DeploymentActive $previous) {
        $report = Get-DeploymentReport $previous
        if ($report.Status -notin 'EXPIRED', 'INTERRUPTED') { return $previous }
        $oldTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($oldTask -and $oldTask.State -eq 'Running') { throw 'Previous worker is still running; cannot replace its deployment.' }
    }
    Initialize-DeploymentDirectory
    $state = [pscustomobject][ordered]@{
        Schema = 1; RunId = [guid]::NewGuid().ToString('N'); HostName = $env:COMPUTERNAME
        Status = 'QUEUED'; Detail = 'scheduled worker queued; collect final result with -StatusOnly'
        StartedUtc = [DateTime]::UtcNow.ToString('o'); UpdatedUtc = ''; LastBootUtc = ''; RebootCount = 0; AttemptCount = 0
        Apply = $ApplyKeys; RebootAfter = $AllowReboot; KeyMode = $Mode; Force = $ForceKeys
    }
    Save-DeploymentState $state  # Invalidate any older success before downloads or registration can fail.
    try {
        if (-not $SourcePath) { throw 'Save Deploy-IIS2Heal.ps1 and run with -File; do not use irm | iex for deployment.' }
        $localScript = Join-Path $root 'Deploy-IIS2Heal.ps1'
        if ([IO.Path]::GetFullPath($SourcePath) -ne [IO.Path]::GetFullPath($localScript)) { Copy-Item -LiteralPath $SourcePath -Destination $localScript -Force }
        Set-DeploymentFileOwner $localScript
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $wrapper = Join-Path $root 'Secure-IISServer.ps1'
        Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/djrarky/IIS2heal/refs/heads/main/Secure-IISServer.ps1' -OutFile $wrapper -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
        Set-DeploymentFileOwner $wrapper
        $tokens = $null; $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($wrapper, [ref]$tokens, [ref]$errors)
        if ($errors.Count -or (Get-Content -LiteralPath $wrapper -Raw) -notmatch 'RESULT:') { throw 'Downloaded wrapper is not a valid IIS2heal script.' }
        Register-DeploymentTask -DeadlineUtc (ConvertTo-DeploymentUtc $state.StartedUtc).AddHours(3)
        Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
    } catch {
        $state.Status = 'ERROR'; $state.Detail = $_.Exception.Message
        Save-DeploymentState $state
        Remove-DeploymentTask
    }
    $state
}

function Stop-DeploymentProcess([int]$ProcessId) {
    # Stop the wrapper and its script children, so an expired run cannot later schedule another reboot.
    & "$env:windir\System32\taskkill.exe" /PID $ProcessId /T /F 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -and (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
        throw "Could not stop expired worker process $ProcessId (taskkill exit $LASTEXITCODE)."
    }
}

function Invoke-DeploymentWrapper($State, [bool]$AllowReboot, [DateTime]$DeadlineUtc) {
    # Explicitly clear inherited component variables: only the recorded deployment options are authorized.
    $saved = @{}
    foreach ($name in 'Apply', 'RebootAfter', 'KeyMode', 'Force', 'ResultUDF', 'Unattended', 'IIS2HealDeadlineUtc') {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    }
    try {
        $env:Apply = ([bool]$State.Apply).ToString(); $env:RebootAfter = $AllowReboot.ToString()
        $env:KeyMode = $State.KeyMode; $env:Force = ([bool]$State.Force).ToString()
        $env:IIS2HealDeadlineUtc = $DeadlineUtc.ToUniversalTime().ToString('o')
        $log = Join-Path $root ("Run-$($State.RunId).log")
        $passLog = Join-Path $root 'Current.log'
        $errorLog = Join-Path $root 'Current-errors.log'
        $expired = $true
        $process = $null
        $output = ''
        $runningIis = @(Get-Service -Name WAS, W3SVC -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' } | Select-Object -ExpandProperty Name)
        try {
            if ([DateTime]::UtcNow -lt $DeadlineUtc) {
                $childArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Unattended' -f (Join-Path $root 'Secure-IISServer.ps1')
                $process = Start-Process -FilePath $psExe -ArgumentList $childArgs -RedirectStandardOutput $passLog -RedirectStandardError $errorLog -PassThru
                $null = $process.Handle
                $remainingMs = [int][Math]::Max(1, ($DeadlineUtc - [DateTime]::UtcNow).TotalMilliseconds)
                $finished = $process.WaitForExit($remainingMs)
                $expired = -not $finished -or [DateTime]::UtcNow -ge $DeadlineUtc
                if (-not $finished) {
                    Stop-DeploymentProcess -ProcessId $process.Id
                    if (-not $process.WaitForExit(10000)) { throw 'Expired worker did not stop after termination.' }
                }
                $process.WaitForExit() # Flush redirected output after the timed wait confirmed process exit.
                # Refresh is needed for reliable exit-code retrieval from Start-Process on Windows PowerShell.
                $process.Refresh()
                $code = $process.ExitCode
                $output = [string](Get-Content -LiteralPath $passLog -Raw)
                $stderr = [string](Get-Content -LiteralPath $errorLog -Raw)
                Add-Content -LiteralPath $log -Value ("`r`n--- $([DateTime]::UtcNow.ToString('o')) ---`r`n" + $output + "`r`n" + $stderr) -Encoding UTF8
            }
        } finally {
            if ($process) {
                if (-not $process.HasExited) { Stop-DeploymentProcess -ProcessId $process.Id }
                $process.Dispose()
                # Killing the child bypasses its finally block; restore IIS if it was running before this pass.
                if ($expired) {
                    foreach ($serviceName in $runningIis) { Start-Service -Name $serviceName -ErrorAction Stop }
                }
            }
        }
        if ($expired) { return [pscustomobject]@{ Status = 'EXPIRED'; Detail = 'three-hour total deployment deadline reached; worker stopped, inspect local logs before redeploying' } }
        $matches = [regex]::Matches($output, '(?m)^RESULT:\s*([A-Z_]+)[^\r\n]*')
        if (-not $matches.Count) { throw "Wrapper exited $code without a RESULT line; see $log" }
        $last = $matches[$matches.Count - 1]
        $status = $last.Groups[1].Value
        $expected = @{ COMPLETE = 0; COMPLETE_NO_IIS = 0; RESTART_SCHEDULED = 0; FAILED = 1; WAITING_FOR_REBOOT = 2; OUT_OF_SCOPE = 3; ERROR = 4; NEEDS_REVIEW = 5; KEYS_TO_REVIEW = 6; ALREADY_RUNNING = 7 }
        if (-not $expected.ContainsKey($status) -or $code -ne $expected[$status]) { throw "Unexpected wrapper result $status (exit $code); see $log" }
        [pscustomobject]@{ Status = $status; Detail = ($last.Value -replace '^RESULT:\s*[A-Z_]+\s*\|\s*', '') }
    } finally {
        foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    }
}

function Invoke-DeploymentWorker {
    try { $state = Read-DeploymentState }
    catch { Remove-DeploymentTask; throw } # Corrupt state must not leave a startup loop behind.
    if (-not (Test-DeploymentActive $state)) {
        Remove-DeploymentTask
        return $state # Missing or completed state never starts another patch/rotation attempt.
    }
    try {
        $deadline = (ConvertTo-DeploymentUtc $state.StartedUtc).AddHours(3)
        if ([DateTime]::UtcNow -ge $deadline) {
            $state.Status = 'EXPIRED'; $state.Detail = 'three-hour total deployment deadline reached; inspect the local log and redeploy'
            Remove-DeploymentTask; Save-DeploymentState $state
            return $state
        }
        $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
        if ($state.Status -in 'RESTART_SCHEDULED', 'WAITING_FOR_REBOOT' -and (ConvertTo-DeploymentUtc $state.LastBootUtc).ToString('o') -eq $boot) { return $state }
        if ($state.AttemptCount -ge 4) {
            $state.Status = 'NEEDS_REVIEW'; $state.Detail = 'four worker attempts reached; inspect the local log before redeploying'
            Remove-DeploymentTask; Save-DeploymentState $state
            return $state
        }
        $state.AttemptCount++
        $state.LastBootUtc = $boot; $state.Status = 'RUNNING'; $state.Detail = 'checking/installing updates and rotating keys; see local log'
        Save-DeploymentState $state
        $result = Invoke-DeploymentWrapper $state ($state.RebootAfter -and $state.RebootCount -lt 3) $deadline
        $state.Status = $result.Status; $state.Detail = $result.Detail
        if ($state.Status -eq 'RESTART_SCHEDULED') { $state.RebootCount++ }
        if ($state.Status -eq 'WAITING_FOR_REBOOT' -and $state.RebootAfter -and $state.RebootCount -ge 3) {
            $state.Status = 'NEEDS_REVIEW'; $state.Detail = 'three automatic reboots reached; another reboot is required, inspect before continuing'
        }
        if (-not (Test-DeploymentActive $state)) { Remove-DeploymentTask }
        Save-DeploymentState $state
    } catch {
        $state.Status = 'ERROR'; $state.Detail = $_.Exception.Message
        Save-DeploymentState $state
        Remove-DeploymentTask
    }
    $state
}

$lock = $null; $haveLock = $false
try {
    if ($Deploy -or $Worker) {
        $lock = New-Object Threading.Mutex($false, 'Global\IIS2healDeployment')
        # The newly started worker waits for the short launcher to release its lock.
        try { $haveLock = $lock.WaitOne($(if ($Worker) { 120000 } else { 0 })) }
        catch [Threading.AbandonedMutexException] { $haveLock = $true }
        if (-not $haveLock) {
            $report = [pscustomobject]@{ Line = 'RESULT: ALREADY_RUNNING | another IIS2heal deployment operation is active'; Code = 1007 }
        } else {
            if ($Deploy) { $state = Start-Deployment -SourcePath $PSCommandPath -ApplyKeys ([bool]$Apply) -AllowReboot ([bool]$RebootAfter) -Mode $KeyMode -ForceKeys ([bool]$Force) }
            else { $state = Invoke-DeploymentWorker }
            $report = Get-DeploymentReport $state
        }
    } else { $report = Get-DeploymentReport (Read-DeploymentState) }
} catch {
    $report = [pscustomobject]@{ Line = "RESULT: ERROR | $($_.Exception.Message)"; Code = 1004 }
} finally {
    if ($lock) {
        if ($haveLock) { $lock.ReleaseMutex() }
        $lock.Dispose()
    }
}
Write-Output $report.Line
if ($PSCommandPath) { exit $report.Code }
