<#
Run with: pwsh -NoProfile -File tests/Deployment.Tests.ps1
Exercises deployment/resume and reporting with real JSON/files and child PowerShell processes.
Windows ACL, boot information and Task Scheduler operations are simulated; no host changes are made.
#>
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$source = Join-Path $repo 'Deploy-IIS2Heal.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($definition in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
$actualWrapper = (Get-Item Function:\Invoke-DeploymentWrapper).ScriptBlock
$arguments = [scriptblock]::Create($ast.ParamBlock.Extent.Text + "`n`$PSCmdlet.ParameterSetName")
$temp = Join-Path ([IO.Path]::GetTempPath()) ('iis-deployment-tests-' + [guid]::NewGuid().ToString('N'))
$savedEnv = @{}
foreach ($name in 'ProgramData', 'windir', 'COMPUTERNAME', 'Apply', 'RebootAfter', 'Force', 'KeyMode', 'ResultUDF', 'Unattended', 'IIS2HealDeadlineUtc') {
    $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
$passed = 0
function Assert($Condition, $Message) { if (-not $Condition) { throw $Message } }
function Equal($Actual, $Expected, $Message) { if ($Actual -cne $Expected) { throw "$Message (expected '$Expected', got '$Actual')" } }
function Test($Name, [scriptblock]$Body) {
    $script:root = Join-Path $temp ([guid]::NewGuid().ToString('N'))
    $script:stateFile = Join-Path $root 'Result.json'
    $script:taskName = 'IIS2heal-Resume'
    $script:psExe = (Get-Process -Id $PID).Path
    $script:task = $null; $script:downloadFailure = $false; $script:registrationFailure = $false
    $script:events = [Collections.Generic.List[string]]::new()
    $script:workerResult = 'COMPLETE'; $script:workerCalls = 0; $script:workerFailure = $false
    $script:stoppedChild = $false; $script:restartedServices = @()
    $script:boot = [DateTime]::UtcNow.AddHours(-2)
    $env:COMPUTERNAME = 'TESTHOST'; $env:windir = 'C:\Windows'
    & $Body
    $script:passed++
    Write-Host "PASS $Name"
}
function Initialize-DeploymentDirectory { $null = New-Item -ItemType Directory -Path $root -Force; $script:events.Add('protect') }
function Assert-DeploymentOwnedPath($Path) { } # Windows file ownership is simulated with the other ACL operations.
function Set-DeploymentFileOwner($Path) { }
function Invoke-WebRequest($Uri, $OutFile, [switch]$UseBasicParsing, $TimeoutSec, $ErrorAction) {
    $script:events.Add('download')
    if ($script:downloadFailure) { throw 'Download failed' }
    Set-Content -LiteralPath $OutFile -Value 'Write-Output "RESULT: COMPLETE"'
}
function Get-ScheduledTask($TaskName, $ErrorAction) { return $script:task }
function New-ScheduledTaskAction($Execute, $Argument) { [pscustomobject]@{ Execute = $Execute; Argument = $Argument } }
function New-ScheduledTaskTrigger([switch]$AtStartup) { [pscustomobject]@{ AtStartup = [bool]$AtStartup; Delay = ''; EndBoundary = '' } }
function New-ScheduledTaskSettingsSet([switch]$StartWhenAvailable, $MultipleInstances, $ExecutionTimeLimit, $DeleteExpiredTaskAfter, [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries) {
    [pscustomobject]@{ MultipleInstances = $MultipleInstances; ExecutionTimeLimit = $ExecutionTimeLimit; DeleteExpiredTaskAfter = $DeleteExpiredTaskAfter }
}
function New-ScheduledTaskPrincipal($UserId, $LogonType, $RunLevel) { [pscustomobject]@{ UserId = $UserId; LogonType = $LogonType; RunLevel = $RunLevel } }
function Register-ScheduledTask($TaskName, $Action, $Trigger, $Settings, $Principal, [switch]$Force, $ErrorAction) {
    $script:events.Add('register')
    if ($script:registrationFailure) { throw 'Registration failed' }
    $script:task = [pscustomobject]@{ State = 'Ready'; Action = $Action; Trigger = $Trigger; Settings = $Settings; Principal = $Principal }
}
function Start-ScheduledTask($TaskName, $ErrorAction) { $script:events.Add('start'); $script:task.State = 'Running' }
function Unregister-ScheduledTask($TaskName, [switch]$Confirm, $ErrorAction) { $script:events.Add('remove'); $script:task = $null }
function Get-CimInstance($ClassName, $ErrorAction) { [pscustomobject]@{ LastBootUpTime = $script:boot } }
function Invoke-DeploymentWrapper($State, [bool]$AllowReboot, [DateTime]$DeadlineUtc) {
    $script:events.Add('wrapper'); $script:workerCalls++
    $script:observedOptions = @{ Apply = $State.Apply; Force = $State.Force; Mode = $State.KeyMode; Reboot = $AllowReboot; Deadline = $DeadlineUtc }
    if ($script:workerFailure) { throw 'Worker failed' }
    [pscustomobject]@{ Status = $script:workerResult; Detail = 'test result' }
}
function Get-Service($Name, $ErrorAction) { foreach ($n in $Name) { [pscustomobject]@{ Name = $n; Status = 'Running' } } }
function Start-Service($Name, $ErrorAction) { $script:restartedServices += $Name }
function Stop-DeploymentProcess([int]$ProcessId) { Stop-Process -Id $ProcessId -Force; $script:stoppedChild = $true }
function Launch([bool]$AllowReboot = $true) { Start-Deployment -SourcePath $source -ApplyKeys $true -AllowReboot $AllowReboot -Mode Replace -ForceKeys $false }

try {
    Test 'status defaults are read-only and deployment-only arguments cannot leak into polling' {
        Equal (& $arguments) 'Status' 'Default mode'
        Equal (& $arguments -StatusOnly) 'Status' 'Explicit status mode'
        Equal (& $arguments -Deploy -Apply -RebootAfter) 'Deploy' 'Deployment arguments'
        $failed = $false
        try { & $arguments -StatusOnly -Apply | Out-Null } catch { $failed = $true }
        Assert $failed 'Polling must reject Apply'
        $report = Get-DeploymentReport (Read-DeploymentState)
        Equal $report.Status 'NOT_STARTED' 'Missing state'
        Equal $script:events.Count 0 'Status query must not create tasks or directories'
    }
    Test 'only verified completion produces N-sight success' {
        foreach ($status in 'FAILED', 'WAITING_FOR_REBOOT', 'OUT_OF_SCOPE', 'ERROR', 'NEEDS_REVIEW', 'KEYS_TO_REVIEW', 'ALREADY_RUNNING', 'RUNNING', 'QUEUED', 'RESTART_SCHEDULED', 'NOT_STARTED', 'INTERRUPTED', 'EXPIRED', 'unknown') {
            Assert ((Get-DeploymentCode $status) -gt 1000) "$status must not pass or use a reserved exit code"
        }
        Equal (Get-DeploymentCode COMPLETE) 0 'COMPLETE exit code'
        Equal (Get-DeploymentCode COMPLETE_NO_IIS) 0 'Verified non-IIS patching exit code'
    }
    Test 'launch persists options and arms startup recovery before starting the worker' {
        $state = Launch
        Equal ($script:events -join ',') 'protect,download,register,start' 'Launch ordering'
        Equal $state.Status 'QUEUED' 'Launch remains incomplete'
        Equal (Get-DeploymentReport $state).Code 1009 'Launcher must not report success'
        $saved = Read-DeploymentState
        Assert ($saved.Apply -and $saved.RebootAfter -and -not $saved.Force) 'Saved consent'
        Equal $saved.KeyMode 'Replace' 'Saved key mode'
        Equal $script:task.Principal.UserId 'SYSTEM' 'Startup identity'
        Assert $script:task.Trigger.AtStartup 'Startup trigger'
        Equal $script:task.Trigger.Delay 'PT2M' 'Boot settling delay'
        Equal $script:task.Settings.ExecutionTimeLimit.TotalHours 3 'Bounded execution'
        Equal $script:task.Settings.MultipleInstances 'IgnoreNew' 'Task Scheduler must reject overlapping starts'
        Equal $script:task.Settings.DeleteExpiredTaskAfter.TotalHours 1 'Expired task has independent cleanup'
        $triggerHours = ((ConvertTo-DeploymentUtc $script:task.Trigger.EndBoundary) - (ConvertTo-DeploymentUtc $saved.StartedUtc)).TotalHours
        Assert ($triggerHours -gt 2.99 -and $triggerHours -le 3) 'Startup trigger independently expires after three hours'
        Assert ($script:task.Action.Argument -match '-Worker$') 'Internal worker action'
        Assert (Test-Path (Join-Path $root 'Deploy-IIS2Heal.ps1')) 'Durable script copy'
    }
    Test 'patch-reboot-verify sequence retains options and only passes after rotation' {
        $first = Launch
        $script:workerResult = 'RESTART_SCHEDULED'
        $state = Invoke-DeploymentWorker
        Equal $state.Status 'RESTART_SCHEDULED' "Initial pending reboot: $($state.Detail)"
        Equal $state.RebootCount 1 'Reboot recorded'
        Equal (Get-DeploymentReport (Read-DeploymentState)).Code 1010 'Pending reboot stays red'
        $null = Invoke-DeploymentWorker
        Equal $script:workerCalls 1 'Same boot must not schedule a duplicate restart'
        $script:boot = $script:boot.AddHours(1)
        $script:workerResult = 'COMPLETE'
        $state = Invoke-DeploymentWorker
        Equal $state.Status 'COMPLETE' 'Resumed verified rotation'
        Equal $state.RunId $first.RunId 'Deployment identity survives reboot'
        Assert ($script:observedOptions.Apply -and $script:observedOptions.Reboot) 'Options survive reboot'
        Equal $script:observedOptions.Mode 'Replace' 'Mode survives reboot'
        Equal $script:observedOptions.Deadline ((ConvertTo-DeploymentUtc $first.StartedUtc).AddHours(3)) 'Deadline must not reset after reboot'
        Assert ($null -eq $script:task) 'Finished startup task removed'
        Equal (Get-DeploymentReport (Read-DeploymentState)).Code 0 'Collected final success'
        $null = Invoke-DeploymentWorker
        Equal $script:workerCalls 2 'Completion must never rerun on later boot'
    }
    Test 'manual reboot policy also resumes without silently authorizing shutdown' {
        $null = Launch $false
        $script:workerResult = 'WAITING_FOR_REBOOT'
        $state = Invoke-DeploymentWorker
        Assert (-not $script:observedOptions.Reboot) 'No reboot permission'
        Equal $state.RebootCount 0 'No automatic restart counted'
        $script:boot = $script:boot.AddHours(1); $script:workerResult = 'COMPLETE'
        Equal (Invoke-DeploymentWorker).Status 'COMPLETE' 'Manual reboot continuation'
        Assert (-not $script:observedOptions.Reboot) 'Permission stays disabled'
    }
    Test 'verified non-IIS patching removes continuation and reports success without claiming rotation' {
        $null = Launch
        $script:workerResult = 'COMPLETE_NO_IIS'
        $state = Invoke-DeploymentWorker
        Equal $state.Status 'COMPLETE_NO_IIS' 'Non-IIS result preserved'
        Equal (Get-DeploymentReport (Read-DeploymentState)).Code 0 'Non-IIS patching passes'
        Assert ($null -eq $script:task) 'Non-IIS completion removes startup task'
        $null = Invoke-DeploymentWorker
        Equal $script:workerCalls 1 'No repeated work after non-IIS completion'
    }
    Test 'duplicate deployment cannot reset state, replace code or enable Force' {
        $first = Launch
        $script:events.Clear()
        $second = Start-Deployment -SourcePath $source -ApplyKeys $false -AllowReboot $false -Mode Remove -ForceKeys $true
        Equal $second.RunId $first.RunId 'Same deployment'
        Assert ($second.Apply -and -not $second.Force -and $second.RebootAfter) 'Original options preserved'
        Equal $script:events.Count 0 'Duplicate launch must not mutate anything'
    }
    Test 'repeated reboot requests stop after three automatic restarts' {
        $null = Launch
        $script:workerResult = 'RESTART_SCHEDULED'
        foreach ($n in 1..3) {
            Equal (Invoke-DeploymentWorker).RebootCount $n 'Bounded reboot count'
            Assert $script:observedOptions.Reboot 'First three reboots permitted'
            $script:boot = $script:boot.AddHours(1)
        }
        $script:workerResult = 'WAITING_FOR_REBOOT'
        Equal (Invoke-DeploymentWorker).Status 'NEEDS_REVIEW' 'Loop stopped for review'
        Assert (-not $script:observedOptions.Reboot) 'Fourth reboot must be disabled'
        Assert ($null -eq $script:task) 'Looping task removed'
    }
    Test 'worker errors and incomplete rotation persist failure and remove continuation' {
        foreach ($status in 'FAILED', 'NEEDS_REVIEW', 'KEYS_TO_REVIEW', 'OUT_OF_SCOPE') {
            $null = Launch
            $script:workerResult = $status
            Equal (Invoke-DeploymentWorker).Status $status 'Worker result'
            Assert ((Get-DeploymentReport (Read-DeploymentState)).Code -gt 1000) 'No false success'
            Assert ($null -eq $script:task) 'No future unattended retries after terminal failure'
        }
        $null = Launch; $script:workerFailure = $true
        Equal (Invoke-DeploymentWorker).Status 'ERROR' 'Exception result'
        Equal (Read-DeploymentState).Status 'ERROR' 'Exception persisted'
    }
    Test 'interrupted and expired work cannot remain green or retry indefinitely' {
        $state = Launch
        $state.Status = 'RUNNING'; Save-DeploymentState $state
        $script:task.State = 'Ready'
        Equal (Get-DeploymentReport (Read-DeploymentState)).Status 'INTERRUPTED' 'Killed worker detection'
        $script:task.State = 'Running'
        $state.StartedUtc = [DateTime]::UtcNow.AddHours(-3).AddSeconds(-1).ToString('o'); Save-DeploymentState $state
        Equal (Get-DeploymentReport $state).Status 'EXPIRED' 'Deadline reflected in polling'
        Equal (Invoke-DeploymentWorker).Status 'EXPIRED' 'Expired worker fails before patching'
        Equal $script:workerCalls 0 'Expired worker did not run wrapper'
        Assert ($null -eq $script:task) 'Expired task removed'
    }
    Test 'a new failed launch invalidates an earlier successful deployment result' {
        $null = Launch; $null = Invoke-DeploymentWorker
        Equal (Read-DeploymentState).Status 'COMPLETE' 'Prior success'
        $script:downloadFailure = $true
        Equal (Launch).Status 'ERROR' 'Download failure reported'
        Equal (Get-DeploymentReport (Read-DeploymentState)).Code 1004 'Earlier success is not reused'
    }
    Test 'unexpected interruptions cannot exceed four worker attempts' {
        $state = Launch
        $state.Status = 'RUNNING'; $state.AttemptCount = 4; Save-DeploymentState $state
        Equal (Invoke-DeploymentWorker).Status 'NEEDS_REVIEW' 'Attempt budget exhausted'
        Equal $script:workerCalls 0 'Fifth attempt must never execute'
        Assert ($null -eq $script:task) 'Exhausted task removed'
    }
    Test 'missing, corrupt or terminal state removes a leftover startup task without running' {
        $null = Launch
        Remove-Item -LiteralPath $stateFile
        $null = Invoke-DeploymentWorker
        Assert ($null -eq $script:task) 'Missing state task removed'
        $null = Launch
        Set-Content -LiteralPath $stateFile -Value '{broken'
        $failed = $false
        try { Invoke-DeploymentWorker | Out-Null } catch { $failed = $true }
        Assert $failed 'Corrupt state reported'
        Assert ($null -eq $script:task) 'Corrupt state task removed'
        Remove-Item -LiteralPath $stateFile
        $state = Launch
        $state.Status = 'COMPLETE'; Save-DeploymentState $state
        $null = Invoke-DeploymentWorker
        Assert ($null -eq $script:task) 'Completed state task removed'
        Equal $script:workerCalls 0 'No patch or rotation attempt for missing, corrupt or terminal state'
    }
    Test 'registration failure stops before starting any worker and is reportable' {
        $script:registrationFailure = $true
        Equal (Launch).Status 'ERROR' 'Registration failure'
        Assert (-not ($script:events -contains 'start')) 'No launch without resume task'
        Equal (Read-DeploymentState).Status 'ERROR' 'Saved failure'
    }
    Test 'saved JSON remains valid across replacements and no temporary state remains' {
        $state = Launch
        foreach ($status in 'RUNNING', 'RESTART_SCHEDULED', 'COMPLETE') {
            $state.Status = $status; Save-DeploymentState $state
            Equal (Read-DeploymentState).Status $status 'Atomic state update'
        }
        Equal @(Get-ChildItem -LiteralPath $root -Filter '*.tmp').Count 0 'Temporary files cleaned'
        Set-Content -LiteralPath $stateFile -Value '{}'
        $failed = $false
        try { Read-DeploymentState | Out-Null } catch { $failed = $true }
        Assert $failed 'Invalid state must be rejected'
    }
    Test 'child execution selects the final wrapper result, logs details and isolates environment' {
        $state = Launch
        $env:Apply = 'false'; $env:RebootAfter = 'true'; $env:Force = 'true'; $env:ResultUDF = '12'
        Set-Content -LiteralPath (Join-Path $root 'Secure-IISServer.ps1') -Value @'
param([switch]$Unattended)
if ($env:Apply -ne 'True' -or $env:RebootAfter -ne 'False' -or $env:Force -ne 'False' -or $env:ResultUDF -or -not $Unattended) { exit 80 }
Write-Output 'RESULT: PATCHED | child result'
Write-Output 'RESULT: COMPLETE | all checks passed and keys rotated'
exit 0
'@
        Equal (& $actualWrapper $state $false ([DateTime]::UtcNow.AddMinutes(1))).Status 'COMPLETE' 'Final wrapper status'
        Assert ((Get-Content (Join-Path $root "Run-$($state.RunId).log") -Raw) -match 'all checks passed') 'Durable full output'
        Equal $env:Apply 'false' 'Caller Apply restored'
        Equal $env:RebootAfter 'true' 'Caller reboot restored'
        Equal $env:Force 'true' 'Caller Force restored'
        Equal $env:ResultUDF '12' 'Caller UDF restored'
        Set-Content -LiteralPath (Join-Path $root 'Secure-IISServer.ps1') -Value 'Write-Output "RESULT: COMPLETE_NO_IIS | patches verified; key rotation not applicable"; exit 0'
        Equal (& $actualWrapper $state $false ([DateTime]::UtcNow.AddMinutes(1))).Status 'COMPLETE_NO_IIS' 'Non-IIS wrapper exit accepted'
        Set-Content -LiteralPath (Join-Path $root 'Secure-IISServer.ps1') -Value 'Write-Output "RESULT: COMPLETE"; exit 4'
        $failed = $false
        try { & $actualWrapper $state $false ([DateTime]::UtcNow.AddMinutes(1)) | Out-Null } catch { $failed = $true }
        Assert $failed 'A success string with a failure exit must not pass'
    }
    Test 'an executing child is stopped at the shared deadline and IIS recovery is attempted' {
        $state = Launch
        Set-Content -LiteralPath (Join-Path $root 'Secure-IISServer.ps1') -Value 'Start-Sleep -Seconds 30; Write-Output "RESULT: COMPLETE"'
        $started = [DateTime]::UtcNow
        Equal (& $actualWrapper $state $false ($started.AddSeconds(1))).Status 'EXPIRED' 'Running worker expiry'
        Assert $script:stoppedChild 'Expired child must be terminated'
        Assert (([DateTime]::UtcNow - $started).TotalSeconds -lt 10) 'Worker must not get another full execution window'
        Equal ($script:restartedServices -join ',') 'WAS,W3SVC' 'IIS recovery after forced termination'
        $script:stoppedChild = $false
        Equal (& $actualWrapper $state $false ([DateTime]::UtcNow.AddSeconds(-1))).Status 'EXPIRED' 'Already expired deadline'
        Assert (-not $script:stoppedChild) 'No new child should start after expiry'
    }
    Write-Host "$passed deployment tests passed. Windows operations were simulated."
} finally {
    foreach ($name in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($name, $savedEnv[$name], 'Process') }
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
