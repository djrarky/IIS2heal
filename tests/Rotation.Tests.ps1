<#
Run with: pwsh -NoProfile -File tests/Rotation.Tests.ps1
Uses real XML files and rotation code with simulated Windows services, processes and registry access.
Does not stop IIS, access the Windows registry, or require Pester.
#>
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$tokens = $null; $parseErrors = $null
$rotationAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'Rotate-IISMachineKey.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($definition in $rotationAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
$actualPatchGate = (Get-Item Function:\Get-PatchGate).ScriptBlock
$wrapperAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'Secure-IISServer.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$wrapperLoop = $wrapperAst.Find({ param($node) $node -is [Management.Automation.Language.DoWhileStatementAst] }, $false)
$wrapperFlow = [scriptblock]::Create($wrapperLoop.Extent.Text)
$wrapperSource = Get-Content -LiteralPath (Join-Path $repo 'Secure-IISServer.ps1') -Raw
$entryStart = $wrapperSource.IndexOf('# The wrapper owns reboot/UDF decisions;')
$entryEnd = $wrapperSource.IndexOf('$exitCodes =', $entryStart)
$wrapperEntry = [scriptblock]::Create($wrapperAst.ParamBlock.Extent.Text + "`n" + $wrapperSource.Substring($entryStart, $entryEnd - $entryStart) + "`n[pscustomobject]@{ Status = `$final; Detail = `$detail; UdfSlot = `$udfSlot }")
$wrapperOptionsProbe = [scriptblock]::Create($wrapperAst.ParamBlock.Extent.Text + "`nGet-RunOptions -Parameters `$PSBoundParameters -Names @('Apply', 'RebootAfter', 'KeyMode', 'Force', 'ResultUDF', 'Unattended')")
$rotationOptionsProbe = [scriptblock]::Create($rotationAst.ParamBlock.Extent.Text + "`nGet-RunOptions -Parameters `$PSBoundParameters -Names @('Apply', 'KeyMode', 'Force', 'ResultUDF', 'Unattended')")
$rotationSource = Get-Content -LiteralPath (Join-Path $repo 'Rotate-IISMachineKey.ps1') -Raw
$rotationStart = $rotationSource.IndexOf('$runOptions = Get-RunOptions')
$rotationEnd = $rotationSource.IndexOf('# Exit code only when run as a script file', $rotationStart)
$rotationEntry = [scriptblock]::Create($rotationAst.ParamBlock.Extent.Text + "`n`$exitCodes = @{ DONE = 0; ALREADY_DONE = 0; FAILED = 1; BLOCKED = 2; OUT_OF_SCOPE = 3; ERROR = 4; NEEDS_REVIEW = 5; REPORT_ONLY = 6 }`n" + $rotationSource.Substring($rotationStart, $rotationEnd - $rotationStart) + "`n[pscustomobject]@{ EntryStatus = `$res.Status; Code = `$code }")
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('iis-rotation-tests-' + [guid]::NewGuid().ToString('N'))
$savedEnv = @{ windir = $env:windir; Force = $env:Force; KeyMode = $env:KeyMode; Apply = $env:Apply; RebootAfter = $env:RebootAfter; ResultUDF = $env:ResultUDF; Unattended = $env:Unattended; IIS2HealDeadlineUtc = $env:IIS2HealDeadlineUtc }
$script:passed = 0

function Assert-True($Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Assert-Equal($Actual, $Expected, [string]$Message) {
    if ($Actual -cne $Expected) { throw "$Message (expected '$Expected', got '$Actual')" }
}
function Assert-Throws([scriptblock]$Action, [string]$Pattern) {
    $message = $null
    try { & $Action | Out-Null } catch { $message = $_.Exception.Message }
    Assert-True ($message -like $Pattern) "Expected failure matching '$Pattern'; got '$message'"
}
function Write-FixtureXml([string]$Path, [string]$Content) {
    $null = New-Item -ItemType Directory -Path (Split-Path $Path -Parent) -Force
    [IO.File]::WriteAllText($Path, $Content)
}
function New-Fixture {
    $env:windir = Join-Path $tempRoot ([guid]::NewGuid().ToString('N'))
    $env:Force = ''; $env:KeyMode = ''; $env:Apply = ''
    $env:RebootAfter = ''; $env:ResultUDF = ''; $env:Unattended = ''; $env:IIS2HealDeadlineUtc = ''
    $script:Registry = @{}
    $script:Events = [Collections.Generic.List[string]]::new()
    $script:AclExit = 0; $script:StopExit = 0; $script:RegLoadExit = 0; $script:RegUnloadExit = 0
    $script:ReadFailure = $false; $script:DeleteFailure = $false; $script:PatchOk = $true
    $script:RotationSupported = $true; $script:BleedCovered = $true
    $script:Build = 14393; $script:Ubr = 9784; $script:RebootPending = $false
    $script:StepCalls = [Collections.Generic.List[string]]::new()
    $script:NeedsReboot = $false; $script:StepFailure = $false; $script:ShutdownCalled = $false
    $script:NoIIS = $false; $script:ServiceReadFailure = $false; $script:IISStopped = $false; $script:NeedsInstall = $false
    $script:ChildOptions = $null
    $script:ProfileDeletes = 0
    $script:Site = Join-Path $env:windir 'site/web.config'
    $script:Child = Join-Path $env:windir 'child/web.config'
    $script:Central = Join-Path $env:windir 'Microsoft.NET/Framework64/v4.0.30319/Config/machine.config'
    $script:AhcPath = Join-Path $env:windir 'System32/inetsrv/config/applicationHost.config'
    $script:Profile = Join-Path $env:windir 'profile'
    $script:KeyXml = '<machineKey validationKey="' + ('A' * 128) + '" decryptionKey="' + ('B' * 64) + '" decryption="AES" />'
    Write-FixtureXml $script:Site '<configuration><system.web/><appSettings><add key="test" value="one"/></appSettings></configuration>'
    Write-FixtureXml $script:Child '<configuration/>'
    foreach ($architecture in 'Framework', 'Framework64') {
        foreach ($version in 'v2.0.50727', 'v4.0.30319') {
            $configDir = if ($version -eq 'v2.0.50727') { 'CONFIG' } else { 'Config' }
            foreach ($file in 'machine.config', 'web.config') {
                Write-FixtureXml (Join-Path $env:windir "Microsoft.NET/$architecture/$version/$configDir/$file") '<configuration/>'
            }
        }
    }
    Write-FixtureXml $script:AhcPath @"
<configuration><system.applicationHost>
<applicationPools><add name="Pool"><processModel identityType="LocalSystem"/></add></applicationPools>
<sites><site name="Site"><application path="/" applicationPool="Pool"><virtualDirectory path="/" physicalPath="$(Split-Path $script:Site)"/></application>
<application path="/child" applicationPool="Pool"><virtualDirectory path="/" physicalPath="$(Split-Path $script:Child)"/></application></site></sites>
</system.applicationHost></configuration>
"@
    Write-FixtureXml (Join-Path $script:Profile 'NTUSER.DAT') 'test hive'
    $script:Hku = [pscustomobject]@{}
    $script:Hku | Add-Member ScriptMethod OpenSubKey { param($Name) return $null }
}
function Get-RegValue($Path, $Name) {
    if ($Name -eq 'InstallationType') { return 'Server' }
    if ($Name -eq 'CurrentBuildNumber') { return $script:Build }
    if ($Name -eq 'UBR') { return $script:Ubr }
    if ($Name -eq 'ProfileImagePath') { return $script:Profile }
    return $script:Registry[$Name]
}
function Get-PatchGate {
    [pscustomobject]@{ Supported = $script:RotationSupported; Covered = $script:BleedCovered; Ok = $script:PatchOk; Reboot = -not $script:PatchOk; Text = 'test patch gate' }
}
function Test-RegKey($Path) { return $script:RebootPending }
function Get-Service($Name, $ErrorAction) {
    if (-not $Name) {
        if ($script:ServiceReadFailure) { throw 'service inventory unavailable' }
        $Name = 'WAS', 'W3SVC'
    }
    foreach ($n in $Name) {
        if ($n -eq 'W3SVC' -and $script:NoIIS) { continue }
        if ($n -in 'W3SVC', 'WAS') { [pscustomobject]@{ Name = $n; Status = $(if ($script:IISStopped) { 'Stopped' } else { 'Running' }) } }
    }
}
function Start-Process($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru, $WindowStyle) {
    if ($FilePath -like '*icacls.exe') {
        $script:Events.Add('acl')
        return [pscustomobject]@{ ExitCode = $script:AclExit }
    }
    if ($FilePath -like '*iisreset.exe') {
        $script:Events.Add($ArgumentList)
        return [pscustomobject]@{ ExitCode = $(if ($ArgumentList -eq '/stop') { $script:StopExit } else { 0 }) }
    }
    if ($FilePath -like '*reg.exe') {
        if ($ArgumentList -like 'load *') {
            $script:Events.Add('load')
            return [pscustomobject]@{ ExitCode = $script:RegLoadExit }
        }
        $script:Events.Add('unload')
        return [pscustomobject]@{ ExitCode = $script:RegUnloadExit }
    }
    throw "Unexpected process: $FilePath"
}
function Start-Sleep { param($Seconds) }
function Invoke-AutoGenValue($Root, $SubKey, [switch]$Delete) {
    if ($Delete) { $script:ProfileDeletes++ }
    return 1
}
function Invoke-AutoGenKey($Sid, $SysDir, [switch]$Delete) {
    if ($Delete) {
        $script:Events.Add('delete')
        if ($script:DeleteFailure) { throw 'simulated registry failure' }
        return Invoke-ProfileAutoGenKey -Sid $Sid -SysDir $SysDir -Hku $script:Hku -Delete
    }
    if ($script:ReadFailure) { throw 'simulated registry read failure' }
    return 0
}
function Set-RotationPending {
    $script:Events.Add('pending')
    $script:Registry.RotationPending = 1
    $script:Registry.Remove('RotatedAt'); $script:Registry.Remove('InventoryHash')
}
function Set-RotationMarker($Fingerprint, $KeyMode) {
    $script:Events.Add('complete')
    $script:Registry.InventoryHash = $Fingerprint
    $script:Registry.RotatedAt = 'test rotation'
    $script:Registry.RotationPending = 0
}
function Current-Fingerprint {
    [xml]$ahc = Get-Content -LiteralPath $script:AhcPath -Raw
    Get-RotationFingerprint -Files @(Get-ConfigFile $ahc) -Ahc $ahc -Pools @(Get-AppPoolAccount $ahc)
}
function Run-Test([string]$Name, [scriptblock]$Body) {
    New-Fixture
    & $Body
    $script:passed++
    Write-Host "PASS $Name"
}
function Invoke-TestWrapper($KeyResult, [string]$BleedStatus = 'PATCHED', [switch]$Interactive, [string]$Answer = 'n') {
    function Invoke-Step($Name, $PsExe, $WorkDir, $Status) {
        $script:StepCalls.Add($Name)
        if ($Name -eq 'RotateKeys') { return $KeyResult }
        if ($Name -eq 'CheckBleed') { return [pscustomobject]@{ Status = $BleedStatus; Line = "RESULT: $BleedStatus" } }
        [pscustomobject]@{ Status = 'PATCHED'; Line = 'RESULT: PATCHED' }
    }
    function Read-Host($Prompt) { return $Answer }
    $haveLock = $true; $needReboot = $false; $ask = [bool]$Interactive
    $state = @{ NemesIIS = ''; IIS2Bleed = ''; Bypass = ''; Keys = '' }
    $final = ''; $detail = ''
    . $wrapperFlow
    [pscustomobject]@{ Status = $final; Detail = $detail }
}

function Invoke-DeploymentEntry([hashtable]$Options, [switch]$ViaExpression) {
    function Read-Host { throw 'An unattended deployment tried to prompt' }
    function shutdown.exe { $script:ShutdownCalled = $true; $script:LASTEXITCODE = 0 }
    function Invoke-Step($Name, $PsExe, $WorkDir, $Status) {
        if ($script:StepFailure) { throw 'simulated step failure' }
        $script:StepCalls.Add($Name)
        if ($Name -eq 'CheckNemesIIS' -and $script:NeedsInstall) { return [pscustomobject]@{ Status = 'NOT_PATCHED'; Line = 'RESULT: NOT_PATCHED' } }
        if ($Name -eq 'FixNemesIIS') {
            $script:NeedsInstall = $false; $script:NeedsReboot = $true
            return [pscustomobject]@{ Status = 'REBOOT_REQUIRED'; Line = 'RESULT: REBOOT_REQUIRED' }
        }
        if ($Name -eq 'RotateKeys') {
            $script:ChildOptions = @{ Apply = $env:Apply; Force = $env:Force; KeyMode = $env:KeyMode; RebootAfter = $env:RebootAfter; ResultUDF = $env:ResultUDF }
            if (Test-Truthy $env:Apply) { return [pscustomobject]@{ Status = 'DONE'; Line = 'RESULT: DONE' } }
            return [pscustomobject]@{ Status = 'REPORT_ONLY'; Line = 'RESULT: REPORT_ONLY | explicit keys in 0 file(s), passwords in 0 connection string(s), 1 app pool(s); not rotated' }
        }
        if ($Name -eq 'CheckNemesIIS' -and $script:NeedsReboot) { return [pscustomobject]@{ Status = 'PENDING_REBOOT'; Line = 'RESULT: PENDING_REBOOT' } }
        if ($Name -eq 'CheckBleed') { return [pscustomobject]@{ Status = 'OUT_OF_SCOPE'; Line = 'RESULT: OUT_OF_SCOPE' } }
        [pscustomobject]@{ Status = 'PATCHED'; Line = 'RESULT: PATCHED' }
    }
    $haveLock = $true; $lock = $null
    if ($ViaExpression) {
        # Isolate the console scope, but execute the real param block and main body through iex.
        return & { param($text) $text | Invoke-Expression } $wrapperEntry.ToString()
    }
    & $wrapperEntry @Options
}

try {
    Run-Test 'Invoke-Expression accepts optional validated parameters without enabling defaults' {
        foreach ($probe in $wrapperOptionsProbe, $rotationOptionsProbe) {
            $env:KeyMode = ''; $env:ResultUDF = ''
            $options = & { param($text) $text | Invoke-Expression } $probe.ToString()
            Assert-True ([string]::IsNullOrEmpty($options.KeyMode)) 'Unbound KeyMode must retain environment/default resolution'
            Assert-True ([string]::IsNullOrEmpty($options.ResultUDF)) 'IEX must not enable UDF 1 through its binding default'
            $env:KeyMode = 'Replace'; $env:ResultUDF = '12'
            $options = & { param($text) $text | Invoke-Expression } $probe.ToString()
            Assert-Equal $options.KeyMode 'Replace' 'IEX must retain environment KeyMode'
            Assert-Equal $options.ResultUDF '12' 'IEX must retain explicitly configured environment UDF'
        }
    }
    Run-Test 'Invoke-Expression can retry in a console left by the previous validation failure' {
        foreach ($probe in $wrapperOptionsProbe, $rotationOptionsProbe) {
            $results = & {
                param($text)
                $failed = $false
                try { Invoke-Expression '[CmdletBinding()]param([ValidateSet("Remove", "Replace")][string]$KeyMode)' }
                catch { $failed = $true }
                Assert-True $failed 'Reproduce the old empty KeyMode validation failure'
                $text | Invoke-Expression
                $text | Invoke-Expression
            } $probe.ToString()
            Assert-Equal $results.Count 2 'Both retry and repeated invocation must succeed'
            foreach ($options in $results) {
                Assert-True ([string]::IsNullOrEmpty($options.ResultUDF)) 'Retry must not enable a default UDF'
            }
        }
    }
    Run-Test 'wrapper and standalone rotation main flows run through Invoke-Expression' {
        $env:Apply = 'true'; $env:Unattended = 'true'; $env:KeyMode = 'Replace'
        $result = Invoke-DeploymentEntry @{} -ViaExpression
        Assert-Equal $result.Status 'COMPLETE' 'Wrapper IEX completion'
        Assert-True ([string]::IsNullOrEmpty($result.UdfSlot)) 'Wrapper IEX does not select a UDF'
        Assert-Equal $script:ChildOptions.KeyMode 'Replace' 'Wrapper IEX forwards the selected key mode'
        Write-FixtureXml $script:Site "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        $result = & { param($text) $text | Invoke-Expression } $rotationEntry.ToString() | Where-Object { $_.PSObject.Properties['EntryStatus'] }
        Assert-Equal $result.EntryStatus 'DONE' 'Standalone IEX rotation'
        Assert-Equal $result.Code 0 'Standalone IEX exit status'
        Assert-True ((Read-Xml $script:Site).configuration.'system.web'.machineKey.validationKey -match '^[0-9A-F]{128}$') 'Standalone IEX honors Replace'
    }
    Run-Test 'standalone rotation accepts unattended arguments and restores environment options' {
        function Read-Host { throw 'Standalone unattended rotation tried to prompt' }
        $env:Apply = 'false'; $env:KeyMode = 'Remove'; $env:Force = 'false'
        Write-FixtureXml $script:Site "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        $result = & $rotationEntry -Apply -KeyMode Replace -Force -Unattended | Where-Object { $_.PSObject.Properties['EntryStatus'] }
        Assert-Equal $result.EntryStatus 'DONE' 'Standalone argument-driven rotation'
        Assert-Equal $result.Code 0 'Standalone successful exit code'
        Assert-True ((Read-Xml $script:Site).configuration.'system.web'.machineKey.validationKey -match '^[0-9A-F]{128}$') 'Replace argument must be applied'
        Assert-Equal $env:Apply 'false' 'Caller Apply preserved'
        Assert-Equal $env:KeyMode 'Remove' 'Caller KeyMode restored'
        Assert-Equal $env:Force 'false' 'Caller Force restored'
        $result = & $rotationEntry -Apply:$false -Force -Unattended | Where-Object { $_.PSObject.Properties['EntryStatus'] }
        Assert-Equal $result.EntryStatus 'REPORT_ONLY' 'Explicit report-only rotation'
        Assert-Equal $result.Code 6 'Report-only exit code'
    }
    Run-Test 'command parameters bind and override Datto variables in both scripts' {
        $env:Apply = 'true'; $env:Force = 'true'; $env:KeyMode = 'Remove'; $env:ResultUDF = '1'
        foreach ($probe in $wrapperOptionsProbe, $rotationOptionsProbe) {
            $options = & $probe -Apply:$false -Force:$false -KeyMode Replace -ResultUDF 12 -Unattended
            Assert-Equal $options.Apply 'false' 'Explicit false must override true environment variable'
            Assert-Equal $options.Force 'false' 'Force override'
            Assert-Equal $options.KeyMode 'Replace' 'Key mode argument'
            Assert-Equal $options.ResultUDF '12' 'UDF argument'
            Assert-Equal $options.Unattended 'true' 'Unattended argument'
            $options = & $probe
            Assert-Equal $options.Apply 'true' 'Existing Datto Apply fallback'
            Assert-Equal $options.KeyMode 'Remove' 'Existing Datto KeyMode fallback'
            Assert-Throws { & $probe -KeyMode invalid } '*ValidateSet*'
            Assert-Throws { & $probe -ResultUDF 31 } '*greater than the maximum allowed range*'
        }
        Assert-Equal (& $wrapperOptionsProbe -RebootAfter).RebootAfter 'true' 'Reboot switch'
    }
    Run-Test 'unattended deployment forwards key options and restores the caller environment' {
        $env:Apply = 'false'; $env:KeyMode = 'Remove'; $env:Force = 'false'; $env:RebootAfter = 'false'; $env:ResultUDF = '3'
        $result = Invoke-DeploymentEntry @{ Apply = $true; KeyMode = 'Replace'; Force = $true; ResultUDF = 12; Unattended = $true }
        Assert-Equal $result.Status 'COMPLETE' 'Unattended deployment status'
        Assert-Equal $result.UdfSlot '12' 'Wrapper UDF parameter'
        Assert-Equal $script:ChildOptions.Apply 'true' 'Apply must reach the rotation child'
        Assert-Equal $script:ChildOptions.KeyMode 'Replace' 'KeyMode must reach the rotation child'
        Assert-Equal $script:ChildOptions.Force 'true' 'Force must reach the rotation child'
        Assert-True ([string]::IsNullOrEmpty($script:ChildOptions.RebootAfter)) 'Child must not schedule restarts'
        Assert-True ([string]::IsNullOrEmpty($script:ChildOptions.ResultUDF)) 'Child must not overwrite the wrapper UDF'
        Assert-Equal $env:Apply 'false' 'Caller Apply must be restored'
        Assert-Equal $env:KeyMode 'Remove' 'Caller KeyMode must be restored'
        Assert-Equal $env:Force 'false' 'Caller Force must be restored'
        Assert-Equal $env:RebootAfter 'false' 'Caller RebootAfter must be restored'
        Assert-Equal $env:ResultUDF '3' 'Caller UDF must be restored'
    }
    Run-Test 'unattended report-only deployment never prompts or silently rotates' {
        $result = Invoke-DeploymentEntry @{ Unattended = $true }
        Assert-Equal $result.Status 'KEYS_TO_REVIEW' 'No Apply means no rotation'
        Assert-True (-not (Test-Truthy $script:ChildOptions.Apply)) 'Apply must remain disabled'
        Assert-True (-not $script:ShutdownCalled) 'No implicit reboot'
    }
    Run-Test 'unattended reboot arguments schedule or defer without prompting' {
        $script:NeedsReboot = $true
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; RebootAfter = $true; Unattended = $true }).Status 'RESTART_SCHEDULED' 'Requested reboot'
        Assert-True $script:ShutdownCalled 'Shutdown must be scheduled'
        Assert-True ($null -eq $script:ChildOptions) 'Rotation must wait until after reboot'
        $script:ShutdownCalled = $false
        $env:RebootAfter = 'true'
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; RebootAfter = $false; Unattended = $true }).Status 'WAITING_FOR_REBOOT' 'Explicitly disabled reboot'
        Assert-True (-not $script:ShutdownCalled) 'Explicit false must suppress inherited reboot permission'
        Assert-Equal $env:RebootAfter 'true' 'Inherited value restored after run'
    }
    Run-Test 'failed deployment restores argument overrides' {
        $env:Apply = 'false'; $env:KeyMode = 'Remove'; $script:StepFailure = $true
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; KeyMode = 'Replace'; Unattended = $true }).Status 'ERROR' 'Step failure status'
        Assert-Equal $env:Apply 'false' 'Apply restored after failure'
        Assert-Equal $env:KeyMode 'Remove' 'KeyMode restored after failure'
    }
    Run-Test 'deployment deadline prevents a reboot too close to expiry' {
        $script:NeedsReboot = $true
        $env:IIS2HealDeadlineUtc = [DateTime]::UtcNow.AddMinutes(9).ToString('o')
        $result = Invoke-DeploymentEntry @{ Apply = $true; RebootAfter = $true; Unattended = $true }
        Assert-Equal $result.Status 'WAITING_FOR_REBOOT' 'Late reboot must be withheld'
        Assert-True (-not $script:ShutdownCalled) 'No restart that would outlast the deployment window'
        $env:IIS2HealDeadlineUtc = [DateTime]::UtcNow.AddMinutes(20).ToString('o')
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; RebootAfter = $true; Unattended = $true }).Status 'RESTART_SCHEDULED' 'Reboot within the window'
        Assert-True $script:ShutdownCalled 'Timely reboot permitted'
    }
    Run-Test 'Server 2016 is supported for rotation without a Force override' {
        $gate = & $actualPatchGate
        Assert-True $gate.Supported 'Server 2016 must support rotation'
        Assert-True (-not $gate.Covered) 'Server 2016 must remain outside the IIS2Bleed patch gate'
        Assert-True $gate.Ok 'Patched, rebooted Server 2016 gate'
        $script:BleedCovered = $false
        Assert-Equal (Invoke-Rotation -Apply).Status 'DONE' 'Server 2016 automatic-key rotation'
    }
    Run-Test 'Server 2016 and forced unsupported builds still require pending reboots' {
        $script:RebootPending = $true
        $gate = & $actualPatchGate
        Assert-True (-not $gate.Ok -and $gate.Reboot) 'Server 2016 reboot gate'
        $script:BleedCovered = $false; $script:PatchOk = $false
        Assert-Equal (Invoke-Rotation -Apply).Status 'BLOCKED' 'Server 2016 pending reboot'
        $script:RotationSupported = $false; $env:Force = 'true'
        Assert-Equal (Invoke-Rotation -Apply).Status 'BLOCKED' 'Force must not bypass a pending reboot'
        Assert-Equal $script:Events.Count 0 'No changes before reboot'
    }
    Run-Test 'already-patched Server 2016 reaches the rotation step' {
        $keyResult = [pscustomobject]@{ Status = 'DONE'; Line = 'RESULT: DONE' }
        Assert-Equal (Invoke-TestWrapper $keyResult -BleedStatus 'OUT_OF_SCOPE').Status 'COMPLETE' 'Patched Server 2016 result'
        Assert-Equal ($script:StepCalls -join ',') 'CheckNemesIIS,CheckBleed,CheckBypass,RotateKeys' 'Checks must lead to rotation without reinstalling patches'
    }
    Run-Test 'non-IIS servers still install updates and reboot before reporting complete without keys' {
        $script:NoIIS = $true; $script:NeedsInstall = $true
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; RebootAfter = $true; Unattended = $true }).Status 'RESTART_SCHEDULED' 'Non-IIS host must still patch and reboot'
        Assert-True ($script:StepCalls -contains 'FixNemesIIS') 'Update installation must not be skipped'
        Assert-True $script:ShutdownCalled 'Required reboot must still be scheduled'
        Assert-True ($script:StepCalls -notcontains 'RotateKeys') 'No rotation before reboot'
        $script:NeedsReboot = $false; $script:StepCalls.Clear()
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; RebootAfter = $true; Unattended = $true }).Status 'COMPLETE_NO_IIS' 'Verified non-IIS completion'
        Assert-Equal ($script:StepCalls -join ',') 'CheckNemesIIS,CheckBleed,CheckBypass' 'All patch checks still run without rotating'
    }
    Run-Test 'stopped IIS still needs rotation and service inventory errors cannot claim success' {
        $script:IISStopped = $true
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; Unattended = $true }).Status 'COMPLETE' 'Stopped IIS still rotates'
        Assert-True ($script:StepCalls -contains 'RotateKeys') 'Stopped does not mean absent'
        $script:ServiceReadFailure = $true
        Assert-Equal (Invoke-DeploymentEntry @{ Apply = $true; Unattended = $true }).Status 'ERROR' 'Unreadable service inventory cannot report no IIS'
    }
    Run-Test 'report-only automatic keys and declined rotation cannot report COMPLETE' {
        $keyResult = [pscustomobject]@{ Status = 'REPORT_ONLY'; Line = 'RESULT: REPORT_ONLY | explicit keys in 0 file(s), passwords in 0 connection string(s), 1 app pool(s); not rotated' }
        Assert-Equal (Invoke-TestWrapper $keyResult -BleedStatus 'OUT_OF_SCOPE').Status 'KEYS_TO_REVIEW' 'Automatic keys still need rotation'
        Assert-Equal (Invoke-TestWrapper $keyResult -BleedStatus 'OUT_OF_SCOPE' -Interactive -Answer 'n').Status 'KEYS_TO_REVIEW' 'Declined rotation'
        Assert-Equal (Invoke-TestWrapper ([pscustomobject]@{ Status = 'OUT_OF_SCOPE'; Line = 'RESULT: OUT_OF_SCOPE | manual rotation required' })).Status 'NEEDS_REVIEW' 'Skipped rotation'
    }
    Run-Test 'discovers all framework configs and registered child applications' {
        $files = @(Get-ConfigFile (Read-Xml $script:AhcPath))
        Assert-Equal $files.Count 10 'Inventory count'
        Assert-True ($files -contains $script:Central) 'Central machine.config missing'
        Assert-True ($files -contains $script:Child) 'Child application missing'
    }
    Run-Test 'rotates inherited machine.config keys and records the resulting inventory' {
        Write-FixtureXml $script:Central "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        $result = Invoke-Rotation -Apply
        Assert-Equal $result.Status 'DONE' 'Rotation status'
        Assert-Equal (Read-Xml $script:Central).configuration.'system.web'.machineKey.validationKey 'AutoGenerate,IsolateApps' 'Central key rotation'
        Assert-Equal $script:Registry.InventoryHash (Current-Fingerprint) 'Stored fingerprint'
        Assert-Equal $script:Registry.RotationPending 0 'Completion clears pending state'
        Assert-Equal ($script:Events -join ',') 'acl,pending,/stop,delete,load,unload,/start,complete' 'Rotation ordering'
        $backups = @(Get-ChildItem -LiteralPath $result.Backup -File)
        Assert-Equal $backups.Count 1 'Backup count'
        Assert-True ((Get-Content -LiteralPath $backups[0].FullName -Raw).Contains('A' * 128)) 'Rollback copy missing original key'
        $report = Show-Result $result (Get-ResultLine $result) | Out-String
        Assert-True (-not $report.Contains('A' * 128)) 'Report exposed original key'
        Assert-Equal (Invoke-Rotation).Status 'ALREADY_DONE' 'Unchanged rerun'
    }
    Run-Test 'replace mode preserves shared keys across files' {
        $env:KeyMode = 'Replace'
        foreach ($f in $script:Site, $script:Central) { Write-FixtureXml $f "<configuration><system.web>$script:KeyXml</system.web></configuration>" }
        Assert-Equal (Invoke-Rotation -Apply).Status 'DONE' 'Replacement status'
        $siteKey = (Read-Xml $script:Site).configuration.'system.web'.machineKey
        $centralKey = (Read-Xml $script:Central).configuration.'system.web'.machineKey
        Assert-Equal $siteKey.validationKey $centralKey.validationKey 'Shared validation key'
        Assert-Equal $siteKey.decryptionKey $centralKey.decryptionKey 'Shared decryption key'
        Assert-True ($siteKey.validationKey -match '^[0-9A-F]{128}$' -and $siteKey.validationKey -ne ('A' * 128)) 'Validation key was not replaced'
        Assert-True ($siteKey.decryptionKey -match '^[0-9A-F]{64}$' -and $siteKey.decryptionKey -ne ('B' * 64)) 'AES key was not replaced'
    }
    foreach ($case in @(
        @{ Name = 'unreadable'; Xml = '<configuration><broken>' },
        @{ Name = 'encrypted'; Xml = '<configuration><system.web><machineKey configProtectionProvider="test"><EncryptedData/></machineKey></system.web></configuration>' },
        @{ Name = 'external'; Xml = '<configuration><system.web><machineKey configSource="keys.config"/></system.web></configuration>' }
    )) {
        Run-Test "$($case.Name) configuration prevents false success even with Force" {
            $script:Registry.RotatedAt = 'previous rotation'
            $script:Registry.InventoryHash = Current-Fingerprint
            $env:Force = 'true'
            Write-FixtureXml $script:Site $case.Xml
            $result = Invoke-Rotation -Apply
            Assert-Equal $result.Status 'NEEDS_REVIEW' 'Unresolved configuration status'
            Assert-Equal $script:Events.Count 0 'Unresolved inventory must not mutate anything'
            Assert-Equal (Invoke-TestWrapper ([pscustomobject]@{ Status = $result.Status; Line = (Get-ResultLine $result) })).Status 'NEEDS_REVIEW' 'Wrapper status'
        }
    }
    Run-Test 'unresolved account and registry read errors require review' {
        $script:ReadFailure = $true
        Assert-Equal (Invoke-Rotation -Apply).Status 'NEEDS_REVIEW' 'Registry read error'
        $script:ReadFailure = $false
        $ahc = Read-Xml $script:AhcPath
        $pm = $ahc.SelectSingleNode('//processModel')
        $pm.SetAttribute('identityType', 'SpecificUser'); $pm.SetAttribute('userName', 'IIS2heal-Nonexistent-Test-Account')
        $ahc.Save($script:AhcPath)
        Assert-Equal (Invoke-Rotation -Apply).Status 'NEEDS_REVIEW' 'Unresolved identity'
        Assert-Equal $script:Events.Count 0 'No changes for unresolved pools'
    }
    Run-Test 'legacy completion marker requires a new inventory' {
        $script:Registry.RotatedAt = 'old script'
        $result = Invoke-Rotation
        Assert-Equal $result.Status 'REPORT_ONLY' 'Legacy marker status'
        Assert-True ($result.Detail -match 'rotation required: yes') 'Legacy marker must request rotation'
        Assert-Equal (Invoke-TestWrapper ([pscustomobject]@{ Status = $result.Status; Line = (Get-ResultLine $result) })).Status 'KEYS_TO_REVIEW' 'Wrapper must not report complete for a stale marker with zero explicit keys'
    }
    Run-Test 'changed keys invalidate completion but unrelated app settings do not' {
        $script:Registry.RotatedAt = 'previous rotation'
        $script:Registry.InventoryHash = Current-Fingerprint
        $doc = Read-Xml $script:Site
        $doc.configuration.appSettings.add.SetAttribute('value', 'two'); $doc.Save($script:Site)
        Assert-Equal (Invoke-Rotation).Status 'ALREADY_DONE' 'Unrelated setting'
        Write-FixtureXml $script:Site "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        Assert-Equal (Invoke-Rotation).Status 'REPORT_ONLY' 'New explicit key'
        Assert-Equal (Invoke-Rotation -Apply).Status 'DONE' 'Changed keys rotate without Force'
    }
    Run-Test 'new app pools and child configuration files invalidate completion' {
        $script:Registry.RotatedAt = 'previous rotation'
        $script:Registry.InventoryHash = Current-Fingerprint
        $ahc = Read-Xml $script:AhcPath
        $pool = $ahc.SelectSingleNode('//applicationPools/add').CloneNode($true)
        $pool.SetAttribute('name', 'SecondPool'); $null = $ahc.SelectSingleNode('//applicationPools').AppendChild($pool)
        $ahc.Save($script:AhcPath)
        Assert-Equal (Invoke-Rotation).Status 'REPORT_ONLY' 'New app pool'
        $script:Registry.InventoryHash = Current-Fingerprint
        Write-FixtureXml $script:Child "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        Assert-Equal (Invoke-Rotation).Status 'REPORT_ONLY' 'Child key'
    }
    Run-Test 'a matching marker cannot bypass the patch gate' {
        $script:Registry.RotatedAt = 'previous rotation'; $script:Registry.InventoryHash = Current-Fingerprint
        $script:PatchOk = $false
        Assert-Equal (Invoke-Rotation).Status 'BLOCKED' 'Pending reboot gate'
    }
    Run-Test 'backup ACL failure prevents copies, key changes and IIS restart' {
        Write-FixtureXml $script:Site "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        $script:AclExit = 5
        $result = Invoke-Rotation -Apply
        Assert-Equal $result.Status 'FAILED' 'ACL failure status'
        Assert-True ($result.Detail -match 'icacls exit 5') 'ACL failure detail'
        Assert-Equal (Read-Xml $script:Site).configuration.'system.web'.machineKey.validationKey ('A' * 128) 'Original key must remain'
        Assert-Equal ($script:Events -join ',') 'acl' 'ACL failure must abort before mutations'
        Assert-Equal @(Get-ChildItem (Join-Path $env:windir 'Temp/IISKeyRotate') -Recurse -File).Count 0 'No secret backups before ACL success'
    }
    Run-Test 'failed hive loading fails rotation, restores IIS and remains pending' {
        Write-FixtureXml $script:Site "<configuration><system.web>$script:KeyXml</system.web></configuration>"
        $script:Registry.RotatedAt = 'previous rotation'; $script:Registry.InventoryHash = Current-Fingerprint
        $env:Force = 'true'; $script:RegLoadExit = 5
        $result = Invoke-Rotation -Apply
        Assert-Equal $result.Status 'FAILED' 'Hive load failure status'
        Assert-True ($result.Pools[0].Cleared -match 'Could not load profile hive') 'Failed hive detail'
        Assert-True ($script:Events -contains '/start') 'IIS must restart after failure'
        Assert-True (-not ($script:Events -contains 'complete')) 'Failure must not write completion'
        Assert-Equal $script:ProfileDeletes 0 'Failed hive must not be marked cleared'
        Assert-Equal $script:Registry.RotationPending 1 'Failed run remains pending'
        $env:Force = ''
        $retry = Invoke-Rotation
        Assert-True ($retry.Detail -match 'rotation required: yes') 'Retry must request rotation even without explicit keys'
        Assert-Equal (Invoke-TestWrapper ([pscustomobject]@{ Status = $retry.Status; Line = (Get-ResultLine $retry) })).Status 'KEYS_TO_REVIEW' 'Failed run cannot become COMPLETE'
        $script:RegLoadExit = 0
        Assert-Equal (Invoke-Rotation -Apply).Status 'DONE' 'Recovery rotation'
    }
    Run-Test 'missing profile hives and failed unloads cannot report success' {
        Remove-Item (Join-Path $script:Profile 'NTUSER.DAT')
        Assert-Throws { Invoke-ProfileAutoGenKey -Sid 'S-1-5-18' -SysDir 'test' -Hku $script:Hku -Delete } '*missing or inaccessible*'
        Write-FixtureXml (Join-Path $script:Profile 'NTUSER.DAT') 'test hive'
        $script:RegUnloadExit = 1
        Assert-Throws { Invoke-ProfileAutoGenKey -Sid 'S-1-5-18' -SysDir 'test' -Hku $script:Hku -Delete } '*Could not unload*'
        Assert-Equal @($script:Events | Where-Object { $_ -eq 'unload' }).Count 3 'Unload retries'
    }
    Run-Test 'IIS restarts after a partial stop failure and completion remains unset' {
        $script:StopExit = 1
        Assert-Equal (Invoke-Rotation -Apply).Status 'FAILED' 'Stop failure status'
        Assert-True ($script:Events -contains '/start') 'IIS recovery after stop failure'
        Assert-True (-not ($script:Events -contains 'complete')) 'No completion marker after stop failure'
    }
    Run-Test 'wrapper preserves complete results for successful and unchanged rotations' {
        foreach ($status in 'DONE', 'ALREADY_DONE') {
            Assert-Equal (Invoke-TestWrapper ([pscustomobject]@{ Status = $status; Line = "RESULT: $status" })).Status 'COMPLETE' 'Successful wrapper status'
        }
    }
    Write-Host "$script:passed tests passed. Windows operations were simulated."
} finally {
    foreach ($name in $savedEnv.Keys) { [Environment]::SetEnvironmentVariable($name, $savedEnv[$name], 'Process') }
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
}
