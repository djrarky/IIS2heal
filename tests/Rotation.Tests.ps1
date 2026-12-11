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
$wrapperAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'Secure-IISServer.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
$wrapperLoop = $wrapperAst.Find({ param($node) $node -is [Management.Automation.Language.DoWhileStatementAst] }, $false)
$wrapperFlow = [scriptblock]::Create($wrapperLoop.Extent.Text)
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('iis-rotation-tests-' + [guid]::NewGuid().ToString('N'))
$savedEnv = @{ windir = $env:windir; Force = $env:Force; KeyMode = $env:KeyMode }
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
    $env:Force = ''; $env:KeyMode = ''
    $script:Registry = @{}
    $script:Events = [Collections.Generic.List[string]]::new()
    $script:AclExit = 0; $script:StopExit = 0; $script:RegLoadExit = 0; $script:RegUnloadExit = 0
    $script:ReadFailure = $false; $script:DeleteFailure = $false; $script:PatchOk = $true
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
    if ($Name -eq 'ProfileImagePath') { return $script:Profile }
    return $script:Registry[$Name]
}
function Get-PatchGate {
    [pscustomobject]@{ Covered = $true; Ok = $script:PatchOk; Reboot = -not $script:PatchOk; Text = 'test patch gate' }
}
function Get-Service($Name, $ErrorAction) {
    foreach ($n in $Name) {
        if ($n -in 'W3SVC', 'WAS') { [pscustomobject]@{ Name = $n; Status = 'Running' } }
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
function Invoke-TestWrapper($KeyResult) {
    function Invoke-Step($Name, $PsExe, $WorkDir, $Status) {
        if ($Name -eq 'RotateKeys') { return $KeyResult }
        [pscustomobject]@{ Status = 'PATCHED'; Line = 'RESULT: PATCHED' }
    }
    $haveLock = $true; $needReboot = $false; $ask = $false
    $state = @{ NemesIIS = ''; IIS2Bleed = ''; Bypass = ''; Keys = '' }
    $final = ''; $detail = ''
    . $wrapperFlow
    [pscustomobject]@{ Status = $final; Detail = $detail }
}

try {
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
