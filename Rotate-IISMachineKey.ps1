<#
.SYNOPSIS
    Rotates ASP.NET machine keys on an IIS server after patching, including Server 2016.

.DESCRIPTION
    IIS2Bleed can leak web.config, including the machineKey, and patching doesn't invalidate a key that already
    leaked.

    Asks before changing anything. Run in a console (irm ... | iex, ScreenConnect backstage), it shows what it
    found and asks "Rotate ... now? [y/N]". As a Datto component (no one to answer) it only reports, unless the
    component variable Apply = true. Apply = false never asks and never changes anything.

    Who needs it: IIS2Bleed's published attack reads web.config, so the servers at risk are the ones that faced
    the internet before they were patched AND have a machineKey (or passwords) written into web.config. A server
    where attacker code actually ran (e.g. NemesIIS) needs everything rotated, auto-generated keys included,
    because code running as the app pool can read its own keys.

    When it rotates:
      1. Refuses while a reboot is pending or, on affected builds, the IIS2Bleed fix is not in effect.
         Server 2016 does not need an IIS2Bleed fix or Force override. Use the wrapper to verify all applicable
         updates first: a key rotated while a vulnerability is open can be exposed again.
      2. Backs up each config file it changes to %windir%\Temp\IISKeyRotate\<date-time>-<unique-id>
         after restricting access to Administrators and SYSTEM. Stops if permissions cannot be set.
         The backups hold old keys and other configuration secrets, for rollback.
      3. Keys written into web.config (site, application and framework-wide files) or machine.config:
           KeyMode = Remove (default)  sets validationKey and decryptionKey to AutoGenerate,IsolateApps, so the
                                       server makes its own keys and none are stored in web.config
           KeyMode = Replace           writes new random keys. Files that shared a key get the same new key.
                                       Use this if an app needs a fixed key. Web farms need the SAME key on every
                                       server, which this script can't do: set those by hand.
      4. Stops IIS, deletes the auto-generated keys of every application pool account (HKLM AutoGenKeys and the
         account's own profile, .NET 2.0 and 4.x, 32- and 64-bit), starts IIS. ASP.NET makes new keys on the
         next request. IIS is down for a few seconds.
      5. Records the rotation and an inventory digest in HKLM\SOFTWARE\Axon\IISKeyRotate. A later run skips
         only when configuration and app pools still match. A failed/interrupted rotation remains pending.

    Unreadable, encrypted or external machineKey configuration, or unresolved app pool accounts/registry
    reads, return NEEDS_REVIEW before changing anything. Resolve these manually; Force does not bypass them.

    Never prints key values. Lists connection strings that contain a password but doesn't change them: change
    each password on the database side and in web.config together.

    Side effects: everyone signed in to these sites is signed out (cookies and ViewState signed with the old key
    stop validating). Data an app encrypted with the machine key may become unreadable: check with the vendor
    first. Refuses to run on SharePoint servers, which have their own rotation procedure.

    Result         Exit  Meaning
    DONE           0     keys rotated on this run
    ALREADY_DONE   0     rotated on an earlier run; configuration and app pools still match (Force rotates again)
    FAILED         1     rotation started but a step failed; IIS is started again either way
    BLOCKED        2     IIS2Bleed fix not in effect yet, or a reboot is pending
    OUT_OF_SCOPE   3     not Windows Server, IIS not installed, SharePoint, or an unsupported Windows build
                         (Force = true permits other builds after you review their patch status)
    ERROR          4     could not run
    NEEDS_REVIEW   5     key inventory incomplete; no changes made, resolve the reported items and rerun
    REPORT_ONLY    6     shows what would change; set Apply = true to rotate

    Saved-script arguments (explicit arguments override matching environment variables):
      .\Rotate-IISMachineKey.ps1 -Unattended -Apply -KeyMode Remove
      -Unattended disables prompts; it does not itself enable rotation.

    Options (also supported as Datto component variables or $env:Name = 'value'):
      Apply     = true|false      true: rotate without asking. false: report only. Not set: ask in a console,
                                  report only as a Datto component
      KeyMode   = Remove|Replace  what to do with keys written into configuration files (default: Remove)
      Force     = true            rotate again after an earlier rotation, or allow an unsupported Windows build
      ResultUDF = 1..30           also write the result line to that Datto RMM UDF

.NOTES
    Version 1.5, 2026-12-11. 1.5: fixes validated parameter defaults when launched through irm | iex.
    1.4: adds named arguments and Unattended mode; supports rotation on Server 2016
    without Force; pending reboots always block it.
    1.3: includes machine.config; rejects incomplete inventories, hive failures and
    backup ACL failures; validates completion against the current inventory and retains pending attempts.
    1.2: always starts IIS again after the rotation, even when iisreset /stop fails
    partway (1.1 left IIS stopped), and checks that every IIS service that was running is running again.
    1.1: asks before rotating when run in a console; the report counts keys and
    passwords found in web.config. Pairs with Verify-/Remediate-CVE-2026-145705.ps1 1.0.
    Windows PowerShell 5.1 or later, run as administrator or SYSTEM. 32-bit hosts are handled.
#>

[CmdletBinding()]
param(
    [switch]$Apply,
    [ValidateSet('Remove', 'Replace')][string]$KeyMode = 'Remove',
    [switch]$Force,
    [ValidateRange(1, 30)][int]$ResultUDF = 1,
    [switch]$Unattended
)

# Valid defaults are required by Invoke-Expression when it adds validation attributes to variables.
# Get-RunOptions reads only explicitly bound arguments or environment variables; these defaults do not enable a UDF.

function Get-RegValue {
    param([string]$Path, [string]$Name)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $null }
    try { $key.GetValue($Name) } finally { $key.Close() }
}

function Test-RegKey {
    param([string]$Path)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key  = $base.OpenSubKey($Path)
    if ($null -eq $key) { return $false }
    $key.Close()
    $true
}

function Test-KBListed {
    param([string]$KB)
    [bool](Get-CimInstance -ClassName Win32_QuickFixEngineering -Filter "HotFixID='$KB'" -ErrorAction SilentlyContinue)
}

function Test-Truthy { param($Value) [string]$Value -match '^(1|true|yes)$' }

function Get-RunOptions {
    # Explicit parameters, including -Apply:$false, override matching Datto environment variables.
    param([System.Collections.IDictionary]$Parameters, [string[]]$Names)
    $options = @{}
    foreach ($name in $Names) {
        if ($Parameters.ContainsKey($name)) {
            $value = $Parameters[$name]
            if ($value -is [System.Management.Automation.SwitchParameter]) { $value = ([bool]$value).ToString().ToLowerInvariant() }
            $options[$name] = [string]$value
        } else {
            $options[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        }
    }
    $options
}

function Get-PatchGate {
    # Is the IIS2Bleed fix in effect? Same fixed builds as Verify-CVE-2026-145705.ps1.
    $cv    = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int](Get-RegValue $cv 'CurrentBuildNumber')
    $ubr   = [int](Get-RegValue $cv 'UBR')
    $fix   = @{
        17763 = @{ UBR = 9623 }
        20348 = @{ UBR = 6016 }
        26100 = @{ UBR = 34029; Hotpatch = 'KB5134633' }
    }
    $reboot = (Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
              (Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if (-not $fix.ContainsKey($build)) {
        # Server 2016 still has ASP.NET keys to rotate even though IIS2Bleed does not apply.
        return [pscustomobject]@{ Supported = ($build -eq 14393); Covered = $false; Ok = -not $reboot; Reboot = $reboot; Text = "build $build.$ubr" }
    }
    $f       = $fix[$build]
    $patched = ($ubr -ge $f.UBR) -or ([bool]$f.Hotpatch -and (Test-KBListed $f.Hotpatch))
    [pscustomobject]@{
        Supported = $true
        Covered = $true
        Ok      = $patched -and -not $reboot
        Reboot  = $reboot
        Text    = "build $build.$ubr (fix $build.$($f.UBR))"
    }
}

function Read-Xml {
    param([string]$Path)
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($Path)
    , $doc   # the comma stops PowerShell unrolling the document into its child nodes
}

function Get-ConfigFile {
    # Application roots and the framework configuration hierarchy. machineKey is application-scoped;
    # registered child applications are included without recursively editing unrelated subdirectories.
    param([xml]$Ahc)
    $files = New-Object System.Collections.Generic.List[string]
    foreach ($vd in $Ahc.SelectNodes('//sites/site/application/virtualDirectory')) {
        $pp = $vd.GetAttribute('physicalPath')
        if (-not $pp) { continue }
        $wc = Join-Path ([Environment]::ExpandEnvironmentVariables($pp)) 'web.config'
        if (-not $files.Contains($wc)) { $files.Add($wc) }
    }
    $fw = "$env:windir\Microsoft.NET"
    foreach ($dir in "$fw\Framework64\v4.0.30319\Config", "$fw\Framework\v4.0.30319\Config",
                     "$fw\Framework64\v2.0.50727\CONFIG", "$fw\Framework\v2.0.50727\CONFIG") {
        foreach ($name in 'machine.config', 'web.config') {
            $f = Join-Path $dir $name
            if (-not $files.Contains($f)) { $files.Add($f) }
        }
    }
    $files | Where-Object { Test-Path -LiteralPath $_ -ErrorAction Stop }
}

function Get-KeyInventory {
    # One row per finding. Never reads out key or password values.
    param([string[]]$Files)
    foreach ($f in $Files) {
        try { $doc = Read-Xml $f }
        catch { [pscustomobject]@{ File = $f; Kind = 'unreadable'; Detail = 'could not read or parse; check by hand' }; continue }

        foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
            $v = $mk.GetAttribute('validationKey')
            $d = $mk.GetAttribute('decryptionKey')
            if ($mk.GetAttribute('configSource')) {
                [pscustomobject]@{ File = $f; Kind = 'external'; Detail = 'external machineKey section (configSource); rotate by hand' }
            } elseif ($mk.GetAttribute('configProtectionProvider')) {
                [pscustomobject]@{ File = $f; Kind = 'encrypted'; Detail = 'encrypted machineKey section; rotate by hand' }
            } elseif (($v -and $v -notlike 'AutoGenerate*') -or ($d -and $d -notlike 'AutoGenerate*')) {
                [pscustomobject]@{ File = $f; Kind = 'explicit'; Detail = 'machineKey written into the file' }
            }
        }
        foreach ($cs in $doc.SelectNodes("//*[local-name()='connectionStrings']")) {
            if ($cs.GetAttribute('configProtectionProvider') -or $cs.GetAttribute('configSource')) {
                [pscustomobject]@{ File = $f; Kind = 'password'; Detail = 'encrypted or external connectionStrings section; check for passwords by hand' }
                continue
            }
            foreach ($add in $cs.SelectNodes("*[local-name()='add']")) {
                if ($add.GetAttribute('connectionString') -match '(?i)(^|;)\s*(password|pwd)\s*=') {
                    [pscustomobject]@{ File = $f; Kind = 'password'; Detail = "connection string '$($add.GetAttribute('name'))' contains a password" }
                }
            }
        }
    }
}

function Get-RotationFingerprint {
    # Only the digest is persisted. Key values stay in memory and never enter the report or registry marker.
    param([string[]]$Files, [xml]$Ahc, [object[]]$Pools)
    $inventory = [ordered]@{
        Version = 1
        Files = @(
            foreach ($f in ($Files | Sort-Object -Unique)) {
                $doc = Read-Xml $f
                [ordered]@{
                    Path = [IO.Path]::GetFullPath($f).ToLowerInvariant()
                    Keys = @(
                        foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
                            $location = $mk.SelectSingleNode('ancestor::location')
                            [ordered]@{ Location = $(if ($location) { $location.GetAttribute('path') } else { '' }); Section = $mk.OuterXml }
                        }
                    )
                }
            }
        )
        Pools = @($Pools | Sort-Object Pool | Select-Object Pool, Identity, Sid)
        # Include mappings and profile settings, so a new application or identity cannot reuse an old marker.
        Applications = @($Ahc.SelectNodes('//sites/site') | ForEach-Object { $_.OuterXml })
        PoolSettings = @($Ahc.SelectNodes('//applicationPools') | ForEach-Object { $_.OuterXml })
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($inventory | ConvertTo-Json -Depth 12 -Compress))
        -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
    } finally { $sha.Dispose() }
}

function Set-RotationPending {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.CreateSubKey('SOFTWARE\Axon\IISKeyRotate')
        try {
            $key.SetValue('RotationPending', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
            $key.DeleteValue('RotatedAt', $false)
            $key.DeleteValue('InventoryHash', $false)
        } finally { $key.Close() }
    } finally { $base.Close() }
}

function Set-RotationMarker {
    param([string]$Fingerprint, [string]$KeyMode)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.CreateSubKey('SOFTWARE\Axon\IISKeyRotate')
        try {
            $key.SetValue('InventoryHash', $Fingerprint, [Microsoft.Win32.RegistryValueKind]::String)
            $key.SetValue('KeyMode', $KeyMode, [Microsoft.Win32.RegistryValueKind]::String)
            $key.SetValue('RotatedAt', (Get-Date -Format 'yyyy-MM-dd HH:mm'), [Microsoft.Win32.RegistryValueKind]::String)
            $key.SetValue('RotationPending', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
        } finally { $key.Close() }
    } finally { $base.Close() }
}

function New-SecureBackupDirectory {
    param([string]$SysDir)
    $path = Join-Path $env:windir ('Temp\IISKeyRotate\' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $path -ErrorAction Stop
    $p = Start-Process -FilePath "$SysDir\icacls.exe" -ArgumentList "`"$path`" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F" -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { throw "Could not restrict backup permissions (icacls exit $($p.ExitCode)); no configuration files copied or changed" }
    $path
}

function Get-AppPoolAccount {
    # Application pools and the SID of the account each one runs as
    param([xml]$Ahc)
    $defType = 'ApplicationPoolIdentity'
    $defUser = $null
    $def = $Ahc.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel')
    if ($def) {
        if ($def.GetAttribute('identityType')) { $defType = $def.GetAttribute('identityType') }
        $defUser = $def.GetAttribute('userName')
    }
    foreach ($p in $Ahc.SelectNodes('//applicationPools/add')) {
        $name = $p.GetAttribute('name')
        $pm   = $p.SelectSingleNode('processModel')
        $type = $defType
        $user = $defUser
        if ($pm -and $pm.GetAttribute('identityType')) { $type = $pm.GetAttribute('identityType') }
        if ($pm -and $pm.GetAttribute('userName'))     { $user = $pm.GetAttribute('userName') }
        $sid = $null
        try {
            switch ($type) {
                'LocalSystem'    { $sid = 'S-1-5-18' }
                'LocalService'   { $sid = 'S-1-5-19' }
                'NetworkService' { $sid = 'S-1-5-20' }
                'SpecificUser'   { $acct = $user }
                default          { $acct = "IIS APPPOOL\$name" }
            }
            if (-not $sid) {
                $sid = (New-Object System.Security.Principal.NTAccount $acct).Translate([System.Security.Principal.SecurityIdentifier]).Value
            }
        } catch { $sid = $null }
        [pscustomobject]@{ Pool = $name; Identity = $type; Sid = $sid; KeysFound = 0; Cleared = '' }
    }
}

function Invoke-AutoGenValue {
    # Counts, or with -Delete removes, the AutoGenKey* values under one registry key
    param([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [switch]$Delete)
    $k = $Root.OpenSubKey($SubKey, [bool]$Delete)
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        if ($Delete) { foreach ($v in $names) { $k.DeleteValue($v) } }
        $names.Count
    } finally { $k.Close() }
}

function Invoke-AutoGenKey {
    # Counts, or with -Delete removes, the auto-generated machine keys stored for one account SID.
    # With -Delete, an unloaded profile hive is loaded from disk so its stored key isn't reused later.
    param([string]$Sid, [string]$SysDir, [switch]$Delete)
    $n = 0
    $versions = '4.0.30319.0', '2.0.50727.0'
    foreach ($view in 'Registry64', 'Registry32') {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            foreach ($ver in $versions) { $n += Invoke-AutoGenValue $hklm "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid" -Delete:$Delete }
        } finally { $hklm.Close() }
    }

    $hku = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
    try { $n += Invoke-ProfileAutoGenKey -Sid $Sid -SysDir $SysDir -Hku $hku -Delete:$Delete }
    finally { $hku.Close() }
    $n
}

function Invoke-ProfileAutoGenKey {
    param([string]$Sid, [string]$SysDir, $Hku, [switch]$Delete)
    $n = 0
    $versions = '4.0.30319.0', '2.0.50727.0'
    $root   = $null
    $loaded = $null
    $probe  = $hku.OpenSubKey($Sid)
    if ($probe) {
        $probe.Close()
        $root = $Sid
    } elseif ($Delete) {
        $prof = Get-RegValue "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
        if ($prof) {
            $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($prof)) 'NTUSER.DAT'
            if (Test-Path -LiteralPath $hive -ErrorAction Stop) {
                $tmp = 'IISKeyRotate_' + [guid]::NewGuid().ToString('N')
                $p = Start-Process -FilePath "$SysDir\reg.exe" -ArgumentList "load `"HKU\$tmp`" `"$hive`"" -Wait -PassThru -WindowStyle Hidden
                if ($p.ExitCode -ne 0) { throw "Could not load profile hive for $Sid (reg.exe exit $($p.ExitCode)); auto-generated keys may remain" }
                $root = $tmp; $loaded = $tmp
            } else {
                throw "Profile hive for $Sid is missing or inaccessible; could not verify its auto-generated keys"
            }
        }
    }

    if ($root) {
        try {
            foreach ($ver in $versions) {
                foreach ($sw in 'Software', 'Software\WOW6432Node') {
                    $n += Invoke-AutoGenValue $hku "$root\$sw\Microsoft\ASP.NET\$ver" -Delete:$Delete
                }
            }
        } finally {
            if ($loaded) {
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                foreach ($i in 1..3) {
                    $p = Start-Process -FilePath "$SysDir\reg.exe" -ArgumentList "unload `"HKU\$loaded`"" -Wait -PassThru -WindowStyle Hidden
                    if ($p.ExitCode -eq 0) { break }
                    Start-Sleep -Seconds 2
                }
                if ($p.ExitCode -ne 0) { throw "Could not unload profile hive HKU\$loaded (reg.exe exit $($p.ExitCode)); manual cleanup required" }
            }
        }
    }
    $n
}

function New-HexKey {
    param([int]$Bytes)
    $b   = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    -join ($b | ForEach-Object { $_.ToString('X2') })
}

function Invoke-Rotation {
    param([switch]$Apply)
    $ErrorActionPreference = 'Stop'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $sysDir = "$env:windir\Sysnative" }
    else                                                                              { $sysDir = "$env:windir\System32" }

    $force   = Test-Truthy $env:Force
    $keyMode = if ($env:KeyMode -match '^\s*replace\s*$') { 'Replace' } else { 'Remove' }

    $r = [pscustomobject]@{ Status = ''; Detail = ''; Gate = ''; KeyMode = $keyMode; Items = @(); Pools = @(); Backup = $null }

    if ((Get-RegValue 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'InstallationType') -notlike 'Server*') {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'not Windows Server'; return $r
    }
    if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS is not installed; nothing to rotate'; return $r
    }
    if (Get-Service -Name SPTimerV4 -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = "SharePoint server: use SharePoint's own machine key rotation"; return $r
    }

    $gate   = Get-PatchGate
    $r.Gate = $gate.Text
    if (-not $gate.Supported -and -not $force) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'Windows version outside the supported rotation builds; review patch status before using Force = true'; return $r
    }

    [xml]$ahc = Get-Content -LiteralPath "$sysDir\inetsrv\config\applicationHost.config" -Raw
    $files    = @(Get-ConfigFile $ahc)
    $r.Items  = @(Get-KeyInventory -Files $files)
    $r.Pools  = @(Get-AppPoolAccount $ahc)
    foreach ($p in $r.Pools) {
        if (-not $p.Sid) { $p.KeysFound = 'account not found'; continue }
        try   { $p.KeysFound = Invoke-AutoGenKey -Sid $p.Sid -SysDir $sysDir }
        catch { $p.KeysFound = 'could not read' }
    }

    $explicitFiles = @($r.Items | Where-Object { $_.Kind -eq 'explicit' } | Select-Object -ExpandProperty File -Unique)
    $unresolved = @($r.Items | Where-Object { $_.Kind -in 'unreadable', 'encrypted', 'external' })
    $unresolvedPools = @($r.Pools | Where-Object { -not $_.Sid -or $_.KeysFound -eq 'could not read' })
    if ($unresolved.Count -or $unresolvedPools.Count) {
        $r.Status = 'NEEDS_REVIEW'
        $r.Detail = "cannot verify all keys: $($unresolved.Count) unresolved configuration item(s), $($unresolvedPools.Count) unresolved app pool(s); no rotation performed; resolve the reported items and rerun"
        return $r
    }
    $fingerprint   = Get-RotationFingerprint -Files $files -Ahc $ahc -Pools $r.Pools
    $marker        = Get-RegValue 'SOFTWARE\Axon\IISKeyRotate' 'RotatedAt'
    $savedHash     = Get-RegValue 'SOFTWARE\Axon\IISKeyRotate' 'InventoryHash'
    $staleMarker   = $marker -and ($savedHash -ne $fingerprint)
    $pending       = Test-Truthy (Get-RegValue 'SOFTWARE\Axon\IISKeyRotate' 'RotationPending')

    if ($gate.Reboot -or ($gate.Covered -and -not $gate.Ok)) {
        $r.Status = 'BLOCKED'
        $r.Detail = $(if ($gate.Reboot) { 'a reboot is pending; reboot, check, then rotate' } else { 'IIS2Bleed fix not installed yet; patch and reboot first' })
        return $r
    }
    if ($marker -and -not $staleMarker -and -not $pending -and -not $force) {
        $r.Status = 'ALREADY_DONE'; $r.Detail = "keys rotated $marker; configuration and app pools match; Force = true rotates again"; return $r
    }
    if (-not $Apply) {
        # The wrapper reads these counts and the rotation-required flag when deciding whether review is due.
        $passCount = @($r.Items | Where-Object { $_.Kind -eq 'password' }).Count
        $r.Status  = 'REPORT_ONLY'
        $r.Detail  = 'explicit keys in {0} file(s), passwords in {1} connection string(s), {2} app pool(s); not rotated' -f $explicitFiles.Count, $passCount, $r.Pools.Count
        if ($pending) { $r.Detail += '; rotation required: yes (a previous rotation did not complete)' }
        elseif ($staleMarker) { $r.Detail += '; rotation required: yes (previous rotation does not cover the current inventory, or predates inventory tracking)' }
        return $r
    }

    # ---- rotate ----
    $newKeys = @{}   # old key pair -> new pair, so files that shared a key keep sharing one
    $stopTried = $false
    $problem   = $null
    # IIS services running now: after the rotation each of these must be running again,
    # even if iisreset /stop failed halfway (it can stop some services and then report an error)
    $iisServices = @(Get-Service -Name 'WAS', 'W3SVC', 'AppHostSvc', 'IISADMIN', 'FTPSVC', 'W3LOGSVC', 'WMSVC' -ErrorAction SilentlyContinue |
                     Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
    try {
        $r.Backup = New-SecureBackupDirectory -SysDir $sysDir
        # Invalidate previous success before any key changes, including forced attempts that may fail.
        Set-RotationPending
        foreach ($f in $explicitFiles) {
            Copy-Item -LiteralPath $f -Destination (Join-Path $r.Backup ($f -replace '[:\\/]', '_')) -Force
            $doc = Read-Xml $f
            foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
                if ($mk.GetAttribute('configProtectionProvider')) { continue }
                $v = $mk.GetAttribute('validationKey')
                $d = $mk.GetAttribute('decryptionKey')
                $vSet = $v -and $v -notlike 'AutoGenerate*'
                $dSet = $d -and $d -notlike 'AutoGenerate*'
                if (-not ($vSet -or $dSet)) { continue }
                if ($keyMode -eq 'Remove') {
                    if ($vSet) { $mk.SetAttribute('validationKey', 'AutoGenerate,IsolateApps') }
                    if ($dSet) { $mk.SetAttribute('decryptionKey', 'AutoGenerate,IsolateApps') }
                } else {
                    $tag = "$v|$d"
                    if (-not $newKeys.ContainsKey($tag)) {
                        $dBytes = switch -Regex ($mk.GetAttribute('decryption')) { '^\s*3DES\s*$' { 24 } '^\s*DES\s*$' { 8 } default { 32 } }
                        $newKeys[$tag] = @{ V = New-HexKey 64; D = New-HexKey $dBytes }
                    }
                    if ($vSet) { $mk.SetAttribute('validationKey', $newKeys[$tag].V) }
                    if ($dSet) { $mk.SetAttribute('decryptionKey', $newKeys[$tag].D) }
                }
            }
            $doc.Save($f)
            foreach ($i in $r.Items) { if ($i.File -eq $f -and $i.Kind -eq 'explicit') { $i.Detail = "machineKey written into the file: $(if ($keyMode -eq 'Remove') { 'now auto-generated' } else { 'replaced' })" } }
        }
        $rotatedHash = Get-RotationFingerprint -Files $files -Ahc $ahc -Pools $r.Pools

        $stopTried = $true
        $p = Start-Process -FilePath "$sysDir\iisreset.exe" -ArgumentList '/stop' -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "iisreset /stop failed (exit $($p.ExitCode)); auto-generated keys not cleared, run this again" }

        foreach ($pool in $r.Pools) {
            if (-not $pool.Sid) { $pool.Cleared = 'account not found'; $problem = 'one or more app pool accounts could not be resolved'; continue }
            try   { $null = Invoke-AutoGenKey -Sid $pool.Sid -SysDir $sysDir -Delete; $pool.Cleared = 'yes' }
            catch { $pool.Cleared = "FAILED: $($_.Exception.Message)"; $problem = 'could not clear every auto-generated key' }
        }
    } catch {
        $problem = $_.Exception.Message
    } finally {
        # Always start IIS again once a stop was attempted, whether or not the stop reported success
        if ($stopTried) {
            $p = Start-Process -FilePath "$sysDir\iisreset.exe" -ArgumentList '/start' -Wait -PassThru -WindowStyle Hidden
            $startExit = $p.ExitCode
            $down = @()
            foreach ($name in $iisServices) {
                $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
                if (-not $svc -or $svc.Status -eq 'Running') { continue }
                try {
                    Start-Service -Name $name -ErrorAction Stop
                    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
                } catch {
                    $down += $name
                }
            }
            if ($down.Count) {
                $msg = "IIS did not start again ($($down -join ', ') not running; iisreset /start exit $startExit); start it by hand"
                $problem = $(if ($problem) { "$problem; $msg" } else { $msg })
            } elseif ($problem) {
                $problem += '; IIS was started again'
            }
        }
    }

    if ($problem) {
        $r.Status = 'FAILED'; $r.Detail = $problem
    } else {
        Set-RotationMarker -Fingerprint $rotatedHash -KeyMode $keyMode
        $r.Status = 'DONE'
        $r.Detail = '{0} config file(s) changed ({1}), auto-generated keys cleared for {2} app pool(s); users must sign in again' -f $explicitFiles.Count, $keyMode, $r.Pools.Count
    }
    $r
}

# ---------------- main ----------------
function Test-Interactive {
    # True only where someone can answer: not a Datto component (SYSTEM service) and not a -NonInteractive run
    if ($unattendedRun) { return $false }
    if (-not [Environment]::UserInteractive) { return $false }
    if ($Host.Name -notin 'ConsoleHost', 'Windows PowerShell ISE Host') { return $false }
    foreach ($a in [Environment]::GetCommandLineArgs()) { if ($a -match '^-noni') { return $false } }
    $true
}

function Get-ResultLine {
    param($Res)
    'RESULT: {0} | Host: {1} | {2} | key mode {3} | {4}' -f $Res.Status, $env:COMPUTERNAME, $(if ($Res.Gate) { $Res.Gate } else { 'n/a' }), $Res.KeyMode, $Res.Detail
}

function Show-Result {
    param($Res, [string]$Line)
    Write-Output $Line
    if (-not $Res) { return }
    $keyItems  = @($Res.Items | Where-Object { $_.Kind -ne 'password' })
    $passItems = @($Res.Items | Where-Object { $_.Kind -eq 'password' })
    if ($keyItems.Count) {
        Write-Output 'Config files with machine keys:'
        $keyItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    } elseif ($Res.Status -ne 'OUT_OF_SCOPE') {
        Write-Output 'Config files: no explicit machineKey found in the inspected application and framework configuration files.'
    }
    if ($Res.Pools.Count) {
        Write-Output 'Application pools (auto-generated keys):'
        $Res.Pools | Format-Table Pool, Identity, @{ n = 'Keys found'; e = { $_.KeysFound } }, @{ n = 'Cleared'; e = { $_.Cleared } } -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($passItems.Count) {
        Write-Output 'Connection strings with passwords (not changed; change each password on the database side and in web.config together):'
        $passItems | Format-Table File, Detail -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($Res.Backup) { Write-Output "Backups of changed files (old keys, Administrators and SYSTEM only): $($Res.Backup)" }
}

$exitCodes = @{ DONE = 0; ALREADY_DONE = 0; FAILED = 1; BLOCKED = 2; OUT_OF_SCOPE = 3; ERROR = 4; NEEDS_REVIEW = 5; REPORT_ONLY = 6 }

$runOptions = Get-RunOptions -Parameters $PSBoundParameters -Names @('Apply', 'KeyMode', 'Force', 'ResultUDF', 'Unattended')
$unattendedRun = Test-Truthy $runOptions.Unattended
$udfSlot = $runOptions.ResultUDF
$savedKeyEnv = @{ KeyMode = $env:KeyMode; Force = $env:Force }
try {
    foreach ($name in 'KeyMode', 'Force') {
        [Environment]::SetEnvironmentVariable($name, $runOptions[$name], 'Process')
    }
    # Apply = true rotates, Apply = false only reports. Not set: ask in an interactive console, report only elsewhere.
    $ask = [string]::IsNullOrWhiteSpace($runOptions.Apply) -and (Test-Interactive)
    $applyKeys = Test-Truthy $runOptions.Apply

    try   { $res = Invoke-Rotation -Apply:$applyKeys; $line = Get-ResultLine $res }
    catch { $res = $null; $line = "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)" }
    Show-Result $res $line

    if ($ask -and $res -and $res.Status -eq 'REPORT_ONLY') {
        Write-Output ''
        $answer = Read-Host "Rotate the machine keys on $env:COMPUTERNAME now? IIS restarts for a few seconds and everyone signed in to these sites is signed out [y/N]"
        if ($answer -match '^\s*(y|yes)\s*$') {
            try   { $res = Invoke-Rotation -Apply; $line = Get-ResultLine $res }
            catch { $res = $null; $line = "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)" }
            Write-Output ''
            Show-Result $res $line
        } else {
            Write-Output 'Not rotated.'
        }
    }

    $code = if ($res) { $exitCodes[$res.Status] } else { 4 }

    if ($udfSlot -match '^([1-9]|[12][0-9]|30)$') {
        try {
            $udf = ($line -replace '^RESULT: ', '') + (' | {0:yyyy-MM-dd HH:mm}' -f (Get-Date))
            if ($udf.Length -gt 255) { $udf = $udf.Substring(0, 255) }
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
            $key  = $base.CreateSubKey('SOFTWARE\CentraStage')
            $key.SetValue("Custom$($udfSlot)", $udf, [Microsoft.Win32.RegistryValueKind]::String)
            $key.Close()
            Write-Output "Datto RMM UDF $($udfSlot): $udf"
        } catch {
            Write-Output "Could not write UDF $($udfSlot): $($_.Exception.Message)"
        }
    }

} finally {
    foreach ($name in $savedKeyEnv.Keys) {
        [Environment]::SetEnvironmentVariable($name, $savedKeyEnv[$name], 'Process')
    }
}

# Exit code only when run as a script file, so pasting into a console doesn't close it
if ($PSCommandPath) { exit $code }
