# IIS2heal

PowerShell scripts that check and fix the three December 2026 IIS vulnerabilities on Windows Server, then rotate ASP.NET machine keys when you confirm or set `Apply=true`. The deployment launcher automatically continues after reboot and saves a result for RMM reporting. For a manual run, rerun the wrapper after each restart until it reports `COMPLETE` (patch checks and key rotation) or `COMPLETE_NO_IIS` (patch checks passed; IIS is not installed).

| Name | CVE | What it is | What fixes it |
|---|---|---|---|
| NemesIIS | [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) | ASP.NET / .NET Framework remote code execution through IIS (CVSS 9.8). Exploited in the wild. | December 8, 2026 .NET Framework update (on Server 2016, the December OS cumulative update) |
| IIS2Bleed | [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) | HTTP.sys out-of-bounds read over HTTP/2 and HTTP/3 range requests. Can leak `web.config`, including its `machineKey`. | December 8, 2026 Windows cumulative update (or the December 10 update below). The .NET update does **not** fix it. |
| IIS access bypass | [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) | IIS path-equivalence flaw (CVSS 8.1). Lets an unauthenticated attacker get past access rules in apps that use ASP.NET Forms authentication with `<authorization>` rules in `web.config`. Exploited in the wild; on the CISA KEV list. Affects Server 2016 too. | December 10, 2026 out-of-band Windows cumulative update. It includes the December 8 update, so it fixes IIS2Bleed as well. |

## Quick start

Open PowerShell **as administrator** on the server and run:

```powershell
irm https://raw.githubusercontent.com/djrarky/IIS2heal/refs/heads/main/Secure-IISServer.ps1 | iex
```

It asks two questions, so you don't need to set any variables:

1. **At the start:** whether to restart the server automatically if an update needs it. Users who are signed in get a 5-minute warning. Answer, then walk away while it installs.
2. **At the end:** once all fixes are in effect, it shows what it found in application and framework configuration files and recommends whether to rotate the machine keys. Then it asks `[y/N]` before changing anything. An unresolved key inventory returns `NEEDS_REVIEW` instead.

Each step prints a timestamped status line, and its output shows as it runs. Installing a cumulative update can take 30 to 60 minutes.

If you installed the updates manually, the wrapper verifies them and proceeds to key rotation. Server 2016 is included even though IIS2Bleed does not apply to it. No explicit `machineKey` in configuration does not mean there are no keys: rotation also clears the app pool accounts' auto-generated ASP.NET keys.

Servers without IIS still receive all applicable Windows/.NET updates and required reboots. After verification, they report `COMPLETE_NO_IIS` with key rotation marked not applicable. A stopped IIS service still counts as installed and requires the normal rotation step.

To rotate without the confirmation prompt once the patch checks pass:

```powershell
$env:Apply = 'true'
irm https://raw.githubusercontent.com/djrarky/IIS2heal/refs/heads/main/Secure-IISServer.ps1 | iex
```

A pending reboot still blocks rotation. `Force=true` is only needed to repeat a completed rotation or permit an unsupported Windows build; it is not needed for Server 2016. Rotation briefly restarts IIS and invalidates existing sign-ins.

### Command-line arguments

Save the script to pass arguments and capture its exit code. Run from an elevated PowerShell console, or as SYSTEM from your deployment tool:

```powershell
Invoke-WebRequest 'https://raw.githubusercontent.com/djrarky/IIS2heal/refs/heads/main/Secure-IISServer.ps1' -OutFile '.\Secure-IISServer.ps1' -UseBasicParsing
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Secure-IISServer.ps1 -Unattended -Apply -RebootAfter
```

This command runs the wrapper once. For automatic continuation after reboot, use the deployment launcher described below.

| Argument | Effect |
|---|---|
| `-Apply` | Rotate machine keys once patch and reboot checks pass. |
| `-RebootAfter` | Schedule a required restart with a five-minute warning (wrapper only). |
| `-KeyMode Remove` / `-KeyMode Replace` | Choose how explicit keys are rotated; default `Remove`. |
| `-Force` | Repeat a completed rotation; not needed for normal retries or Server 2016. |
| `-Unattended` | Disable all prompts. This alone does not enable rotation or reboot. |
| `-ResultUDF 12` | Write the wrapper/rotator summary to Datto UDF 12 (valid range 1-30). |

`Rotate-IISMachineKey.ps1` accepts the same arguments except `-RebootAfter`. Explicit arguments override matching environment variables; omitted arguments retain the existing Datto variable behavior. In a PowerShell invocation, `& .\Secure-IISServer.ps1 -Apply:$false -Unattended` explicitly disables rotation even if `$env:Apply` is true. Do not pass that switch-false syntax through Windows PowerShell 5.1's `powershell.exe -File` interface.

## Automatic deployment and N-sight RMM reporting

Use [`Deploy-IIS2Heal.ps1`](Deploy-IIS2Heal.ps1) for N-sight, including the `am.remote.management` dashboard. It starts the long-running work in Task Scheduler and exits promptly, avoiding N-sight's [documented one-hour script timeout](https://documentation.n-able.com/remote-management/userguide/Content/faqs3.htm).

Upload it as a **native PowerShell script**, run as SYSTEM or administrator, and create two tasks using the same script:

| Task | Arguments | Purpose |
|---|---|---|
| IIS2heal deployment | `-Deploy -Apply -RebootAfter` | Run once in the maintenance window. Install missing fixes, reboot as needed, verify the patches, then rotate the keys. |
| IIS2heal status | `-StatusOnly` | Run after maintenance and repeat while work is pending. Collect the saved outcome for your fleet report. It makes no changes. |

A recurring Script Check with `-StatusOnly` can also collect the result. If you want the **Automated Tasks Report**, configure the status collector as an Automated Task. Set a short task timeout such as 180 seconds; neither the launcher nor collector waits for patch installation.

For deployment from a saved local file:

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Deploy-IIS2Heal.ps1 -Deploy -Apply -RebootAfter
# Later, after the worker has run/rebooted (safe to repeat):
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\Deploy-IIS2Heal.ps1 -StatusOnly
```

The launcher saves its options under `%ProgramData%\IIS2heal`, restricts that directory to Administrators and SYSTEM, and registers `IIS2heal-Resume` **before** starting the work. The task starts immediately and again two minutes after each boot. It checks the patches again and only rotates keys after pending reboots have cleared. No interactive login is required. Omit `-RebootAfter` to wait for a manual restart and resume afterwards. `-KeyMode Replace` and `-Force` are optional deployment arguments; they are not needed for a routine run.

The startup task is removed after completion or a terminal failure, including missing/corrupt saved state. A leftover task checks the saved terminal result and exits without patching or rotating again. Task Scheduler ignores overlapping starts, and a machine-wide lock also prevents concurrent deployment workers. Pending reboot states cannot schedule another restart in the same boot.

The deployment has a **three-hour total deadline from its initial start**, including time spent rebooting. A resumed worker gets only the remaining time. At expiry, the supervisor stops the wrapper and its script children, attempts to restore IIS services that were previously running, and records `EXPIRED`. It does not roll back updates or guarantee cancellation of servicing already handed to Windows. A required restart is not scheduled when fewer than ten minutes remain, leaving time for the warning and startup checks.

Automatic restarts are limited to **three**, and worker attempts to **four** (including interrupted attempts). The startup trigger expires at the same three-hour deadline, with deletion configured for one hour after expiry, so a broken worker cannot leave a permanent startup task. Exceeding these limits requires review instead of continuing indefinitely. Failures require inspection and a new `-Deploy` invocation. Repeating `-Deploy` while work is active preserves the current deployment and its original options. After `COMPLETE`, use `-StatusOnly` to collect it; a new `-Deploy` starts another deployment. Normal retries do not force another key rotation when the completed inventory still matches.

### Success, failure and pending results

The deployment launcher/collector use N-sight-specific exit codes. **`COMPLETE` and `COMPLETE_NO_IIS` return 0 (Pass)**. All incomplete/failure outcomes return a code above 1000 (Fail), preserving text output as [N-able recommends](https://documentation.n-able.com/remote-management/userguide/Content/script_guide_return.htm). N-sight has no third pending exit-code state: read the `RESULT:` text to distinguish work in progress from a failure.

| Result | Exit | Meaning |
|---|---|---|
| `COMPLETE` | 0 | All applicable fixes verified and machine keys rotated, or a previous rotation still matches. |
| `COMPLETE_NO_IIS` | 0 | All applicable fixes verified; IIS is not installed, so key rotation does not apply. |
| `QUEUED` / `RUNNING` | 1009 / 1008 | Worker queued or executing; collect again later. |
| `RESTART_SCHEDULED` / `WAITING_FOR_REBOOT` | 1010 / 1002 | Verification and key rotation are not yet complete. Resume task remains installed. |
| `FAILED` / `ERROR` | 1001 / 1004 | Inspect the saved log; resolve the error and redeploy. |
| `OUT_OF_SCOPE` / `NEEDS_REVIEW` / `KEYS_TO_REVIEW` | 1003 / 1005 / 1006 | Inspect the result; no successful rotation is being claimed. |
| `ALREADY_RUNNING` | 1007 | Another deployment operation is active. |
| `NOT_STARTED` / `INTERRUPTED` / `EXPIRED` | 1011 / 1012 / 1013 | No deployment, a stopped/missing worker, or the three-hour total deadline was reached. |

The original launch task remains `QUEUED` in its historical result; a local startup task cannot update that RMM execution. **Report on the separate status task** to see the final outcome. In **All Devices > Reports > Automated Tasks Report**, filter by the IIS2heal status task, client/site and date, include **Status, Output and Date**, and export CSV. See [N-able's report instructions](https://documentation.n-able.com/remote-management/userguide/Content/automated_task_report.htm). For recurring collections, use each device's latest status result; earlier pending/failure rows remain historical records.

Output includes the deployment ID and UTC update time. `%ProgramData%\IIS2heal\Result.json` holds the current deployment state, `Run-<deployment-id>.log` the combined wrapper output, and `Current.log` / `Current-errors.log` the most recent worker's standard output/errors (including partial output if interrupted). The collector reports a saved deployment result, not a fresh application health check. A host that is offline cannot supply a new RMM result; do not count missing or old collector executions as successful deployments. `COMPLETE` does not certify application-level health or database-password rotation.

If you wrap the script in an Automation Manager policy, its PowerShell exit code does not automatically reach N-sight. Add an If/Else with a **Fail Policy** module for non-zero codes, or use the native PowerShell script directly. Datto `ResultUDF` is not used by the N-sight launcher.

## The scripts

The wrapper downloads the other scripts from [`djrarky/IIS2heal`](https://github.com/djrarky/IIS2heal) on the `main` branch each time it runs. Each one also works on its own.

| Script | What it does | Changes the server? |
|---|---|---|
| [`Deploy-IIS2Heal.ps1`](Deploy-IIS2Heal.ps1) | RMM launcher, reboot continuation and read-only result collection | With `-Deploy`; status collection does not change the server |
| [`Secure-IISServer.ps1`](Secure-IISServer.ps1) | Wrapper: runs the steps below in order | Through the scripts below |
| [`Verify-CVE-2026-142748.ps1`](Verify-CVE-2026-142748.ps1) | NemesIIS check: compares .NET Framework file versions on disk with the fixed builds | No |
| [`Remediate-CVE-2026-142748.ps1`](Remediate-CVE-2026-142748.ps1) | NemesIIS fix: downloads the right .NET MSUs from the Microsoft Update Catalog, checks their SHA-1 and installs them | Yes |
| [`Verify-CVE-2026-145705.ps1`](Verify-CVE-2026-145705.ps1) | IIS2Bleed check: compares the OS build with the fixed build. Also reports whether IIS is installed, the HTTP/2 and HTTP/3 settings, and any explicit `machineKey` (values are never printed). | No |
| [`Remediate-CVE-2026-145705.ps1`](Remediate-CVE-2026-145705.ps1) | IIS2Bleed fix: downloads the December cumulative update from the Microsoft Update Catalog, checks its SHA-1 and installs it | Yes |
| [`Verify-CVE-2026-105519.ps1`](Verify-CVE-2026-105519.ps1) | CVE-2026-105519 check: compares the OS build with the fixed build. Also lists the `web.config` files that turn on Forms authentication or set access rules (paths only). | No |
| [`Remediate-CVE-2026-105519.ps1`](Remediate-CVE-2026-105519.ps1) | CVE-2026-105519 fix: downloads the December 10 out-of-band cumulative update from the Microsoft Update Catalog, checks its SHA-1 and installs it (on Server 2016, the December servicing stack first if it's missing) | Yes |
| [`Rotate-IISMachineKey.ps1`](Rotate-IISMachineKey.ps1) | Reports machine keys and connection-string passwords. Rotates the keys only after you confirm. | Only if you confirm |

To run one script on its own, swap in its file name:

```powershell
irm https://raw.githubusercontent.com/djrarky/IIS2heal/refs/heads/main/Verify-CVE-2026-145705.ps1 | iex
```

### Fixed builds

| Windows Server | NemesIIS (.NET) | IIS2Bleed (OS build) | CVE-2026-105519 (OS build) |
|---|---|---|---|
| 2016 | KB5134786 (OS cumulative update, 14393.9782) + KB5137295 (.NET 4.8) | Not affected | 14393.9784, KB5143581 |
| 2019 | KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2) | 17763.9623, KB5134640 | 17763.9625, KB5143582 |
| 2022 | KB5137284 (.NET 4.8.1) or KB5137287 (.NET 4.8) | 20348.6016, KB5133464 | 20348.6019, KB5143584 |
| 2025 | KB5137282 (.NET 4.8.1) | 26100.34029, KB5134635 (hotpatch: KB5134633) | 26100.34034, KB5143580 (hotpatch: KB5143588) |
| 23H2 | Not covered (no December update) | Not affected | No update (out of support) |

A later cumulative update also passes, because it carries the fix. Because Windows cumulative updates include every earlier fix, a server that passes the CVE-2026-105519 check also has the earlier IIS and HTTP.sys fixes, such as CVE-2026-119961 (IIS, November 2026) and CVE-2026-47291 (HTTP.sys, June 2026).

## Wrapper results

The wrapper ends with one line, for example `RESULT: COMPLETE | Host: WEB01 | NemesIIS: PATCHED | IIS2Bleed: PATCHED | CVE-2026-105519: PATCHED | keys: DONE | ...`. These are its existing exit codes; the deployment launcher above uses its own N-sight mapping, where a scheduled reboot is not a pass.

| Result | Exit code | Next step |
|---|---|---|
| `COMPLETE` | 0 | All applicable fixes are in effect. Keys were rotated now (`DONE`), or a previous completed rotation still matches the current inventory (`ALREADY_DONE`). |
| `COMPLETE_NO_IIS` | 0 | All applicable fixes are in effect; IIS is not installed and key rotation does not apply. |
| `RESTART_SCHEDULED` | 0 | An update is installed and the restart is scheduled (`RebootAfter` was `true`). Run it again after the restart. |
| `FAILED` | 1 | An install or the rotation failed. Read the step output above the result. |
| `WAITING_FOR_REBOOT` | 2 | An update is installed and needs a restart that nobody scheduled. Restart, then run it again. |
| `OUT_OF_SCOPE` | 3 | Not Windows Server 2016-2025. |
| `ERROR` | 4 | A script couldn't be downloaded or run. |
| `NEEDS_REVIEW` | 5 | A check needs a person, for example an update listed as installed while the files are still old, or key configuration that could not be inspected. |
| `KEYS_TO_REVIEW` | 6 | All applicable fixes are in effect, but rotation has not been applied, was declined, or an earlier rotation is incomplete or outdated. Rerun with `Apply=true`, including when only auto-generated keys are present. |
| `ALREADY_RUNNING` | 7 | Another run is still going on the same server, so this one did nothing. Check that run's result. |

Only one run at a time works on a server: a second one stops straight away with `ALREADY_RUNNING`, because two runs would share the download folder and break each other.

## Running from Datto RMM

The quickest way is to import the ready-made component: download [`datto/IIS2Heal.cpt`](datto/IIS2Heal.cpt), then in Datto RMM go to **Automation > Components > Import**. It's a PowerShell component with the wrapper pasted in, a 120-minute timeout, the variables below and their descriptions. Check the variables before you run it.

To build it yourself instead, create a PowerShell component, paste in the contents of `Secure-IISServer.ps1`, and set the timeout to at least **120 minutes**, because one run can install the .NET and Windows updates. Paste the script rather than running it with `irm | iex`, so Datto gets the exit code. A component has no one to answer the questions, so it uses these variables instead. In a console you can set them first (for example `$env:RebootAfter = 'true'`) to skip a question.

| Variable | Values | Default |
|---|---|---|
| `RebootAfter` | `true` / `false` | Don't restart. Restart with a 5-minute warning when `true`. |
| `Apply` | `true` / `false` | Report only. `true` rotates the keys without asking. |
| `KeyMode` | `Remove` / `Replace` | `Remove` |
| `Force` | `true` | Repeat a completed rotation, or permit an unsupported Windows build after reviewing patch status. Server 2016 does not need it. |
| `ResultUDF` | `1`-`30` | Writes the result line to that Datto UDF |

The `.cpt` holds its own copy of the wrapper, so it's exported again whenever `Secure-IISServer.ps1` changes. If you imported an older copy, import the new one or paste the new script into your component.

**A Failure in Datto doesn't always mean something broke.** Datto marks every non-zero exit code as Failure, so read the `RESULT` line at the end of StdOut, or the UDF:

- `WAITING_FOR_REBOOT` shows as Failure on purpose: the update is installed, and someone needs to restart the server. Run the job with `RebootAfter` = `true` and you get `RESTART_SCHEDULED` instead, which shows as Success.
- `KEYS_TO_REVIEW` and `ALREADY_RUNNING` also need a person, not a fix.

With `ResultUDF` set, the UDF starts with the result word, so a device filter on that UDF (for example, starts with `WAITING_FOR_REBOOT`) lists the servers still waiting for a restart.

Run the job again after each restart. To check servers without changing anything, run `Verify-CVE-2026-105519.ps1` with `ResultUDF` set: the UDF then shows the patch status, whether IIS is installed, and how many `web.config` files use Forms authentication or access rules.

## Machine key rotation

IIS2Bleed's published attack reads `web.config`, and patching doesn't invalidate a key that has already leaked. Rotation is recommended when:

- the server faced the internet while it was unpatched **and** `web.config` holds a `machineKey` or passwords, or
- attacker code ran on the server (for example, an EDR caught a NemesIIS command run by `w3wp.exe`). Code running as the app pool can read its own auto-generated keys, so rotate everything.

When you confirm, `Rotate-IISMachineKey.ps1` does the following:

1. Refuses while a restart is pending or the IIS2Bleed fix is missing on an affected build. Server 2016 does not require that particular fix; the wrapper still checks its other applicable updates.
2. Creates a unique backup directory under `%windir%\Temp\IISKeyRotate`, restricts access to Administrators and SYSTEM, then backs up each file it changes. If setting permissions fails, it stops before copying secrets or changing keys.
3. For keys written into application `web.config`, framework-wide `web.config`, or `machine.config` (32- and 64-bit .NET 2.0/4.x):
   - `KeyMode = Remove` (the default) sets them to `AutoGenerate,IsolateApps`.
   - `KeyMode = Replace` writes new random keys.
4. Stops IIS, deletes every app pool's auto-generated keys, and starts IIS again. IIS is down for a few seconds.
5. Records the rotation and an inventory digest under `HKLM\SOFTWARE\Axon\IISKeyRotate`. The digest covers machine-key configuration, configuration paths, application mappings and app pools; it does not store key values. An unchanged inventory returns `ALREADY_DONE`. Changed inventories and markers from older script versions require another rotation, with the usual confirmation or `Apply=true`.

Unreadable configuration, encrypted or external (`configSource`) machine-key sections, unresolved app pool identities and registry read errors return `NEEDS_REVIEW` before any changes. Resolve those items manually and rerun; `Force=true` does not bypass them. Failed profile-hive loads or unloads return `FAILED`, and IIS recovery is still attempted. An attempt is marked pending before keys change, so a failed or interrupted run cannot be mistaken for a completed rotation on the next run.

Registered child applications are included. Ordinary subdirectories are not recursively rewritten. Completion confirms the script's rotation steps and IIS service recovery; it does not confirm application functionality. Validate the applications after rotation. Rollback copies contain old keys and may contain other credentials: retain them only as long as needed, and remove them after successful validation. Restoring a compromised key reintroduces it.

Side effects: everyone signed in to the sites is signed out, and data an app encrypted with the old key may become unreadable. Check with the app vendor first.

It never prints key values. It doesn't change connection-string passwords, which you need to change in the database and in `web.config` together. It refuses to run on SharePoint, which has its own procedure. Web farms need the same key on every server, so set those keys by hand.

Use `Force=true` to rotate again after a new incident even if configuration has not changed. The completion digest is not a compromise detector and does not track runtime-generated registry key values.

Run `pwsh -NoProfile -File tests/Rotation.Tests.ps1` and `pwsh -NoProfile -File tests/Deployment.Tests.ps1`. They exercise real configuration files, saved JSON, child PowerShell execution, rotation/reporting, reboot continuation and stop conditions. Windows registry, services, ACLs, boot information and Task Scheduler operations are simulated. A Windows/IIS integration run and N-sight collection test are still needed to validate those platform operations.

## What this doesn't do

Patching closes the hole. It doesn't remove an attacker who already got in. If your EDR saw commands run through IIS on a server, treat that server as compromised: keep it isolated, restore it from a known-good backup or rebuild it, patch it before it goes back on the network, then rotate keys and credentials. Follow your EDR vendor's guidance before you release it.

## Requirements

- Windows Server 2016, 2019, 2022 or 2025. IIS2Bleed only affects 2019, 2022 and 2025; CVE-2026-105519 affects all four.
- Windows PowerShell 5.1, run as administrator or SYSTEM. 32-bit hosts are handled.
- Outbound HTTPS to `raw.githubusercontent.com`, the Microsoft Update Catalog (`www.catalog.update.microsoft.com`) and its download hosts (`catalog.s.download.windowsupdate.com`, `catalog.sf.dl.delivery.mp.microsoft.com`).
- Free space on the system drive for the Windows cumulative update: 6 GB on 2016 and 2019, 5 GB on 2022, 10 GB on 2025. Each script checks the space and stops if there isn't enough.

## Security

These scripts run as administrator or SYSTEM, and the wrapper downloads the other scripts from the `main` branch each time it runs. Anyone who can change this repository can run code on every server that runs it. Read the scripts before you run them, and keep write access to the repository and the short links limited.

## License

[MIT](LICENSE). Provided as is, without warranty. Test before running on production servers. Not affiliated with or endorsed by Microsoft.
