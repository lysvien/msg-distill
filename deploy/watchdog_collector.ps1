<#
.SYNOPSIS
Windows Task Scheduler watchdog for MsgDistill collector (run every 5 minutes).
Verifies supervisor PID, heartbeat freshness, and /health/live; if hung or dead,
recursively terminates verified child processes (including collector.py and ssh.exe)
and the stale supervisor PowerShell before starting a fresh instance.
#>
param(
    [switch]$NoRestart,
    [string]$OverrideRepoDir = "",
    [string]$OverrideHealthUrl = "",
    [int]$MaxHeartbeatAgeSec = 180
)

$ErrorActionPreference = "Stop"
$RepoDir = if ($OverrideRepoDir) { $OverrideRepoDir } else { Split-Path -Parent $PSScriptRoot }
$LogDir = Join-Path $RepoDir "logs"
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$LogFile = Join-Path $LogDir "watchdog.log"
$StateFile = Join-Path $LogDir "collector_supervisor.json"
$StartScript = Join-Path $RepoDir "start_collector.ps1"
$RunHiddenVbs = Join-Path $PSScriptRoot "run_hidden.vbs"
$CollectorScript = Join-Path $RepoDir "collector.py"

function Write-WdLog {
    param([string]$Msg, [string]$Level = "INFO")
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    Add-Content -Path $LogFile -Value "$ts [$Level] [watchdog] $Msg" -Encoding UTF8
}

function Get-Win32Processes {
    try {
        return @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    } catch {
        return @(Get-WmiObject -Class Win32_Process -ErrorAction SilentlyContinue)
    }
}

function Test-CommandLineMatch {
    param(
        [string]$CommandLine,
        [string[]]$RequiredSubstrings
    )
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $false }
    $cmdLower = $CommandLine.ToLower()
    foreach ($sub in $RequiredSubstrings) {
        if ([string]::IsNullOrWhiteSpace($sub)) { continue }
        if ($cmdLower.IndexOf($sub.ToLower()) -lt 0) {
            return $false
        }
    }
    return $true
}

function Stop-VerifiedProcess {
    param(
        [int]$TargetPid,
        [string[]]$AllowedNames,
        [string[]]$RequiredCmdSubstrings,
        [object[]]$AllProcs
    )
    if ($TargetPid -le 0) { return }
    $procInfo = $AllProcs | Where-Object { [int]$_.ProcessId -eq $TargetPid } | Select-Object -First 1
    if ($null -eq $procInfo) { return }

    $nameNoExt = [System.IO.Path]::GetFileNameWithoutExtension([string]$procInfo.Name).ToLower()
    $nameMatch = $false
    foreach ($allowed in $AllowedNames) {
        if ($nameNoExt -eq $allowed.ToLower()) {
            $nameMatch = $true
            break
        }
    }
    if (-not $nameMatch) {
        Write-WdLog "Skipped PID=$TargetPid (name='$nameNoExt' not in allowed list)" "WARN"
        return
    }

    $cmdLine = [string]$procInfo.CommandLine
    if (-not (Test-CommandLineMatch -CommandLine $cmdLine -RequiredSubstrings $RequiredCmdSubstrings)) {
        Write-WdLog "Skipped PID=$TargetPid (CommandLine did not match expected project signature)" "WARN"
        return
    }

    try {
        Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
        Write-WdLog "Terminated verified process $nameNoExt (PID=$TargetPid)" "WARN"
    } catch {}
}

function Stop-VerifiedChildrenRecursive {
    param(
        [int]$ParentPid,
        [object[]]$AllProcs,
        [string]$TunnelSpec
    )
    if ($ParentPid -le 0) { return }
    $children = @($AllProcs | Where-Object { [int]$_.ParentProcessId -eq $ParentPid })
    foreach ($child in $children) {
        $cid = [int]$child.ProcessId
        Stop-VerifiedChildrenRecursive -ParentPid $cid -AllProcs $AllProcs -TunnelSpec $TunnelSpec

        $cname = [System.IO.Path]::GetFileNameWithoutExtension([string]$child.Name).ToLower()
        $ccmd = [string]$child.CommandLine
        if ($cname -in @("python", "pythonw")) {
            Stop-VerifiedProcess -TargetPid $cid -AllowedNames @("python", "pythonw") `
                -RequiredCmdSubstrings @($RepoDir, "collector.py") -AllProcs $AllProcs
        }
        elseif ($cname -eq "ssh") {
            $sshReqs = if ($TunnelSpec) { @($TunnelSpec) } else { @("127.0.0.1:") }
            Stop-VerifiedProcess -TargetPid $cid -AllowedNames @("ssh") `
                -RequiredCmdSubstrings $sshReqs -AllProcs $AllProcs
        }
        elseif ($cname -in @("powershell", "pwsh") -and (Test-CommandLineMatch -CommandLine $ccmd -RequiredSubstrings @($RepoDir))) {
            Stop-VerifiedProcess -TargetPid $cid -AllowedNames @("powershell", "pwsh") `
                -RequiredCmdSubstrings @($RepoDir) -AllProcs $AllProcs
        }
    }
}

$envFile = Join-Path $RepoDir ".env"
$localPort = ""
$fwPort = ""
$fwUrl = ""
$sshHost = ""
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile -Encoding UTF8) {
        if ($line -match '^\s*WX_FW_URL\s*=\s*(.+)$') { $fwUrl = $Matches[1].Trim().Trim('"').Trim("'") }
        elseif ($line -match '^\s*WX_SSH_LOCAL_PORT\s*=\s*(.+)$') { $localPort = $Matches[1].Trim().Trim('"').Trim("'") }
        elseif ($line -match '^\s*WX_FW_PORT\s*=\s*(.+)$') { $fwPort = $Matches[1].Trim().Trim('"').Trim("'") }
        elseif ($line -match '^\s*WX_SSH_HOST\s*=\s*(.+)$') { $sshHost = $Matches[1].Trim().Trim('"').Trim("'") }
    }
}
if (-not $localPort) { $localPort = $fwPort }
if (-not $fwPort) { $fwPort = $localPort }
$tunnelSpec = if ($localPort -and $fwPort) { "${localPort}:127.0.0.1:${fwPort}" } else { "" }
$healthUrl = if ($OverrideHealthUrl) {
    $OverrideHealthUrl
} elseif ($fwUrl) {
    "$($fwUrl.TrimEnd('/'))/health/live"
} elseif ($localPort) {
    "http://127.0.0.1:$localPort/health/live"
} else {
    Write-WdLog "Missing WX_FW_URL or WX_SSH_LOCAL_PORT/WX_FW_PORT in .env" "ERROR"
    exit 1
}

$supPid = 0
$sshPid = 0
$colPid = 0
$hbEpoch = 0
$supPhase = ""
$supAlive = $false
$hbFresh = $false

if (Test-Path $StateFile) {
    try {
        $st = Get-Content -Path $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $st.supervisor_pid) { $supPid = [int]$st.supervisor_pid }
        if ($null -ne $st.ssh_pid) { $sshPid = [int]$st.ssh_pid }
        if ($null -ne $st.collector_pid) { $colPid = [int]$st.collector_pid }
        if ($null -ne $st.heartbeat_epoch) { $hbEpoch = [int]$st.heartbeat_epoch }
        if ($null -ne $st.phase) { $supPhase = ([string]$st.phase).Trim() }
    } catch {
        Write-WdLog "Failed to parse supervisor state file; treating as unhealthy" "WARN"
    }
}

$allProcs = Get-Win32Processes

if ($supPid -gt 0) {
    $supProc = $allProcs | Where-Object { [int]$_.ProcessId -eq $supPid } | Select-Object -First 1
    if ($null -ne $supProc) {
        $sname = [System.IO.Path]::GetFileNameWithoutExtension([string]$supProc.Name).ToLower()
        if ($sname -in @("powershell", "pwsh") -and (Test-CommandLineMatch -CommandLine ([string]$supProc.CommandLine) -RequiredSubstrings @($RepoDir, "start_collector.ps1"))) {
            $supAlive = $true
        }
    }
}

$nowEpoch = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
if ($hbEpoch -gt 0 -and ($nowEpoch - $hbEpoch) -le $MaxHeartbeatAgeSec) {
    $hbFresh = $true
}

$healthOk = $false
try {
    $r = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 5
    $healthOk = ($r.StatusCode -eq 200)
} catch {
    $healthOk = $false
}

if ($supAlive -and $hbFresh -and $healthOk) {
    exit 0
}

if ($supAlive -and $hbFresh -and ($supPhase -in @("starting", "tunnel_starting", "tunnel_backoff"))) {
    Write-WdLog "Collector in phase=$supPhase with fresh heartbeat (supPid=$supPid); deferring restart" "INFO"
    exit 0
}

Write-WdLog "Collector unhealthy (supAlive=$supAlive, supPid=$supPid, colPid=$colPid, sshPid=$sshPid, hbFresh=$hbFresh, healthOk=$healthOk, phase=$supPhase); cleaning verified process tree" "WARN"

# 1. Recursively terminate verified children of the supervisor first (collector.py, ssh.exe)
Stop-VerifiedChildrenRecursive -ParentPid $supPid -AllProcs $allProcs -TunnelSpec $tunnelSpec

# 2. Explicitly terminate recorded collector_pid and ssh_pid with full CommandLine verification
Stop-VerifiedProcess -TargetPid $colPid -AllowedNames @("python", "pythonw") `
    -RequiredCmdSubstrings @($RepoDir, "collector.py") -AllProcs $allProcs

$sshCmdReqs = if ($tunnelSpec -and $sshHost) {
    @($tunnelSpec, $sshHost)
} elseif ($tunnelSpec) {
    @($tunnelSpec)
} elseif ($sshHost) {
    @("127.0.0.1:", $sshHost)
} else {
    @("127.0.0.1:")
}
Stop-VerifiedProcess -TargetPid $sshPid -AllowedNames @("ssh") `
    -RequiredCmdSubstrings $sshCmdReqs -AllProcs $allProcs

# 3. Sweep any orphaned collector.py belonging to this exact RepoDir (even if state file was missing/corrupt)
foreach ($proc in $allProcs) {
    $pname = [System.IO.Path]::GetFileNameWithoutExtension([string]$proc.Name).ToLower()
    if ($pname -in @("python", "pythonw")) {
        if (Test-CommandLineMatch -CommandLine ([string]$proc.CommandLine) -RequiredSubstrings @($RepoDir, "collector.py")) {
            Stop-VerifiedProcess -TargetPid ([int]$proc.ProcessId) -AllowedNames @("python", "pythonw") `
                -RequiredCmdSubstrings @($RepoDir, "collector.py") -AllProcs $allProcs
        }
    }
}

# 4. Terminate the verified supervisor PowerShell last so Global mutex is cleanly released
Stop-VerifiedProcess -TargetPid $supPid -AllowedNames @("powershell", "pwsh") `
    -RequiredCmdSubstrings @($RepoDir, "start_collector.ps1") -AllProcs $allProcs

Remove-Item -Path $StateFile -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

if (-not $NoRestart) {
    if (Test-Path $RunHiddenVbs) {
        Start-Process -FilePath "wscript.exe" -ArgumentList @(
            "//B", "//Nologo", "`"$RunHiddenVbs`"", "`"$StartScript`""
        ) -WindowStyle Hidden
    } else {
        Start-Process -FilePath "powershell.exe" -ArgumentList @(
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$StartScript`""
        ) -WindowStyle Hidden
    }
    Write-WdLog "Started fresh start_collector.ps1" "INFO"
}
