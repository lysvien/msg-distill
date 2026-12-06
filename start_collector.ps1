$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$logDir = Join-Path $PSScriptRoot "logs"
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$psLogFile = Join-Path $logDir "collector_ps.log"
$pyStdoutLog = Join-Path $logDir "collector_stdout.log"
$pyStderrLog = Join-Path $logDir "collector_stderr.log"
$supervisorStateFile = Join-Path $logDir "collector_supervisor.json"

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "$ts [$Level] [start_collector] $Message"
    try {
        if ((Test-Path $psLogFile) -and ((Get-Item $psLogFile).Length -gt 5MB)) {
            $bak = "$psLogFile.1"
            if (Test-Path $bak) { Remove-Item $bak -Force -ErrorAction SilentlyContinue }
            Move-Item $psLogFile $bak -Force -ErrorAction SilentlyContinue
        }
        Add-Content -Path $psLogFile -Value $line -Encoding UTF8
    } catch {}
}

$sshProc = $null
$collectorProc = $null

function Write-SupervisorState {
    param([string]$Phase = "running")
    try {
        $sshPid = 0
        if ($null -ne $script:sshProc -and -not $script:sshProc.HasExited) {
            $sshPid = [int]$script:sshProc.Id
        }
        $colPid = 0
        if ($null -ne $script:collectorProc -and -not $script:collectorProc.HasExited) {
            $colPid = [int]$script:collectorProc.Id
        }
        $epoch = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $obj = @{
            supervisor_pid  = [int]$PID
            ssh_pid         = $sshPid
            collector_pid   = $colPid
            heartbeat_epoch = $epoch
            phase           = $Phase
            repo_dir        = $PSScriptRoot
        }
        $tmp = "$supervisorStateFile.tmp"
        ($obj | ConvertTo-Json -Compress) | Set-Content -Path $tmp -Encoding UTF8
        Move-Item -Path $tmp -Destination $supervisorStateFile -Force
    } catch {}
}

# Single-instance mutex so overlapping triggers never spawn duplicate loops
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, "Global\MsgDistillCollectorMutex", [ref]$createdNew)
if (-not $createdNew) {
    Write-Log "Another collector instance is already running; exiting." "WARN"
    exit 0
}

$envFile = Join-Path $PSScriptRoot ".env"
$fwUrl = ""
$fwPort = ""
$localPort = ""
$sshHost = ""

if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile -Encoding UTF8) {
        if ($line -match '^\s*WX_FW_URL\s*=\s*(.+)$') {
            $fwUrl = $Matches[1].Trim().Trim('"').Trim("'")
        }
        elseif ($line -match '^\s*WX_FW_PORT\s*=\s*(.+)$') {
            $fwPort = $Matches[1].Trim().Trim('"').Trim("'")
        }
        elseif ($line -match '^\s*WX_SSH_LOCAL_PORT\s*=\s*(.+)$') {
            $localPort = $Matches[1].Trim().Trim('"').Trim("'")
        }
        elseif ($line -match '^\s*WX_SSH_HOST\s*=\s*(.+)$') {
            $sshHost = $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
}

$needTunnel = (-not $fwUrl) -or ($fwUrl -match '^https?://(127\.0\.0\.1|localhost)(:(\d+))?/?$')
if ($needTunnel) {
    if (-not $localPort -and $fwUrl -match ':(\d+)/?$') {
        $localPort = $Matches[1]
    }
    if (-not $fwPort) { $fwPort = $localPort }
    if (-not $localPort) { $localPort = $fwPort }
    if (-not ($sshHost -and $fwPort -and $localPort)) {
        Write-Log "Missing WX_SSH_HOST, WX_FW_PORT, or WX_SSH_LOCAL_PORT in .env" "ERROR"
        throw "Missing WX_SSH_HOST, WX_FW_PORT, or WX_SSH_LOCAL_PORT in .env"
    }
}

$healthUrl = if ($fwUrl) { "$($fwUrl.TrimEnd('/'))/health/live" } else { "http://127.0.0.1:$localPort/health/live" }
$sshConfig = Join-Path $env:USERPROFILE ".ssh\config"
$pyExe = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$collectorPy = Join-Path $PSScriptRoot "collector.py"
$tunnelFailCount = 0

function Test-HealthLive {
    try {
        $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 5
        return ($resp.StatusCode -eq 200)
    } catch {
        return $false
    }
}

function Stop-StaleTunnel {
    if ($null -ne $script:sshProc -and -not $script:sshProc.HasExited) {
        try {
            Stop-Process -Id $script:sshProc.Id -Force -ErrorAction SilentlyContinue
            Write-Log "Stopped stale SSH process PID=$($script:sshProc.Id)" "WARN"
        } catch {}
    }
    $script:sshProc = $null
}

function Stop-StaleCollector {
    if ($null -ne $script:collectorProc -and -not $script:collectorProc.HasExited) {
        try {
            Stop-Process -Id $script:collectorProc.Id -Force -ErrorAction SilentlyContinue
            Write-Log "Stopped child collector process PID=$($script:collectorProc.Id)" "WARN"
        } catch {}
    }
    $script:collectorProc = $null
}

function Ensure-Tunnel {
    if (-not $needTunnel) { return $true }

    if ($null -ne $script:sshProc -and -not $script:sshProc.HasExited -and (Test-HealthLive)) {
        $script:tunnelFailCount = 0
        Write-SupervisorState -Phase "tunnel_ok"
        return $true
    }

    $reason = if ($null -eq $script:sshProc) {
        "initial_start"
    } elseif ($script:sshProc.HasExited) {
        "ssh_exited(code=$($script:sshProc.ExitCode))"
    } else {
        "health_live_probe_failed"
    }

    Write-Log "Restarting SSH tunnel to $sshHost (127.0.0.1:$localPort -> 127.0.0.1:$fwPort), reason=$reason" "WARN"
    Stop-StaleTunnel

    $script:sshProc = Start-Process -FilePath "ssh" -ArgumentList @(
        "-F", $sshConfig,
        "-o", "BatchMode=yes",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-N", "-L", "${localPort}:127.0.0.1:${fwPort}",
        $sshHost
    ) -PassThru -WindowStyle Hidden
    Write-SupervisorState -Phase "tunnel_starting"

    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Seconds 1
        if ($script:sshProc.HasExited) {
            Write-Log "SSH exited early during startup (code=$($script:sshProc.ExitCode))" "ERROR"
            break
        }
        if (Test-HealthLive) {
            Write-Log "SSH tunnel verified healthy via $healthUrl (PID=$($script:sshProc.Id))" "INFO"
            $script:tunnelFailCount = 0
            Write-SupervisorState -Phase "tunnel_ok"
            return $true
        }
    }

    $script:tunnelFailCount += 1
    $backoff = [Math]::Min(120, 5 * [Math]::Pow(2, [Math]::Min(5, $script:tunnelFailCount - 1)))
    Write-Log "SSH tunnel failed health verification (attempt=$($script:tunnelFailCount)); backing off ${backoff}s" "ERROR"
    Stop-StaleTunnel
    Write-SupervisorState -Phase "tunnel_backoff"
    Start-Sleep -Seconds $backoff
    return $false
}

function Invoke-CollectorRun {
    param([string[]]$ExtraArgs)
    $allArgs = @($collectorPy) + $ExtraArgs
    $script:collectorProc = Start-Process -FilePath $pyExe -ArgumentList $allArgs -NoNewWindow -PassThru `
        -RedirectStandardOutput $pyStdoutLog -RedirectStandardError $pyStderrLog
    Write-SupervisorState -Phase "collector_running"
    try {
        while (-not $script:collectorProc.WaitForExit(5000)) {
            Write-SupervisorState -Phase "collector_running"
        }
        $exitCode = [int]$script:collectorProc.ExitCode
        if ($exitCode -ne 0) {
            Write-Log "collector.py exited with code $($script:collectorProc.ExitCode)" "ERROR"
        }
    }
    finally {
        $script:collectorProc = $null
        Write-SupervisorState -Phase "collector_idle"
    }
}

try {
    Write-Log "Collector supervisor started (PID=$PID, healthUrl=$healthUrl)" "INFO"
    Write-SupervisorState -Phase "starting"
    if (Ensure-Tunnel) {
        Write-Log "Running initial sync (max wait 120s)..." "INFO"
        try {
            Invoke-CollectorRun -ExtraArgs @("--since-hours", "24", "--max-wait-sec", "120")
        } catch {
            Write-Log "Initial sync error: $_" "ERROR"
        }
    }

    Write-Log "Entering 60s incremental polling loop..." "INFO"
    while ($true) {
        Write-SupervisorState -Phase "sleeping"
        Start-Sleep -Seconds 60
        Write-SupervisorState -Phase "polling"
        try {
            if (Ensure-Tunnel) {
                Invoke-CollectorRun -ExtraArgs @("--no-wait", "--since-hours", "24")
            }
        } catch {
            Write-Log "Sync loop error: $_" "ERROR"
        }
    }
}
finally {
    Stop-StaleCollector
    Stop-StaleTunnel
    Remove-Item -Path $supervisorStateFile -Force -ErrorAction SilentlyContinue
    try { $mutex.ReleaseMutex() } catch {}
    $mutex.Dispose()
    Write-Log "Collector supervisor stopped." "INFO"
}
