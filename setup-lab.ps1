<#
.SYNOPSIS
    All-in-one setup script for the ClickFix Threat Hunting & Detection Engineering Lab.
.DESCRIPTION
    Checks system prerequisites, locates or installs Docker Desktop, starts the Elastic stack,
    loads the synthetic attack dataset, and verifies the YARA test bench.
#>

$ErrorActionPreference = "Continue"

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    [OK] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "    [WARN] $msg" -ForegroundColor Yellow }
function Write-Err($msg)  { Write-Host "    [ERROR] $msg" -ForegroundColor Red }

# Ensure script runs from the repo root
Set-Location -Path $PSScriptRoot

# ---------------------------------------------------------------------------
# 1. Check Required Repo Files
# ---------------------------------------------------------------------------
Write-Step "Checking repository files..."
$requiredFiles = @(
    "docker-compose.yml",
    "generator\Dockerfile",
    "generator\lab_common.py",
    "generator\generate.py",
    "generator\generate_sidecopy.py",
    "generator\generate_shadowcopy.py",
    "generator\generate_artex.py",
    "generator\generate_suricata.py",
    "generator\generate_yara.py",
    "generator\generate_intel.py",
    "suricata\rules\bsideslab.rules",
    "yara\rules\artex.yar",
    "yara\rules\sidecopy.yar",
    "yara\Dockerfile",
    "yara\make_fixtures.py",
    "yara\rules\clickfix.yar"
)
$missing = $requiredFiles | Where-Object { -not (Test-Path $_) }
if ($missing) {
    Write-Err "Missing required lab files: $($missing -join ', ')"
    Write-Host "Make sure you cloned the complete repository and are running this from clickfix-lab/."
    exit 1
}
Write-Ok "All lab files present."

# ---------------------------------------------------------------------------
# 2. Check System Requirements (RAM & Disk)
# ---------------------------------------------------------------------------
Write-Step "Checking system requirements (6 GB free RAM, 10 GB free disk recommended)..."
$os = Get-CimInstance Win32_OperatingSystem
$totalRamGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
$freeRamGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 1)

$driveLetter = (Get-Location).Drive.Name
$freeDiskGB  = [math]::Round((Get-PSDrive -Name $driveLetter).Free / 1GB, 1)

Write-Host "    RAM:  $freeRamGB GB free / $totalRamGB GB total"
Write-Host "    Disk: $freeDiskGB GB free on ${driveLetter}:\"

if ($freeRamGB -lt 5.5) {
    Write-Warn "Less than 6 GB free RAM detected. Close unused apps if Elasticsearch fails to start."
}
if ($freeDiskGB -lt 10) {
    Write-Warn "Less than 10 GB free disk space on ${driveLetter}:\. Docker image pulls may fail."
}

# ---------------------------------------------------------------------------
# 3. Locate Docker Desktop (or Install via winget if Missing)
# ---------------------------------------------------------------------------
Write-Step "Checking for Docker..."

function Find-DockerBin {
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        return (Split-Path (Get-Command docker).Source)
    }

    # Check standard all-users and per-user install paths
    $candidates = @(
        "C:\Program Files\Docker\Docker\resources\bin",
        "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
    )

    # Check running Docker Desktop process
    $proc = Get-Process "Docker Desktop" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc -and $proc.Path) {
        $candidates += Join-Path (Split-Path $proc.Path) "resources\bin"
    }

    # Check Windows Uninstall registry keys
    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $reg = Get-ItemProperty $regPaths -ErrorAction SilentlyContinue |
           Where-Object { $_.DisplayName -like "*Docker Desktop*" -and $_.InstallLocation } |
           Select-Object -First 1
    if ($reg) {
        $candidates += Join-Path $reg.InstallLocation "resources\bin"
    }

    foreach ($dir in ($candidates | Select-Object -Unique)) {
        if ($dir -and (Test-Path (Join-Path $dir "docker.exe"))) {
            return $dir
        }
    }
    return $null
}

$dockerBin = Find-DockerBin

if (-not $dockerBin) {
    Write-Warn "Docker Desktop was not found on this machine."
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Err "winget is not available. Please install Docker Desktop manually from https://www.docker.com/products/docker-desktop/ and re-run this script."
        exit 1
    }

    $choice = Read-Host "    Install Docker Desktop automatically using winget? (Y/N)"
    if ($choice -notmatch "^[Yy]") {
        Write-Host "Exiting. Install Docker Desktop and re-run this script."
        exit 1
    }

    Write-Step "Installing Docker Desktop via winget..."
    winget install -e --id Docker.DockerDesktop --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) {
        Write-Err "winget installation failed. Please install Docker Desktop manually and re-run."
        exit 1
    }

    Write-Warn "Docker Desktop installed! Please reboot (if prompted) or open Docker Desktop once to accept the license agreement, then re-run .\setup-lab.ps1."
    exit 0
}

# Add Docker bin to current session and persistent User PATH if needed
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    $env:Path += ";$dockerBin"
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath -notlike "*$dockerBin*") {
        [Environment]::SetEnvironmentVariable("Path", "$userPath;$dockerBin", "User")
        Write-Ok "Added $dockerBin to User PATH."
    }
}
Write-Ok "Docker found: $(docker --version)"

# ---------------------------------------------------------------------------
# 4. Ensure Docker Engine is Running
# ---------------------------------------------------------------------------
Write-Step "Checking if Docker Engine is running..."
$dockerRunning = $false
try {
    docker info *> $null
    if ($LASTEXITCODE -eq 0) { $dockerRunning = $true }
} catch {}

if (-not $dockerRunning) {
    $desktopExe = Join-Path (Split-Path (Split-Path $dockerBin)) "Docker Desktop.exe"
    if (Test-Path $desktopExe) {
        Write-Host "    Starting Docker Desktop..."
        Start-Process -FilePath $desktopExe
    } else {
        Write-Warn "Please launch Docker Desktop manually from the Start Menu."
    }

    Write-Host "    Waiting for Docker Engine to start (up to 2 minutes)..."
    $elapsed = 0
    while ($elapsed -lt 120) {
        Start-Sleep -Seconds 5
        $elapsed += 5
        docker info *> $null
        if ($LASTEXITCODE -eq 0) {
            $dockerRunning = $true
            break
        }
    }

    if (-not $dockerRunning) {
        Write-Err "Docker Engine did not start in time. Open Docker Desktop, wait for 'Engine running', and re-run this script."
        exit 1
    }
}
Write-Ok "Docker Engine is running."

# ---------------------------------------------------------------------------
# 5. Set vm.max_map_count for Elasticsearch (WSL 2)
# ---------------------------------------------------------------------------
Write-Step "Ensuring WSL 2 vm.max_map_count is set for Elasticsearch..."
try {
    wsl -d docker-desktop sysctl -w vm.max_map_count=262144 *> $null
    Write-Ok "vm.max_map_count configured."
} catch {
    Write-Warn "Could not set vm.max_map_count via WSL (usually already sufficient on Docker Desktop)."
}

# ---------------------------------------------------------------------------
# 6. Create .env File if Missing
# ---------------------------------------------------------------------------
Write-Step "Checking .env configuration..."
if (-not (Test-Path ".env")) {
    @"
ELASTIC_PASSWORD=ClickFixLab-Elastic-2026
KIBANA_PASSWORD=ClickFixLab-Kibana-2026
KIBANA_ENCRYPTION_KEY=clickfixlab-0123456789abcdef0123456789abcdef

# Uncomment to share the lab on your network instead of localhost only:
# BIND_IP=0.0.0.0
"@ | Set-Content -Path ".env" -Encoding Ascii
    Write-Ok "Created default .env file."
} else {
    Write-Ok "Using existing .env file."
}

$elasticPass = (Get-Content ".env" | Select-String "^ELASTIC_PASSWORD=").ToString().Split("=", 2)[1].Trim()

# Interface the stack binds to: shell env > .env > localhost-only default
$bindIp = $env:BIND_IP
if (-not $bindIp) {
    $bindLine = Get-Content ".env" | Select-String "^BIND_IP=" | Select-Object -First 1
    if ($bindLine) { $bindIp = $bindLine.ToString().Split("=", 2)[1].Trim() }
}
if (-not $bindIp) { $bindIp = "127.0.0.1" }
$probeHost = if ($bindIp -eq "0.0.0.0") { "127.0.0.1" } else { $bindIp }
Write-Ok "Lab will listen on: $bindIp"

# ---------------------------------------------------------------------------
# 7. Start Elasticsearch & Kibana
# ---------------------------------------------------------------------------
Write-Step "Starting Elasticsearch and Kibana (first run downloads ~2.5 GB of images)..."
docker compose up -d es kibana
if ($LASTEXITCODE -ne 0) {
    Write-Err "Failed to start Elastic stack."
    exit 1
}

Write-Host "    Waiting for Kibana to become ready at http://${probeHost}:5601 (this takes 1-3 minutes)..."
$kibanaReady = $false
$elapsed = 0
while ($elapsed -lt 240) {
    try {
        $resp = Invoke-WebRequest -Uri "http://${probeHost}:5601/api/status" -UseBasicParsing -TimeoutSec 5 -ErrorAction SilentlyContinue
        if ($resp.StatusCode -eq 200 -or $resp.StatusCode -eq 401) {
            $kibanaReady = $true
            break
        }
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -eq 401) {
            $kibanaReady = $true
            break
        }
    }
    Start-Sleep -Seconds 5
    $elapsed += 5
}

if (-not $kibanaReady) {
    Write-Warn "Kibana is still initializing, continuing to load dataset into Elasticsearch..."
} else {
    Write-Ok "Elasticsearch and Kibana are up."
}

# ---------------------------------------------------------------------------
# 8. Build & Run the Synthetic Dataset Generator
# ---------------------------------------------------------------------------
Write-Step "Generating and loading the ClickFix attack dataset..."
docker compose run --rm --build generator
if ($LASTEXITCODE -ne 0) {
    Write-Err "Dataset generator failed. Check 'docker compose logs es' for details."
    exit 1
}
Write-Ok "Dataset loaded and Kibana data view created."

# ---------------------------------------------------------------------------
# 8b. Append the SideCopy / APT36 (Pakistani APT) dataset to the same index
# ---------------------------------------------------------------------------
Write-Step "Generating and loading the SideCopy/APT36 dataset..."
docker compose run --rm --build generator python -u generate_sidecopy.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "SideCopy/APT36 dataset generator failed; the core ClickFix dataset is unaffected."
} else {
    Write-Ok "SideCopy/APT36 dataset appended to the lab index."
}

# ---------------------------------------------------------------------------
# 8c. Append the shadow copy deletion (T1490) scenario pack
# ---------------------------------------------------------------------------
Write-Step "Generating and loading the shadow copy (T1490) scenario..."
docker compose run --rm --build generator python -u generate_shadowcopy.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "Shadow copy scenario generator failed; earlier datasets are unaffected."
} else {
    Write-Ok "Shadow copy (T1490) scenario appended to the lab index."
}

# ---------------------------------------------------------------------------
# 8d. Append the ARTEX (agentic AI framework) scenario pack
# ---------------------------------------------------------------------------
Write-Step "Generating and loading the ARTEX scenario..."
docker compose run --rm --build generator python -u generate_artex.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "ARTEX scenario generator failed; earlier datasets are unaffected."
} else {
    Write-Ok "ARTEX scenario appended to the lab index."
}

# ---------------------------------------------------------------------------
# 8e. Suricata EVE logs for all scenarios (reads the traffic loaded above)
# ---------------------------------------------------------------------------
Write-Step "Generating Suricata IDS logs (alerts from suricata/rules/bsideslab.rules)..."
docker compose run --rm --build generator python -u generate_suricata.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "Suricata log generator failed; earlier datasets are unaffected."
} else {
    Write-Ok "Suricata EVE logs appended to the lab index."
}

# ---------------------------------------------------------------------------
# 8f. YARA triage-sweep results for all scenarios
# ---------------------------------------------------------------------------
Write-Step "Generating YARA triage-sweep results (rules in yara/rules/)..."
docker compose run --rm --build generator python -u generate_yara.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "YARA result generator failed; earlier datasets are unaffected."
} else {
    Write-Ok "YARA scan results appended to the lab index."
}

# ---------------------------------------------------------------------------
# 8g. Threat-intel indicator index (bsideslab-intel)
# ---------------------------------------------------------------------------
Write-Step "Loading the threat-intel indicator index..."
docker compose run --rm --build generator python -u generate_intel.py
if ($LASTEXITCODE -ne 0) {
    Write-Warn "Threat-intel loader failed; the lab index is unaffected."
} else {
    Write-Ok "Threat-intel index bsideslab-intel loaded."
}

# ---------------------------------------------------------------------------
# 9. Build & Run the YARA Test Bench
# ---------------------------------------------------------------------------
Write-Step "Running the YARA test bench (expecting 3 matches)..."
docker compose run --rm --build yara
if ($LASTEXITCODE -ne 0) {
    Write-Warn "YARA test bench exited with an error."
} else {
    Write-Ok "YARA test bench completed."
}

# ---------------------------------------------------------------------------
# 10. Done!
# ---------------------------------------------------------------------------
Write-Host "`n============================================================" -ForegroundColor Green
Write-Host " ClickFix Threat Hunting Lab is READY!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
if ($bindIp -eq "127.0.0.1") {
    Write-Host " Kibana URL : http://localhost:5601"
} else {
    $lanIp = (Get-NetIPConfiguration -ErrorAction SilentlyContinue |
        Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } |
        Select-Object -First 1).IPv4Address.IPAddress
    $kibanaUrl = if ($lanIp) { "http://${lanIp}:5601   (bound to $bindIp)" } else { "http://${bindIp}:5601" }
    Write-Host " Kibana URL : $kibanaUrl"
}
Write-Host " Username   : elastic"
Write-Host " Password   : $elasticPass"
Write-Host " Data View  : BsidesLab (index bsideslab) -> set time range to 'Last 7 days'"
Write-Host " Intel View : BsidesLab Intel (index bsideslab-intel)"
Write-Host "------------------------------------------------------------"
Write-Host " Stop lab (keeps data)  : docker compose stop"
Write-Host " Wipe lab (fresh reset) : docker compose down -v"
Write-Host "============================================================`n" -ForegroundColor Green
