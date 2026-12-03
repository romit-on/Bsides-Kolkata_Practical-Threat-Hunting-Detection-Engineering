#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# All-in-one setup for the ClickFix Threat Hunting & Detection Engineering Lab.
# Linux / macOS companion to setup-lab.ps1.
#
# Checks prerequisites, locates or installs Docker, starts the Elastic stack,
# loads the synthetic attack datasets, and runs the YARA test bench.
# ---------------------------------------------------------------------------
set -u

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[1;32m[OK]\033[0m %s\n' "$1"; }
warn() { printf '    \033[1;33m[WARN]\033[0m %s\n' "$1"; }
err()  { printf '    \033[1;31m[ERROR]\033[0m %s\n' "$1"; }

# Run from the repo root regardless of where the script was invoked from
cd "$(dirname "$0")"

# ---------------------------------------------------------------------------
# 1. Check Required Repo Files
# ---------------------------------------------------------------------------
step "Checking repository files..."
required=(
    "docker-compose.yml"
    "generator/Dockerfile"
    "generator/lab_common.py"
    "generator/generate.py"
    "generator/generate_sidecopy.py"
    "generator/generate_shadowcopy.py"
    "generator/generate_artex.py"
    "generator/generate_suricata.py"
    "generator/generate_yara.py"
    "generator/generate_intel.py"
    "suricata/rules/bsideslab.rules"
    "yara/rules/artex.yar"
    "yara/rules/sidecopy.yar"
    "yara/Dockerfile"
    "yara/make_fixtures.py"
    "yara/rules/clickfix.yar"
)
missing=()
for f in "${required[@]}"; do
    [ -f "$f" ] || missing+=("$f")
done
if [ "${#missing[@]}" -gt 0 ]; then
    err "Missing required lab files: ${missing[*]}"
    echo "Make sure you cloned the complete repository and are running this from clickfix-lab/."
    exit 1
fi
ok "All lab files present."

# ---------------------------------------------------------------------------
# 2. Check System Requirements (RAM & Disk)
# ---------------------------------------------------------------------------
step "Checking system requirements (6 GB free RAM, 10 GB free disk recommended)..."

free_ram_gb=0
if command -v free >/dev/null 2>&1; then
    # "available" column (Linux); fall back to "free" if unavailable
    free_ram_mb=$(free -m | awk '/^Mem:/{print ($7>0)?$7:$4}')
    free_ram_gb=$(awk -v m="$free_ram_mb" 'BEGIN{printf "%.1f", m/1024}')
    total_ram_gb=$(free -m | awk '/^Mem:/{printf "%.1f", $2/1024}')
    echo "    RAM:  ${free_ram_gb} GB available / ${total_ram_gb} GB total"
else
    warn "Cannot measure free RAM on this OS (macOS). Make sure ~6 GB is free."
fi

free_disk_gb=$(df -Pk . | awk 'NR==2{printf "%.1f", $4/1024/1024}')
echo "    Disk: ${free_disk_gb} GB free in $(pwd)"

if awk -v r="$free_ram_gb" 'BEGIN{exit !(r < 5.5)}'; then
    warn "Less than 6 GB free RAM detected. Close unused apps if Elasticsearch fails to start."
fi
if awk -v d="$free_disk_gb" 'BEGIN{exit !(d < 10)}'; then
    warn "Less than 10 GB free disk space. Docker image pulls may fail."
fi

# ---------------------------------------------------------------------------
# 3. Locate Docker (or Install via get.docker.com if Missing)
# ---------------------------------------------------------------------------
step "Checking for Docker..."

if ! command -v docker >/dev/null 2>&1; then
    warn "Docker was not found on this machine."
    printf '    Install Docker automatically via https://get.docker.com? (y/N) '
    read -r reply
    case "$reply" in
        [Yy]*)
            step "Installing Docker Engine via get.docker.com..."
            if ! curl -fsSL https://get.docker.com | sh; then
                err "Docker installation failed. Please install Docker manually and re-run this script."
                exit 1
            fi
            warn "Docker installed. If you run Docker as a non-root user, run:"
            echo "        sudo usermod -aG docker \$USER"
            echo "    then log out and back in, and re-run ./setup-lab.sh"
            exit 0
            ;;
        *)
            echo "Exiting. Install Docker (https://docs.docker.com/engine/install/) and re-run this script."
            exit 1
            ;;
    esac
fi
ok "Docker found: $(docker --version 2>/dev/null || echo 'unknown version')"

# ---------------------------------------------------------------------------
# 4. Ensure Docker Engine is Running
# ---------------------------------------------------------------------------
step "Checking if Docker Engine is running..."

if ! docker info >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1; then
        echo "    Trying to start the Docker service..."
        sudo systemctl start docker 2>/dev/null || warn "Could not start docker via systemctl."
    elif command -v service >/dev/null 2>&1; then
        sudo service docker start 2>/dev/null || warn "Could not start docker via service."
    else
        warn "Please start the Docker daemon manually."
    fi

    echo "    Waiting for Docker Engine to start (up to 2 minutes)..."
    elapsed=0
    while [ "$elapsed" -lt 120 ]; do
        sleep 5
        elapsed=$((elapsed + 5))
        if docker info >/dev/null 2>&1; then
            break
        fi
    done
    if ! docker info >/dev/null 2>&1; then
        err "Docker Engine did not start in time. Start it manually and re-run this script."
        exit 1
    fi
fi
ok "Docker Engine is running."

# ---------------------------------------------------------------------------
# 5. Set vm.max_map_count for Elasticsearch (native Linux only)
# ---------------------------------------------------------------------------
step "Ensuring vm.max_map_count is set for Elasticsearch..."
if [ "$(uname -s)" = "Linux" ]; then
    current=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
    if [ "$current" -lt 262144 ]; then
        if sudo sysctl -w vm.max_map_count=262144 >/dev/null 2>&1; then
            ok "vm.max_map_count set to 262144."
        else
            warn "Could not set vm.max_map_count (needs root). Elasticsearch may fail to start."
        fi
    else
        ok "vm.max_map_count already sufficient (${current})."
    fi
else
    ok "Not native Linux (Docker Desktop manages this setting)."
fi

# ---------------------------------------------------------------------------
# 6. Create .env File if Missing
# ---------------------------------------------------------------------------
step "Checking .env configuration..."
if [ ! -f ".env" ]; then
    cat > .env <<'EOF'
ELASTIC_PASSWORD=ClickFixLab-Elastic-2026
KIBANA_PASSWORD=ClickFixLab-Kibana-2026
KIBANA_ENCRYPTION_KEY=clickfixlab-0123456789abcdef0123456789abcdef

# Uncomment to share the lab on your network instead of localhost only:
# BIND_IP=0.0.0.0
EOF
    ok "Created default .env file."
else
    ok "Using existing .env file."
fi
elastic_pass=$(sed -n 's/^ELASTIC_PASSWORD=//p' .env | head -n 1)

# Interface the stack binds to: shell env > .env > localhost-only default.
# compose reads BIND_IP the same way, so 'docker compose up' follows it.
bind_ip="${BIND_IP:-$(sed -n 's/^BIND_IP=//p' .env | head -n 1)}"
[ -z "$bind_ip" ] && bind_ip="127.0.0.1"
if [ "$bind_ip" = "0.0.0.0" ]; then
    probe_host="127.0.0.1"
else
    probe_host="$bind_ip"
fi
ok "Lab will listen on: ${bind_ip}"

# Best-effort local IP for the sharing banner
lan_ip=""
lan_ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
[ -z "$lan_ip" ] && lan_ip=$(ipconfig getifaddr en0 2>/dev/null || true)

# Detect compose (plugin preferred, fallback to standalone)
if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
else
    err "Docker Compose not found. Install the compose plugin and re-run."
    exit 1
fi

# ---------------------------------------------------------------------------
# 7. Start Elasticsearch & Kibana
# ---------------------------------------------------------------------------
step "Starting Elasticsearch and Kibana (first run downloads ~2.5 GB of images)..."
if ! $DC up -d es kibana; then
    err "Failed to start Elastic stack."
    exit 1
fi

echo "    Waiting for Kibana at http://${probe_host}:5601 (this takes 1-3 minutes)..."
kibana_ready=0
elapsed=0
while [ "$elapsed" -lt 240 ]; do
    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "http://${probe_host}:5601/api/status" 2>/dev/null || true)
    if [ "$code" = "200" ] || [ "$code" = "401" ]; then
        kibana_ready=1
        break
    fi
    sleep 5
    elapsed=$((elapsed + 5))
done

if [ "$kibana_ready" -ne 1 ]; then
    warn "Kibana is still initializing, continuing to load datasets into Elasticsearch..."
else
    ok "Elasticsearch and Kibana are up."
fi

# ---------------------------------------------------------------------------
# 8. Build & Run the Synthetic Dataset Generator (ClickFix core)
# ---------------------------------------------------------------------------
step "Generating and loading the ClickFix attack dataset..."
if ! $DC run --rm --build generator; then
    err "Dataset generator failed. Check '$DC logs es' for details."
    exit 1
fi
ok "Core dataset loaded and Kibana data view created."

# ---------------------------------------------------------------------------
# 8b. Append the SideCopy / APT36 dataset to the same index
# ---------------------------------------------------------------------------
step "Generating and loading the SideCopy/APT36 dataset..."
if $DC run --rm --build generator python -u generate_sidecopy.py; then
    ok "SideCopy/APT36 dataset appended to the lab index."
else
    warn "SideCopy/APT36 dataset generator failed; the core ClickFix dataset is unaffected."
fi

# ---------------------------------------------------------------------------
# 8c. Append the shadow copy deletion (T1490) scenario pack
# ---------------------------------------------------------------------------
step "Generating and loading the shadow copy (T1490) scenario..."
if $DC run --rm --build generator python -u generate_shadowcopy.py; then
    ok "Shadow copy (T1490) scenario appended to the lab index."
else
    warn "Shadow copy scenario generator failed; earlier datasets are unaffected."
fi

# ---------------------------------------------------------------------------
# 8d. Append the ARTEX (agentic AI framework) scenario pack
# ---------------------------------------------------------------------------
step "Generating and loading the ARTEX scenario..."
if $DC run --rm --build generator python -u generate_artex.py; then
    ok "ARTEX scenario appended to the lab index."
else
    warn "ARTEX scenario generator failed; earlier datasets are unaffected."
fi

# ---------------------------------------------------------------------------
# 8e. Suricata EVE logs for all scenarios (reads the traffic loaded above)
# ---------------------------------------------------------------------------
step "Generating Suricata IDS logs (alerts from suricata/rules/bsideslab.rules)..."
if $DC run --rm --build generator python -u generate_suricata.py; then
    ok "Suricata EVE logs appended to the lab index."
else
    warn "Suricata log generator failed; earlier datasets are unaffected."
fi

# ---------------------------------------------------------------------------
# 8f. YARA triage-sweep results for all scenarios
# ---------------------------------------------------------------------------
step "Generating YARA triage-sweep results (rules in yara/rules/)..."
if $DC run --rm --build generator python -u generate_yara.py; then
    ok "YARA scan results appended to the lab index."
else
    warn "YARA result generator failed; earlier datasets are unaffected."
fi

# ---------------------------------------------------------------------------
# 8g. Threat-intel indicator index (bsideslab-intel)
# ---------------------------------------------------------------------------
step "Loading the threat-intel indicator index..."
if $DC run --rm --build generator python -u generate_intel.py; then
    ok "Threat-intel index bsideslab-intel loaded."
else
    warn "Threat-intel loader failed; the lab index is unaffected."
fi

# ---------------------------------------------------------------------------
# 9. Build & Run the YARA Test Bench
# ---------------------------------------------------------------------------
step "Running the YARA test bench (expecting 3 matches)..."
if $DC run --rm --build yara; then
    ok "YARA test bench completed."
else
    warn "YARA test bench exited with an error."
fi

# ---------------------------------------------------------------------------
# 10. Done!
# ---------------------------------------------------------------------------
printf '\n\033[1;32m============================================================\033[0m\n'
printf '\033[1;32m Threat Hunting Lab is READY!\033[0m\n'
printf '\033[1;32m============================================================\033[0m\n'
if [ "$bind_ip" = "127.0.0.1" ]; then
    echo " Kibana URL : http://localhost:5601"
else
    echo " Kibana URL : http://${lan_ip:-$bind_ip}:5601   (bound to ${bind_ip})"
fi
echo " Username   : elastic"
echo " Password   : ${elastic_pass}"
echo " Data View  : BsidesLab (index bsideslab) -> set time range to 'Last 7 days'"
echo " Intel View : BsidesLab Intel (index bsideslab-intel)"
echo "------------------------------------------------------------"
echo " Stop lab (keeps data)  : $DC stop"
echo " Wipe lab (fresh reset) : $DC down -v"
echo "============================================================"
