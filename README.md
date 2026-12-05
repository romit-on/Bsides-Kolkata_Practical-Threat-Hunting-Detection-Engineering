# Bsides Kolkata Practical Threat Hunting & Detection Engineering 

A self-contained, hands-on lab for the workshop
**"From Intel to Alert — Threat Intelligence-Augmented Detection Engineering & Threat Hunting: Detect, Hunt, Repeat"**.

Clone this repo before the session and run the installer — you will get the
same Elastic Stack, the same synthetic telemetry, and the same detection
rules the instructors use on screen. The guided hunt walkthroughs themselves
(queries, pivots, expected results) are **instructor material, delivered live
during the workshop** — everything you need to follow along is in this repo.

All telemetry is synthetically generated. The ClickFix dataset replays the *published IOCs* of the **ROMULUS** ClickFix delivery platform and its **LegionLoader** chain (Forescout Vedere Labs, Oct 2026; Chamindu Pushpika; the referenced ANY.RUN task) — ROMULUS panel IPs, the decimal-IP stager route, archive names and passwords, file SHA-256s and the C2 user-agent are real published indicators, with lab-assigned RFC 5737 addresses standing in where no real IP was published. The SideCopy/APT36 dataset likewise replays the published Seqrite IOCs; the ARTEX dataset replays the published MMD-0072-2026 / ThreatDefence / CrowdStrike indicators. Indicators are written into log records only, and **no live infrastructure is included or executed**.

---

## What's Inside

* **Elasticsearch & Kibana (v8.15.3):** Pre-configured local SIEM via Docker Compose.
* **Synthetic Attack Datasets (`generator/`):** Four scenario packs, ~25,000 events in total — Windows Sysmon, Security, PowerShell, Defender and proxy, plus IIS access, Entra sign-in and MySQL audit logs — with realistic false positives mixed in:
  * **ClickFix core dataset** — a fake-CAPTCHA / `Win+R` intrusion chain on `WS-FIN-07`, replaying the published **ROMULUS** platform's "Route B": decimal-IP stager route, encrypted 7z archive chain from `orbitflownetwork.lol`, the ~842 MB inflated carrier, **LegionLoader** C2 (`smashshape.com` `/nfront.php`/`/nback.php`, Vivaldi user-agent) and Run/RunOnce persistence — every domain, host, route, archive password and SHA-256 is a real published indicator you can pivot on in OSINT.
  * **SideCopy / APT36 add-on** — the Pakistani APT campaigns from the Seqrite research (Apr 2024) on two government workstations, using the article's IOCs — compromised domains, AllaKore/Crimson C2s, dropped file names and MD5 hashes.
  * **Shadow copy (T1490) scenario** — ransomware preparation on an already-compromised host, plus deliberate false positives (a backup job, an IT admin).
  * **ARTEX scenario** — an agentic AI attack framework against an IIS/PHP/MySQL customer portal (`SRV-WEB-01`): application reading, fixed-rhythm password spray, forged-token login abuse, a DB-written web shell (recorded only as a `mysqld.exe` file-write — no payload), a WinRM pivot to the SQL server, and VAPOR PANDA's follow-through there: a renamed `svchost.exe` side-loading the BLOODALCHEMY loader and beaconing to its real published C2 domains (CrowdStrike, Oct 2026 — indicators only, never contacted). Attacker IPs/user-agents replay the published ARTEX IOCs (MMD-0072-2026, ThreatDefence). Clean "twin" false positives are included: an uptime monitor, an authorised vuln scan, a developer reading source maps, Web Deploy publishing PHP, and the portal shelling out to ImageMagick.
* **YARA Test Bench (`yara/`):** Containerized YARA scanner with 3 ClickFix rules tested against inert malicious and benign fixtures.
* **YARA Rules & Triage-Sweep Results (`yara/rules/`, `event.module: yara`):** `artex.yar` and `sidecopy.yar` join `clickfix.yar` (exact-hash, structural, a BLOODALCHEMY process-memory rule and one deliberately noisy `HUNT_` rule). A simulated Velociraptor YARA sweep across suspect and clean hosts is loaded into Elasticsearch — every hit carries the same path and MD5 as the Sysmon file event, so you can pivot from a match to the process that wrote the file.
* **Suricata IDS Logs (`suricata/rules/`, `event.module: suricata`):** 26 custom Suricata 7 rules for all three scenarios (`bsideslab.rules`) and the EVE logs two sensors would have produced — `http`, `tls`, `dns`, `flow` and `alert` records derived from the lab's own traffic, so alerts line up with the host telemetry. Noisy INFO/SCAN rules fire on the false positives too.
* **Threat-Intel Index (`bsideslab-intel`):** The IOCs of all three scenarios in ECS `threat.indicator` format (feed, confidence, TLP, `no-auto-block` tags for shared proxies), with its own Kibana data view — ready for an Indicator Match rule.
* **Sigma Rules (`sigma/`):** 5 detection rules covering RunMRU execution, Explorer download cradles, FileFix browser-spawned shells, browser credential store access, and shadow copy deletion (T1490 ransomware prep), plus 8 ARTEX rules (`artex_*.yml`): canary probes, forged auth tokens, agent user-agents, a database engine writing a web script, a web service spawning shells, probe-account creation, `svchost.exe` running outside System32, and an unsigned DLL side-loaded into it.
* **All-in-One Installers:** `setup-lab.ps1` (Windows) and `setup-lab.sh` (Linux/macOS) — prerequisite checks, stack startup, dataset loading, and YARA verification in one command.

---

## Prerequisites

* **OS:** Windows 10/11 (PowerShell) **or** Linux/macOS (bash)
* **Docker:** Docker Desktop on Windows; Docker Engine + compose plugin on Linux (`setup-lab.sh` can install it via `get.docker.com` if missing)
* **RAM:** At least **6 GB free RAM** recommended (Elasticsearch + Kibana)
* **Disk:** At least **10 GB free disk space** (for Docker images and index data)
* **Git:** Installed to clone this repository

---

## Quick Start (All-in-One Setup)

**Windows** — open **PowerShell** and run:

```powershell
git clone https://github.com/romit-on/Bsides-Kolkata_Practical-Threat-Hunting-Detection-Engineering.git
cd Bsides-Kolkata_Practical-Threat-Hunting-Detection-Engineering
powershell -ExecutionPolicy Bypass -File .\setup-lab.ps1
```

**Linux / macOS** — open a terminal and run:

```bash
git clone https://github.com/romit-on/Bsides-Kolkata_Practical-Threat-Hunting-Detection-Engineering.git
cd Bsides-Kolkata_Practical-Threat-Hunting-Detection-Engineering
bash setup-lab.sh
```

Both installers check prerequisites, start Elasticsearch and Kibana, load all
the scenario packs, run the YARA test bench, and print your Kibana
credentials at the end.

After setup, open **http://localhost:5601**, log in as `elastic` with the
password from your `.env` file, select the **BsidesLab** data view (index
`bsideslab`) in Discover, and set the time range to **Last 7 days**. The
threat-intel exercises use the **BsidesLab Intel** data view (`bsideslab-intel`).

**Upgrading from the earlier `clickfix-lab` version?** The index, data view
and Compose project were renamed to `bsideslab`. Remove the old stack once
before running the installer (this deletes only the old lab's data):

```
docker compose -p clickfix-lab down -v
docker rm -f cf-es cf-kibana
```

---

## Sharing the Lab on Your Network

By default the stack binds to `127.0.0.1` (localhost only). To let other
machines reach Kibana (e.g. students' laptops on the workshop Wi-Fi), add this
line to `.env` before running the installer:

```
BIND_IP=0.0.0.0
```

or bind to a single interface with `BIND_IP=192.168.1.10`. Login is still
required (`elastic` + your `ELASTIC_PASSWORD`).

**Already running the lab?** No reset needed — switch the binding live:

```bash
echo "BIND_IP=0.0.0.0" >> .env      # .env was created by the installer
docker compose up -d es kibana       # recreates just those two containers
```

All datasets survive (they live in the `esdata` volume, not the containers);
only the port mapping changes. To go back to localhost-only, remove the
`BIND_IP` line from `.env` and run `docker compose up -d es kibana` again.
If Docker briefly reports "ports are not available" during the switch, wait
~15 seconds and re-run the same command.

---

## Reloading Datasets Individually

```bash
docker compose run --rm --build generator                                    # ClickFix core (rebuilds the index)
docker compose run --rm --build generator python -u generate_sidecopy.py     # SideCopy/APT36 (appends)
docker compose run --rm --build generator python -u generate_shadowcopy.py   # Shadow copy T1490 (appends)
docker compose run --rm --build generator python -u generate_artex.py        # ARTEX scenario (appends)
docker compose run --rm --build generator python -u generate_suricata.py     # Suricata logs (run after the scenarios)
docker compose run --rm --build generator python -u generate_yara.py         # YARA sweep results
docker compose run --rm --build generator python -u generate_intel.py        # threat-intel index (bsideslab-intel)
```

The Suricata generator reads the traffic already in the index, so run it after
the scenario packs — and again if you rebuild the ClickFix core dataset (which
recreates the index). The Suricata and YARA generators replace their own
previous output, so re-running them is safe.

---

## Stopping / Resetting

```bash
docker compose stop          # stop the lab, keep all data
docker compose down          # remove containers, keep the data volume
docker compose down -v       # full wipe (fresh reset)
```
