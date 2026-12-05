#!/usr/bin/env python3
"""Threat-intel indicator index for the threat-intelligence stage (BsidesLab).

Writes the IOCs of all three scenarios into a separate index,
`bsideslab-intel`, in ECS threat.indicator format - the shape Elastic's
Threat Intel integrations produce - and creates a Kibana data view for it.
Attendees then build an Indicator Match rule that joins the lab telemetry
(index bsideslab) against this index.

Feeds:
  BsidesLab ClickFix (fictitious)   .example domains, RFC 5737 IPs - lab-only
  Seqrite SideCopy/APT36 Apr-2024   published IOCs replayed by the SideCopy pack
  ARTEX MMD-0072-2026 / ThreatDefence  published ARTEX infrastructure

Confidence and TLP follow the source advisories. Shared proxies and VPN exits
are tagged no-auto-block: the ARTEX advisories warn that those addresses are
reused by legitimate users, which makes them hunting context, not block-list
material.

Re-running rebuilds the intel index (the lab index is not touched).
"""
import json
from datetime import timedelta

from lab_common import *  # noqa: F401,F403
from generate import http
from generate_sidecopy import (SIDE_DOM, SIDE_IP, AK_C2_IP, AK_C2_HOST, CR_C2_IP, M5, HTA1, HTA2, HTA3)
from generate_artex import OPS_HOST, SPRAY_IP, KR_PROXIES, BA_C2, BA_FILES

INTEL = INDEX + "-intel"

MAPPING = {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {
        "dynamic_templates": [{"strings": {"match_mapping_type": "string",
                                           "mapping": {"type": "keyword", "ignore_above": 2048}}}],
        "properties": {
            "@timestamp": {"type": "date"},
            "threat": {"properties": {"indicator": {"properties": {
                "ip": {"type": "ip"},
                "first_seen": {"type": "date"}, "last_seen": {"type": "date"},
                "url": {"properties": {"full": {"type": "keyword"}, "domain": {"type": "keyword"}}},
                "file": {"properties": {"hash": {"properties": {"md5": {"type": "keyword"},
                                                                 "sha256": {"type": "keyword"}}}}}}}}}}}}

FEEDS = {
    "clickfix": {"name": "ROMULUS ClickFix / LegionLoader Oct-2026",
                 "provider": "Forescout Vedere Labs; Chamindu Pushpika; ANY.RUN",
                 "reference": "https://www.forescout.com/blog/romulus-analysis-of-a-new-multi-payload-clickfix-delivery-platform/ ; "
                              "https://cham1ndux.github.io/posts/Inside-a-Romulus-Campaign/ ; "
                              "https://app.any.run/tasks/71276d44-797d-452f-b62d-9d6f7f259c59/"},
    "sidecopy": {"name": "Seqrite SideCopy/APT36 Apr-2024", "provider": "Seqrite Labs",
                 "reference": "Pakistani APTs Escalate Attacks on Indian Gov. (24 Apr 2024)"},
    "artex": {"name": "ARTEX MMD-0072-2026 / ThreatDefence", "provider": "MalwareMustDie; ThreatDefence",
              "reference": "https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html"},
    "vaporpanda": {"name": "CrowdStrike VAPOR PANDA / BLOODALCHEMY Oct-2026", "provider": "CrowdStrike",
                   "reference": "https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/"},
}


def ind(feed, itype, value, conf, desc, tags=(), tlp="CLEAR", mitre=None):
    f = FEEDS[feed]
    first = NOW - timedelta(days=rnd.randint(20, 90))
    i = {"type": itype, "confidence": conf, "description": desc, "provider": f["provider"],
         "reference": f["reference"], "marking": {"tlp": tlp},
         "first_seen": iso(first), "last_seen": iso(NOW - timedelta(days=rnd.randint(0, 6)))}
    if itype == "ipv4-addr":
        i["ip"] = value
    elif itype == "domain-name":
        i["url"] = {"domain": value}
    elif itype == "url":
        dom = value.split("/")[2]
        i["url"] = {"full": value, "domain": dom}
    elif itype == "file":
        k = "sha256" if len(value) == 64 else "md5"
        i["file"] = {"hash": {k: value}}
    e = {"event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                   "module": "threatintel", "dataset": "threatintel.bsideslab"},
         "threat": {"indicator": i, "feed": {"name": f["name"]}},
         "tags": [f"scenario:{feed}", *tags],
         "message": f"{itype} {value} ({f['name']}, {conf})"}
    if mitre:
        e["threat"]["technique"] = {"id": mitre}
    emit(NOW - timedelta(minutes=rnd.randint(1, 30)), e, "intel")


def build():
    # ROMULUS / LegionLoader - published ClickFix infrastructure (Oct 2026).
    # Real indicators from Forescout Vedere Labs, Chamindu Pushpika and the
    # referenced ANY.RUN task. The C2/archive domains are the published
    # indicators; addresses marked lab-assigned in the dataset are not listed
    # as IPs here (only the domains are authoritative).
    ind("clickfix", "domain-name", "smashshape.com", "High",
        "LegionLoader C2 (endpoints /nfront.php and /nback.php)", mitre=["T1071.001"])
    ind("clickfix", "domain-name", "orbitflownetwork.lol", "High",
        "ROMULUS Route B encrypted-archive delivery host", mitre=["T1105"])
    ind("clickfix", "domain-name", "novatrafficcore.lol", "Low",
        "Earlier observed stager URL family; direct ROMULUS link unconfirmed")
    for ip, d in (("86.109.75.7", "ROMULUS panel + /s/<token> stager routes (decimal 1450003207)"),
                  ("96.62.224.81", "ROMULUS ClickFix delivery node (Huntress Custom-GPT campaign)"),
                  ("23.94.145.8", "ROMULUS delivery host serving S412.msi (decimal 392073480)")):
        ind("clickfix", "ipv4-addr", ip, "High", f"ROMULUS {d}", mitre=["T1204.004"])
    for ip in ("151.240.151.223", "23.94.145.224", "93.152.224.118", "2.27.248.127"):
        ind("clickfix", "ipv4-addr", ip, "Medium", "ROMULUS panel host (not individually analyzed)",
            tags=("no-auto-block",))
    ind("clickfix", "url", "http://86.109.75.7/s/6c67e0336a7b", "High",
        "ROMULUS PowerShell stager route (token 6c67e0336a7b -> LegionLoader)", mitre=["T1059.001"])
    ind("clickfix", "url", "http://86.109.75.7/s/19481b28bd67", "High",
        "ROMULUS PowerShell stager route (token 19481b28bd67 -> Stardock route)")
    ind("clickfix", "url", "https://orbitflownetwork.lol/dl/J8QkZUVJgV.7z", "High",
        "ROMULUS Route B encrypted archive", mitre=["T1105"])
    ind("clickfix", "url", "https://smashshape.com/nfront.php", "High",
        "LegionLoader registration/tasking endpoint")
    ind("clickfix", "url", "https://smashshape.com/nback.php", "High",
        "LegionLoader results-reporting endpoint")
    for digest, desc, conf in (
            ("1f403ac059f172e99968ce96bd0ef1bd1981070b454e3e5d75a71368c3c8762a",
             "inflated ~842 MB carrier EXE (reloc padding; decrypts LegionLoader)", "High"),
            ("4e0941d243c0b16e9019e4f9c5eb0f6e6630af4d44d9677611917450bb2e696e",
             "LegionLoader stage-2 shellcode", "High"),
            ("2e3d378d6a842af2404dfcd1dcbfc0df84b01b799b2c8270ddbfe5eb18837762",
             "LegionLoader stage-3 final PE", "High"),
            ("3b074d6f9bc399fbb1362aeb6ffe1e02013f10e8fa095fc2b3381d8cec270435",
             "J8QkZUVJgV.7z outer encrypted archive", "High"),
            ("4e2955f5f5861a51c07fe386d782a3872cfe1c9e750295daa94626f2bd97d84a",
             "CarJqRHyOtBu3mI.7z nested encrypted archive", "High"),
            ("6147d56b5e35d6435d83adb49908c40a97520a0c3379121104816e37cbd1df28",
             "ROMULUS Route A PowerShell staging script", "High"),
            ("62ca523863337ac5d6b1c4d9ae262d1b2eb7dd9ca764b702ef719c84b2437a39",
             "ROMULUS Route B PowerShell staging script", "High"),
            ("91a22cf3154944897cbcaffc7d20d4596e972d280ee134197d41d8d8eefb0fe2",
             "ROMULUS Route A trojanized MSI (IconEdit2Turb.msi)", "High"),
            ("22869e3326fe1de011cd500e666769027126c5c440b76837baf55139f30094e4",
             "DeElevate64.exe legitimate Stardock host (sideload chain)", "Low")):
        ind("clickfix", "file", digest, conf, f"ROMULUS/LegionLoader {desc}",
            mitre=["T1027.001"] if "inflated" in desc else None)

    # SideCopy / APT36 - Seqrite, Apr 2024
    ind("sidecopy", "domain-name", SIDE_DOM, "High", "Compromised site hosting SideCopy HTA stagers", mitre=["T1218.005"])
    ind("sidecopy", "ipv4-addr", SIDE_IP, "Medium", f"Hosting IP of {SIDE_DOM} (shared hosting)", tags=("no-auto-block",))
    for dom in ("smokeworld.in", "vparking.online", "juichangchi.online"):
        ind("sidecopy", "domain-name", dom, "High", "SideCopy staging domain")
    for u in (HTA1, HTA2, HTA3):
        ind("sidecopy", "url", u, "High", "SideCopy stager URL", mitre=["T1218.005"])
    ind("sidecopy", "ipv4-addr", AK_C2_IP, "High", "AllaKore RAT C2 (ports 6663, 9828)", mitre=["T1571"])
    ind("sidecopy", "domain-name", AK_C2_HOST, "High", "AllaKore RAT C2 host name")
    ind("sidecopy", "ipv4-addr", CR_C2_IP, "High", "APT36 Crimson RAT C2 (5 ports)", mitre=["T1571"])
    for name, md5 in M5.items():
        if name != "decoy":
            ind("sidecopy", "file", md5, "High", f"SideCopy/APT36 sample {name} (MD5)")
    ind("sidecopy", "file", M5["decoy"], "Low", "Decoy PDF shown to the victim (benign content)")

    # ARTEX - published infrastructure
    ind("artex", "ipv4-addr", OPS_HOST, "Medium", "ARTEX operator host (open directory with CLAUDE.md)",
        mitre=["T1595.003"])
    ind("artex", "ipv4-addr", SPRAY_IP, "High", "ARTEX password-spray source", mitre=["T1110.003"])
    for ip, d in (("144.172.64.128", "app-only sign-in sweep"), ("144.172.64.60", "Graph reconnaissance")):
        ind("artex", "ipv4-addr", ip, "High", f"ARTEX {d}")
    for ip in KR_PROXIES:
        ind("artex", "ipv4-addr", ip, "Low", "Shared proxy used by ARTEX operators (KR campaign) - do not auto-block",
            tags=("no-auto-block", "shared-proxy"))
    for ip in ("178.16.54.129", "199.19.77.84", "207.5.195.93", "104.194.150.21", "167.88.172.97"):
        ind("artex", "ipv4-addr", ip, "Medium", "ARTEX-associated infrastructure (hosting, may be reassigned)")
    ind("artex", "domain-name", "artex.lol", "Medium", "ARTEX console / staging domain family")
    ind("artex", "domain-name", "xcai.pro", "Medium", "LLM API reseller used by ARTEX operators")

    # VAPOR PANDA follow-through after ARTEX access - BLOODALCHEMY (CrowdStrike)
    for dom, ip in BA_C2:
        ind("vaporpanda", "domain-name", dom, "High", "BLOODALCHEMY C2 domain", tags=("scenario:artex",),
            mitre=["T1071.001"])
        ind("vaporpanda", "ipv4-addr", ip, "High", f"BLOODALCHEMY C2 ({dom})", tags=("scenario:artex",))
    for name, digest, _ in BA_FILES:
        ind("vaporpanda", "file", digest, "High", f"BLOODALCHEMY {name} (SHA-256)", tags=("scenario:artex",),
            mitre=["T1574.002"])


def main():
    print(f"Threat-intel generator  seed={SEED}  index={INTEL}")
    build()
    EVENTS[:] = sorted(EVENTS, key=lambda e: e["@timestamp"])
    by = {}
    for e in EVENTS:
        k = (e["threat"]["feed"]["name"], e["threat"]["indicator"]["type"])
        by[k] = by.get(k, 0) + 1
    print(f"built {len(EVENTS)} indicators")
    for (feed, t), n in sorted(by.items()):
        print(f"  {n:3d}  {t:12} {feed}")
    if DRY_RUN:
        print("DRY_RUN=1: nothing sent")
        return
    http("DELETE", f"{ES_URL}/{INTEL}", ok404=True)
    http("PUT", f"{ES_URL}/{INTEL}", MAPPING)
    body = "".join('{"index":{}}\n' + json.dumps(e, ensure_ascii=False) + "\n" for e in EVENTS)
    res = http("POST", f"{ES_URL}/{INTEL}/_bulk?refresh=true", body.encode("utf-8"), "application/x-ndjson")
    if res.get("errors"):
        bad = next(item["index"] for item in res["items"] if "error" in item["index"])
        raise RuntimeError(f"bulk indexing failed: {json.dumps(bad)[:600]}")
    print("documents in", INTEL, ":", http("GET", f"{ES_URL}/{INTEL}/_count")["count"])
    body = {"data_view": {"id": INTEL, "title": INTEL, "name": "BsidesLab Intel",
                          "timeFieldName": "@timestamp"}, "override": True}
    try:
        http("POST", f"{KIBANA_URL}/api/data_views/data_view", body, headers={"kbn-xsrf": "true"})
        print(f"Kibana data view 'BsidesLab Intel' ({INTEL}) is ready")
    except Exception as exc:
        print(f"Could not create the intel data view ({exc}); create it by hand.")
    print("Done.")


if __name__ == "__main__":
    main()
