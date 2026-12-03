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
    "clickfix": {"name": "BsidesLab ClickFix (fictitious)", "provider": "BsidesLab workshop",
                 "reference": "Lab-only indicators (.example domains, RFC 5737 addresses)"},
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
    # ClickFix - fictitious lab infrastructure
    for dom, ip, role, conf in ((C2[0], C2[1], "stage-2 and implant C2", "High"),
                                (EXFIL[0], EXFIL[1], "exfiltration endpoint", "High"),
                                (LURE[0], LURE[1], "fake CAPTCHA lure host", "High"),
                                (NEWS[0], NEWS[1], "compromised news site injecting the lure", "Low")):
        ind("clickfix", "domain-name", dom, conf, f"ClickFix {role}")
        ind("clickfix", "ipv4-addr", ip, conf, f"ClickFix {role}",
            tags=("no-auto-block",) if conf == "Low" else ())
    for path in ("/s.ps1", "/b/syncsvc.bin"):
        ind("clickfix", "url", f"http://{C2[0]}{path}", "High", "ClickFix payload URL", mitre=["T1105"])
    ind("clickfix", "file", sha(f"implant-{SEED}"), "High", "syncsvc.exe implant (SHA-256)", mitre=["T1547.001"])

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
