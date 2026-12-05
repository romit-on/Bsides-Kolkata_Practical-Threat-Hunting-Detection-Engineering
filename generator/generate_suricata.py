#!/usr/bin/env python3
"""Suricata EVE logs for all three attack scenarios (BsidesLab index).

Run AFTER the scenario packs (ClickFix, SideCopy/APT36, ARTEX). It reads the
network-visible records already in the index - proxy, IIS access, Sysmon
network (3) and DNS (22) events - and writes what two Suricata 7 sensors would
have logged for that traffic:

  suricata-edge  internet egress           (ClickFix, SideCopy/APT36, exfil)
  suricata-dmz   decrypted mirror behind the portal's WAF, plus DMZ->internal
                 traffic                   (ARTEX)

Output (event.module: suricata, appended to the lab index):
  event_type http / tls / dns / flow   protocol metadata for each session
  event_type alert                     one per rule hit, same flow_id

Alerts come from the rules in suricata/rules/bsideslab.rules. Each rule's
logic is mirrored below (RULES) and applied to the real lab traffic, so alert
times, hosts and flows line up exactly with the Sysmon / proxy / IIS events.
Threshold settings (limit, by_src) are honoured. Background traffic is
sampled to keep the lab light; every flow that triggers a rule or touches
attacker infrastructure is kept.

Re-running is safe: existing suricata documents are deleted first. If you
rebuild the ClickFix core dataset (which recreates the index), run this again.
"""
import ipaddress
import re
from datetime import datetime, timedelta

from lab_common import *  # noqa: F401,F403
from lab_common import C2, EXFIL, LURE, NEWS
from generate import http
from generate_sidecopy import load_append, SIDE_DOM, SIDE_IP, AK_C2_IP, AK_C2_HOST, CR_C2_IP
from generate_artex import OPS_HOST, SPRAY_IP, KR_PROXIES, WEBHOOK, WEBHOOK_IP, WEB, BA_C2

HOME_NET = [ipaddress.ip_network("10.10.0.0/16"), ipaddress.ip_network("172.16.10.0/24")]
HTTP_SERVERS = {WEB["ip"]}
DNS_SERVER = "10.10.10.5"
RULESET = "bsideslab.rules"

# flows touching these addresses are always kept (never sampled away)
ATTACK_IPS = {C2[1], EXFIL[1], LURE[1], NEWS[1], SIDE_IP, AK_C2_IP, CR_C2_IP,
              OPS_HOST, SPRAY_IP, WEBHOOK_IP, *KR_PROXIES, *(ip for _, ip in BA_C2)}
ATTACK_DOMAINS = {C2[0], EXFIL[0], LURE[0], NEWS[0], SIDE_DOM, AK_C2_HOST, WEBHOOK, *(d for d, _ in BA_C2)}
SAMPLE = {"proxy": 0.30, "iis": 0.35, "dns": 0.20}

CLASS = {"trojan-activity": "A Network Trojan was detected",
         "command-and-control": "Malware Command and Control Activity Detected",
         "policy-violation": "Potential Corporate Privacy Violation",
         "attempted-recon": "Attempted Information Leak",
         "web-application-attack": "Web Application Attack",
         "attempted-admin": "Attempted Administrator Privilege Gain",
         "misc-activity": "Misc activity"}


def home(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in HOME_NET)


def ua(r):
    return r.get("ua") or ""


def uri(r):
    return r.get("uri") or ""


def ext_to_web(r):
    return r["proto"] == "http" and not home(r["src"]) and r["dst"] in HTTP_SERVERS


def to_web(r):
    return r["proto"] == "http" and r["dst"] in HTTP_SERVERS


def egress(r, proto):
    return r["proto"] == proto and home(r["src"]) and not home(r["dst"])


SENSITIVE = re.compile(r"/(\.git/config|\.env|web\.config(\.bak)?|backup/[^/]*\.zip|backup\.zip)$")
SHELL_RE = re.compile(r"/zzartx\d+\.php", re.I)
BA_RE = re.compile(r"(^|\.)(nginxmysql\.com|sqlserver-sqlite\.com|ddduuuppp\.com)$", re.I)
BARE_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$")
PAYLOAD_EXT = re.compile(r"\.(exe|dll|bin|scr|ps1)$", re.I)

# sid: (msg, classtype, priority, scenario, mitre, threshold_seconds or None, matcher)
RULES = {
    # ClickFix / ROMULUS / LegionLoader
    9000001: ("BSIDESLAB CLICKFIX PowerShell UA fetching a ROMULUS /s/<token> stager", "trojan-activity", 1,
              "clickfix", "T1059.001", None,
              lambda r: egress(r, "http") and "WindowsPowerShell/" in ua(r) and uri(r).startswith("/s/")),
    9000002: ("BSIDESLAB CLICKFIX ROMULUS Route B archive fetch TLS to orbitflownetwork.lol", "trojan-activity", 1,
              "clickfix", "T1105", None,
              lambda r: egress(r, "tls") and (r.get("sni") or "").lower().endswith("orbitflownetwork.lol")),
    9000003: ("BSIDESLAB CLICKFIX LegionLoader C2 TLS to smashshape.com (POST /nfront.php)", "command-and-control", 2,
              "clickfix", "T1071.001", 600,
              lambda r: egress(r, "tls") and (r.get("sni") or "").lower().endswith("smashshape.com")),
    9000004: ("BSIDESLAB POLICY Large outbound TLS upload (client sent more than 10 MB)", "policy-violation", 2,
              "clickfix", "T1041", 3600,
              lambda r: egress(r, "tls") and r.get("cbytes", 0) > 10_000_000),
    # SideCopy / APT36
    9000011: ("BSIDESLAB SIDECOPY TLS to compromised HTA staging host revivelife.in", "trojan-activity", 1,
              "sidecopy", "T1218.005", None,
              lambda r: egress(r, "tls") and (r.get("sni") or "").lower().endswith("revivelife.in")),
    9000012: ("BSIDESLAB SIDECOPY AllaKore RAT C2 session to 164.68.102.44", "command-and-control", 1,
              "sidecopy", "T1571", 3600,
              lambda r: r["proto"] == "tcp" and home(r["src"]) and r["dst"] == AK_C2_IP and r["dport"] in (6663, 9828)),
    9000013: ("BSIDESLAB APT36 Crimson RAT C2 port probe to 204.44.124.134", "command-and-control", 1,
              "apt36", "T1571", 3600,
              lambda r: r["proto"] == "tcp" and home(r["src"]) and r["dst"] == CR_C2_IP
              and r["dport"] in (9149, 15597, 18518, 26791, 28329)),
    9000014: ("BSIDESLAB SIDECOPY DNS lookup of AllaKore C2 host vmi1701584.contaboserver.net", "trojan-activity", 1,
              "sidecopy", "T1071.004", None,
              lambda r: r["proto"] == "dns" and "vmi1701584.contaboserver.net" in (r.get("qname") or "").lower()),
    # ARTEX
    9000101: ("BSIDESLAB ARTEX baseline canary request /zzz-nonexistent-xyz123", "attempted-recon", 1,
              "artex", "T1595.003", None, lambda r: ext_to_web(r) and "/zzz-nonexistent-xyz123" in uri(r)),
    9000102: ("BSIDESLAB ARTEX X-ARTX-KEY request header", "web-application-attack", 1,
              "artex", "T1505.003", None,
              lambda r: ext_to_web(r) and any(h.lower() == "x-artx-key" for h in r.get("headers", {}))),
    9000103: ("BSIDESLAB ARTEX unsigned alg:none JWT presented", "web-application-attack", 1,
              "artex", "T1606.001", None, lambda r: ext_to_web(r) and "eyJhbGciOiJub25lIn0" in uri(r)),
    9000104: ("BSIDESLAB ARTEX forged OAuth callback state=notvalidb64!!", "web-application-attack", 1,
              "artex", "T1190", None, lambda r: ext_to_web(r) and "state=notvalidb64!!" in uri(r)),
    9000105: ("BSIDESLAB ARTEX agent user-agent (artex-*)", "attempted-recon", 1,
              "artex", "T1595.003", 600, lambda r: ext_to_web(r) and "artex" in ua(r).lower()),
    9000106: ("BSIDESLAB ARTEX spa-api-recon crawler user-agent", "attempted-recon", 1,
              "artex", "T1595.003", 600, lambda r: ext_to_web(r) and "spa-api-recon" in ua(r).lower()),
    9000107: ("BSIDESLAB ARTEX scopeweaver user-agent", "attempted-recon", 1,
              "artex", "T1595.003", 600, lambda r: ext_to_web(r) and "scopeweaver" in ua(r).lower()),
    9000108: ("BSIDESLAB ARTEX norma/0.4 page-reader user-agent (shared library, noisy)", "attempted-recon", 3,
              "artex", "T1595.003", 3600, lambda r: ext_to_web(r) and ua(r).startswith("norma/0.4")),
    9000109: ("BSIDESLAB ARTEX web shell request zzartx<n>.php", "web-application-attack", 1,
              "artex", "T1505.003", None, lambda r: ext_to_web(r) and bool(SHELL_RE.search(uri(r)))),
    9000110: ("BSIDESLAB ARTEX SSRF probe pointing at an OAST callback domain", "web-application-attack", 2,
              "artex", "T1190", None, lambda r: ext_to_web(r) and "oast.me" in uri(r).lower()),
    9000111: ("BSIDESLAB POLICY outbound TLS to request-capture service webhook.site", "policy-violation", 2,
              "artex", "T1567", None,
              lambda r: egress(r, "tls") and (r.get("sni") or "").lower().endswith("webhook.site")),
    9000112: ("BSIDESLAB ARTEX WinRM from DMZ web tier to internal network", "attempted-admin", 1,
              "artex", "T1021.006", 600,
              lambda r: r["proto"] == "tcp" and r["src"] in HTTP_SERVERS and home(r["dst"])
              and r["dport"] in (5985, 5986)),
    9000113: ("BSIDESLAB ARTEX/VAPOR PANDA DNS lookup of BLOODALCHEMY C2 domain", "trojan-activity", 1,
              "artex", "T1071.004", None,
              lambda r: r["proto"] == "dns" and bool(BA_RE.search(r.get("qname") or ""))),
    9000114: ("BSIDESLAB ARTEX/VAPOR PANDA TLS to BLOODALCHEMY C2 domain", "command-and-control", 1,
              "artex", "T1071.001", 3600,
              lambda r: egress(r, "tls") and bool(BA_RE.search(r.get("sni") or ""))),
    9000115: ("BSIDESLAB POLICY curl downloading an executable or DLL from a bare IP address", "policy-violation", 2,
              "artex", "T1105", None,
              lambda r: egress(r, "http") and ua(r).startswith("curl/") and bool(BARE_IP.match(r.get("host") or ""))
              and bool(PAYLOAD_EXT.search(uri(r)))),
    # generic INFO / SCAN (noisy on purpose)
    9000201: ("BSIDESLAB INFO JavaScript source map requested", "misc-activity", 3,
              "generic", None, None, lambda r: to_web(r) and uri(r).endswith(".js.map")),
    9000202: ("BSIDESLAB INFO OpenAPI/Swagger specification requested", "misc-activity", 3,
              "generic", None, None,
              lambda r: to_web(r) and "/swagger/" in uri(r)
              and "format=openapi" in uri(r)[uri(r).index("/swagger/"):]),
    9000203: ("BSIDESLAB SCAN sensitive file probe (.git, .env, web.config, backup archive)", "attempted-recon", 3,
              "generic", None, 600, lambda r: to_web(r) and bool(SENSITIVE.search(uri(r)))),
}


# ---------------------------------------------------------------------------
# Read network-visible records from the index
# ---------------------------------------------------------------------------
def fetch():
    q = {"size": 2000, "sort": ["_doc"],
         "_source": ["@timestamp", "event", "source", "destination", "url", "http", "user_agent",
                     "iis", "process.name", "dns", "host", "network"],
         "query": {"bool": {"minimum_should_match": 1, "should": [
             {"terms": {"event.module": ["proxy", "iis"]}},
             {"bool": {"filter": [{"term": {"event.module": "sysmon"}},
                                  {"terms": {"event.code": ["3", "22"]}}]}}]}}}
    res = http("POST", f"{ES_URL}/{INDEX}/_search?scroll=2m", q)
    docs, sid = [], res.get("_scroll_id")
    while res["hits"]["hits"]:
        docs += [h["_source"] for h in res["hits"]["hits"]]
        res = http("POST", f"{ES_URL}/_search/scroll", {"scroll": "2m", "scroll_id": sid})
        sid = res.get("_scroll_id", sid)
    try:
        http("DELETE", f"{ES_URL}/_search/scroll", {"scroll_id": [sid]})
    except Exception:
        pass
    return docs


def ts_of(d):
    return datetime.fromisoformat(d["@timestamp"].replace("Z", "+00:00"))


def to_request(d):
    """Turn one source document into a network 'session' a sensor would see, or None."""
    ev = d.get("event", {})
    mod = ev.get("module")
    if mod == "proxy":
        u = d.get("url", {})
        full = u.get("full", "")
        path = full.split(u.get("domain", ""), 1)[-1] or "/"
        r = {"src": d["source"]["ip"], "dst": d["destination"]["ip"], "dport": d["destination"].get("port", 443),
             "cbytes": d["source"].get("bytes", 0), "sbytes": d["destination"].get("bytes", 0),
             "ua": d.get("user_agent", {}).get("original"), "sensor": "suricata-edge", "kind": "proxy"}
        if u.get("scheme") == "http":
            r.update(proto="http", uri=path, host=u.get("domain"),
                     method=d["http"]["request"]["method"], status=d["http"]["response"]["status_code"])
        else:
            r.update(proto="tls", sni=u.get("domain"))
        return r
    if mod == "iis":
        u = d.get("url", {})
        q = u.get("query")
        return {"proto": "http", "src": d["source"]["ip"], "dst": d["destination"]["ip"], "dport": 443,
                "uri": u.get("path", "/") + (f"?{q}" if q else ""), "host": u.get("domain"),
                "method": d["http"]["request"]["method"], "status": d["http"]["response"]["status_code"],
                "ua": d.get("user_agent", {}).get("original"),
                "headers": d.get("iis", {}).get("access", {}).get("request_headers", {}),
                "cbytes": d["http"]["request"].get("bytes", 0), "sbytes": d["http"]["response"].get("bytes", 0),
                "sensor": "suricata-dmz", "kind": "iis"}
    if mod == "sysmon" and ev.get("code") == "3":
        if d.get("network", {}).get("direction") != "egress":
            return None
        src, dst, port = d["source"]["ip"], d["destination"]["ip"], d["destination"]["port"]
        if not home(dst) and port not in (80, 443):
            sensor = "suricata-edge"                 # raw-TCP C2 (proxy never saw it)
        elif src in HTTP_SERVERS and home(dst) and port in (5985, 5986):
            sensor = "suricata-dmz"                  # DMZ -> internal admin protocol
        else:
            return None                              # web traffic is covered by the proxy log
        return {"proto": "tcp", "src": src, "dst": dst, "dport": port, "sensor": sensor, "kind": "tcp",
                "cbytes": rnd.randint(300, 4000), "sbytes": rnd.randint(200, 3000)}
    if mod == "sysmon" and ev.get("code") == "22":
        name = d.get("dns", {}).get("question", {}).get("name", "")
        if not name or name.endswith(FQDN):
            return None
        return {"proto": "dns", "src": d["host"]["ip"][0], "dst": DNS_SERVER, "dport": 53, "qname": name,
                "answers": d.get("dns", {}).get("resolved_ip", []), "sensor": "suricata-edge", "kind": "dns"}
    return None


# ---------------------------------------------------------------------------
# Build EVE documents
# ---------------------------------------------------------------------------
def base_doc(r, sport, flow_id, etype):
    d = {"event": {"kind": "event", "module": "suricata", "dataset": "suricata.eve",
                   "category": ["network"], "type": ["protocol", "connection"], "action": etype},
         "observer": {"name": r["sensor"], "type": "ids", "vendor": "OISF", "product": "Suricata",
                      "version": "7.0.8"},
         "agent": {"type": "filebeat", "name": r["sensor"], "version": "8.15.3"},
         "source": {"ip": r["src"], "port": sport},
         "destination": {"ip": r["dst"], "port": r["dport"]},
         "network": {"transport": "udp" if r["proto"] == "dns" else "tcp",
                     "protocol": {"http": "http", "tls": "tls", "dns": "dns"}.get(r["proto"]),
                     "community_id": f"1:{sha(f'{flow_id}')[:27]}="},
         "suricata": {"eve": {"event_type": etype, "flow_id": flow_id, "in_iface": "ens19"}}}
    if not d["network"]["protocol"]:
        d["network"].pop("protocol")
    if r["proto"] == "http":
        path, _, query = r["uri"].partition("?")
        d["url"] = {"original": r["uri"], "path": path, "domain": r.get("host")}
        if query:
            d["url"]["query"] = query
        d["http"] = {"request": {"method": r["method"]},
                     "response": {"status_code": r["status"], "bytes": r.get("sbytes", 0)}}
        if r.get("ua"):
            d["user_agent"] = {"original": r["ua"]}
        if r.get("headers"):
            d["suricata"]["eve"]["http"] = {"request_headers": [{"name": k, "value": v}
                                                                for k, v in r["headers"].items()]}
        d["destination"]["domain"] = r.get("host")
    elif r["proto"] == "tls":
        d["tls"] = {"version": "1.3", "version_protocol": "tls", "client": {"server_name": r["sni"]}}
        d["destination"]["domain"] = r["sni"]
    elif r["proto"] == "dns":
        d["dns"] = {"type": "query", "id": rnd.randint(1, 65535),
                    "question": {"name": r["qname"], "type": "A"}}
    d["source"]["bytes"] = r.get("cbytes", 0) or 0
    d["destination"]["bytes"] = r.get("sbytes", 0) or 0
    d["network"]["bytes"] = d["source"]["bytes"] + d["destination"]["bytes"]
    return d


def summary(r):
    if r["proto"] == "http":
        return f'{r["method"]} {r.get("host")}{r["uri"]} -> {r["status"]}'
    if r["proto"] == "tls":
        return f'TLS SNI {r["sni"]}'
    if r["proto"] == "dns":
        return f'DNS query {r["qname"]}'
    return f'TCP {r["src"]} -> {r["dst"]}:{r["dport"]}'


def build(source_docs):
    out = []

    def put(t, doc):
        doc["@timestamp"] = iso(t)
        out.append(doc)

    reqs = []
    for d in source_docs:
        r = to_request(d)
        if r:
            reqs.append((ts_of(d), r))
    reqs.sort(key=lambda x: x[0])

    last_alert = {}            # (sid, src) -> time of last alert, for threshold limit
    alerts_by_sid = {}
    for t, r in reqs:
        fired = []
        for sid, (msg, ct, prio, scen, mitre, thr, match) in RULES.items():
            if match(r):
                key = (sid, r["src"])
                if thr and key in last_alert and (t - last_alert[key]).total_seconds() < thr:
                    continue
                last_alert[key] = t
                fired.append(sid)
        keep = bool(fired) or r["src"] in ATTACK_IPS or r["dst"] in ATTACK_IPS \
            or r.get("qname") in ATTACK_DOMAINS or r.get("sni") in ATTACK_DOMAINS \
            or any(ip in ATTACK_IPS for ip in r.get("answers", [])) \
            or r["kind"] == "tcp" or rnd.random() < SAMPLE.get(r["kind"], 1.0)
        if not keep:
            continue
        sport = rnd.randint(49152, 65535)
        flow_id = rnd.getrandbits(50)
        t0 = t + timedelta(milliseconds=rnd.randint(5, 60))
        etype = {"http": "http", "tls": "tls", "dns": "dns", "tcp": "flow"}[r["proto"]]
        doc = base_doc(r, sport, flow_id, etype)
        if etype == "flow":
            doc["suricata"]["eve"]["flow"] = {"state": "closed", "reason": "timeout",
                                              "pkts_toserver": rnd.randint(4, 30), "pkts_toclient": rnd.randint(3, 25)}
            doc["event"]["type"] = ["connection", "end"]
        doc["message"] = f'{etype.upper()} {summary(r)}'
        put(t0, doc)
        for sid in fired:
            msg, ct, prio, scen, mitre, thr, _ = RULES[sid]
            a = base_doc(r, sport, flow_id, "alert")
            a["event"].update({"kind": "alert", "category": ["network", "intrusion_detection"],
                               "type": ["allowed"], "severity": prio})
            a["rule"] = {"id": str(sid), "name": msg, "category": CLASS[ct], "ruleset": RULESET}
            meta = {"scenario": [scen]}
            if mitre:
                meta["mitre_technique"] = [mitre]
                a["threat"] = {"framework": "MITRE ATT&CK", "technique": {"id": [mitre]}}
            a["suricata"]["eve"]["alert"] = {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1,
                                             "signature": msg, "category": CLASS[ct], "severity": prio,
                                             "metadata": meta}
            a["tags"] = [f"scenario:{scen}"]
            a["message"] = (f'[1:{sid}:1] {msg} [Classification: {CLASS[ct]}] [Priority: {prio}] '
                            f'{summary(r)}')
            put(t0 + timedelta(milliseconds=1), a)
            alerts_by_sid[sid] = alerts_by_sid.get(sid, 0) + 1
    return out, alerts_by_sid


def main():
    print(f"Suricata EVE generator  seed={SEED}  index={INDEX}")
    src = fetch()
    print(f"read {len(src)} network-visible records from the index")
    if not src:
        raise SystemExit("No source records found - load the scenario packs first.")
    out, by_sid = build(src)
    EVENTS[:] = sorted(out, key=lambda e: e["@timestamp"])
    types = {}
    for e in EVENTS:
        k = e["suricata"]["eve"]["event_type"]
        types[k] = types.get(k, 0) + 1
    print(f"built {len(EVENTS)} EVE records: {types}")
    for sid in sorted(by_sid):
        print(f"  sid {sid}: {by_sid[sid]:4d}  {RULES[sid][0]}")
    if DRY_RUN:
        print("DRY_RUN=1: nothing sent")
        return
    http("POST", f"{ES_URL}/{INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
         {"query": {"term": {"event.module": "suricata"}}})
    load_append()
    print("\nTry in Discover (KQL):  event.module:suricata and event.kind:alert")
    print("Done.")


if __name__ == "__main__":
    main()
