import json
import re
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from packaging.version import InvalidVersion, Version
import requests

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
ADVISORIES_PATH = DATA_DIR / "fortios_advisories.json"
VENDOR_ADVISORIES_DIR = DATA_DIR / "advisories"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

DEFAULT_BRANCHES = {
    "6.0": {"eos": "2022-09-29", "status": "EoS"},
    "6.2": {"eos": "2023-09-28", "status": "EoS"},
    "6.4": {"eos": "2024-09-30", "status": "EoS"},
    "7.0": {"eos": "2025-09-30", "status": "EoS"},
    "7.2": {"eos": "2026-09-30", "status": "EoS"},
    "7.4": {"eos": "2027-09-30", "status": "Suportada"},
    "7.6": {"eos": "2028-11-30", "status": "Suportada"},
    "8.0": {"eos": "2030-03-31", "status": "Suportada"},
}

VENDOR_DEFAULT_BRANCHES: dict[str, dict[str, dict[str, str]]] = {
    "fortigate": DEFAULT_BRANCHES,
    "paloalto": {
        "9.1": {"eos": "2024-05-31", "status": "EoS"},
        "10.0": {"eos": "2022-07-16", "status": "EoS"},
        "10.1": {"eos": "2025-08-31", "status": "EoS"},
        "10.2": {"eos": "2026-08-31", "status": "EoS"},
        "11.0": {"eos": "2024-11-17", "status": "EoS"},
        "11.1": {"eos": "2027-05-03", "status": "Suportada"},
        "11.2": {"eos": "2028-04-30", "status": "Suportada"},
    },
    "cisco_asa": {
        "9.8": {"eos": "2022-08-31", "status": "EoS"},
        "9.12": {"eos": "2024-05-31", "status": "EoS"},
        "9.14": {"eos": "2024-09-30", "status": "EoS"},
        "9.16": {"eos": "2026-06-30", "status": "EoS"},
        "9.18": {"eos": "2027-05-31", "status": "Suportada"},
        "9.20": {"eos": "2028-05-31", "status": "Suportada"},
        "9.22": {"eos": "2029-05-31", "status": "Suportada"},
    },
    "pfsense": {
        "2.5": {"eos": "2022-02-14", "status": "EoS"},
        "2.6": {"eos": "2023-06-28", "status": "EoS"},
        "2.7": {"eos": "2026-12-31", "status": "Suportada"},
        "23.05": {"eos": "2024-05-31", "status": "EoS"},
        "23.09": {"eos": "2025-05-31", "status": "EoS"},
        "24.03": {"eos": "2026-05-31", "status": "EoS"},
        "24.11": {"eos": "2027-11-30", "status": "Suportada"},
    },
    "opnsense": {
        "23.7": {"eos": "2024-07-31", "status": "EoS"},
        "24.1": {"eos": "2025-01-31", "status": "EoS"},
        "24.7": {"eos": "2025-07-31", "status": "EoS"},
        "25.1": {"eos": "2026-01-31", "status": "EoS"},
        "25.7": {"eos": "2026-07-31", "status": "EoS"},
        "26.1": {"eos": "2027-01-31", "status": "Suportada"},
        "26.7": {"eos": "2027-07-31", "status": "Suportada"},
    },
    "mikrotik": {
        "6.48": {"eos": "2025-12-31", "status": "EoS"},
        "6.49": {"eos": "2026-12-31", "status": "Suportada"},
        "7.12": {"eos": "2025-12-31", "status": "EoS"},
        "7.14": {"eos": "2026-06-30", "status": "EoS"},
        "7.15": {"eos": "2026-12-31", "status": "Suportada"},
        "7.16": {"eos": "2027-12-31", "status": "Suportada"},
        "7.17": {"eos": "2028-06-30", "status": "Suportada"},
        "7.18": {"eos": "2028-12-31", "status": "Suportada"},
    },
    "sophos": {
        "18.5": {"eos": "2024-06-30", "status": "EoS"},
        "19.0": {"eos": "2025-03-31", "status": "EoS"},
        "19.5": {"eos": "2025-06-30", "status": "EoS"},
        "20.0": {"eos": "2026-12-31", "status": "Suportada"},
        "21.0": {"eos": "2028-06-30", "status": "Suportada"},
    },
    "sonicwall": {
        "6.5": {"eos": "2025-12-31", "status": "EoS"},
        "7.0": {"eos": "2027-12-31", "status": "Suportada"},
        "7.1": {"eos": "2028-12-31", "status": "Suportada"},
    },
}

VENDOR_NVD_SPECS: dict[str, dict] = {
    "fortigate": {
        "os_name": "FortiOS",
        "cpe_match": "cpe:2.3:o:fortinet:fortios",
        "cpe_tokens": ["fortinet:fortios"],
        "cpe_product_exact": {"fortios"},
        "keyword": "FortiOS",
        "kev_terms": ["fortinet", "fortios"],
        "advisory_re": r"(FG-IR-\d{2}-\d{3,5})",
        "max_major": 15,
        "max_minor": 20,
    },
    "paloalto": {
        "os_name": "PAN-OS",
        "cpe_match": "cpe:2.3:o:paloaltonetworks:pan-os",
        "cpe_tokens": ["paloaltonetworks:pan-os"],
        "cpe_product_exact": {"pan-os"},
        "keyword": "PAN-OS",
        "kev_terms": ["palo alto", "pan-os"],
        "advisory_re": r"(PAN-SA-\d{4}-\d{4}|CVE-\d{4}-\d+)",
        "max_major": 20,
        "max_minor": 20,
    },
    "cisco_asa": {
        "os_name": "Cisco ASA",
        "cpe_match": "cpe:2.3:o:cisco:adaptive_security_appliance_software",
        "cpe_tokens": ["cisco:adaptive_security_appliance_software"],
        "cpe_product_exact": {"adaptive_security_appliance_software"},
        "keyword": "Cisco Adaptive Security Appliance",
        "kev_terms": ["cisco", "adaptive security appliance"],
        "advisory_re": r"(cisco-sa-[a-z0-9\-]+)",
        "max_major": 20,
        "max_minor": 30,
    },
    "pfsense": {
        "os_name": "pfSense",
        "cpe_match": "cpe:2.3:a:netgate:pfsense",
        "cpe_tokens": ["netgate:pfsense", "pfsense:pfsense"],
        "cpe_product_exact": {"pfsense"},
        "keyword": "pfSense",
        "kev_terms": ["pfsense", "netgate"],
        "advisory_re": r"(pfSense-SA-\d{2}_\d{2})",
        "max_major": 35,
        "max_minor": 30,
    },
    "opnsense": {
        "os_name": "OPNsense",
        "cpe_match": "cpe:2.3:a:opnsense:opnsense",
        "cpe_tokens": ["opnsense:opnsense"],
        "cpe_product_exact": {"opnsense"},
        "keyword": "OPNsense",
        "kev_terms": ["opnsense"],
        "advisory_re": r"(OPNsense-SA-\d{2}:\d{2})",
        "max_major": 35,
        "max_minor": 30,
    },
    "mikrotik": {
        "os_name": "RouterOS",
        "cpe_match": "cpe:2.3:o:mikrotik:routeros",
        "cpe_tokens": ["mikrotik:routeros"],
        "cpe_product_exact": {"routeros"},
        "keyword": "MikroTik RouterOS",
        "kev_terms": ["mikrotik", "routeros"],
        "advisory_re": r"(CVE-\d{4}-\d+)",
        "max_major": 15,
        "max_minor": 99,
    },
    "sophos": {
        "os_name": "SFOS",
        "cpe_match": "cpe:2.3:o:sophos:sfos",
        "cpe_tokens": ["sophos:sfos", "sophos:xg_firewall_firmware", "sophos:firewall"],
        "cpe_product_exact": {"sfos", "xg_firewall_firmware", "firewall"},
        "keyword": "Sophos Firewall",
        "kev_terms": ["sophos", "sfos"],
        "advisory_re": r"(SOPHOS-SA-\d{4}-\d{3,5})",
        "max_major": 30,
        "max_minor": 20,
    },
    "sonicwall": {
        "os_name": "SonicOS",
        "cpe_match": "cpe:2.3:o:sonicwall:sonicos",
        "cpe_tokens": ["sonicwall:sonicos"],
        "cpe_product_exact": {"sonicos"},
        "keyword": "SonicOS",
        "kev_terms": ["sonicwall", "sonicos"],
        "advisory_re": r"(SNWLID-\d{4}-\d{4})",
        "max_major": 15,
        "max_minor": 20,
    },
}


def get_advisories_path(vendor_id: str = "fortigate") -> Path:
    vid = (vendor_id or "fortigate").strip().lower()
    if vid == "fortigate":
        return ADVISORIES_PATH
    return VENDOR_ADVISORIES_DIR / f"{vid}_advisories.json"


# Produtos Fortinet distintos do FortiOS usados para delimitar segmentos de descrição
_DESC_STOP_RE = re.compile(
    r"\b(?:"
    r"may\s+allow|allows?|could\s+allow|can\s+allow|is\s+vulnerable|contains?|has\s+a|suffers?|"
    r"fortiproxy|fortipam|fortiswitch|fortiswitchmanager|fortimanager|fortianalyzer|"
    r"fortiweb|fortimail|forticlient|fortinac|fortisase|fortivoice|fortiadc|"
    r"fortiauthenticator|fortirecorder|fortiportal|fortidac|fortiisolator|fortisiem|"
    r"fortisoar|fortitester|fortidlp|fortiedr|fortindr|fortideceptor|forticamera|"
    r"fortiap|fortiextender|fortiwlc|fortiwan|fortiddos|fortisandbox|fortigslb|"
    r"fortitoken|forticwp|forticore|forticloud"
    r")\b",
    re.I,
)


def _clean_vendor_semver(ver: str | None, max_major: int = 15, max_minor: int = 20) -> str | None:
    """Normaliza uma versão para 'X.Y.Z' válida, rejeitando versões espúrias."""
    if not ver:
        return None
    s = str(ver).strip()
    # Cisco ASA estilo 9.16(4)
    m_asa = re.search(r"(\d+)\.(\d+)\((\d+)\)", s)
    if m_asa:
        maj, minor, patch = int(m_asa.group(1)), int(m_asa.group(2)), int(m_asa.group(3))
        if 1 <= maj <= max_major and 0 <= minor <= max_minor and 0 <= patch <= 999:
            return f"{maj}.{minor}.{patch}"
    m3 = re.search(r"(\d+)\.(\d+)\.(\d+)", s)
    if m3:
        maj, minor, patch = int(m3.group(1)), int(m3.group(2)), int(m3.group(3))
        if 1 <= maj <= max_major and 0 <= minor <= max_minor and 0 <= patch <= 999:
            return f"{maj}.{minor}.{patch}"
        return None
    m2 = re.fullmatch(r"v?(\d+)\.(\d+)", s, re.I)
    if m2:
        maj, minor = int(m2.group(1)), int(m2.group(2))
        if 1 <= maj <= max_major and 0 <= minor <= max_minor:
            return f"{maj}.{minor}.0"
    return None


def _clean_fortios_semver(ver: str | None) -> str | None:
    return _clean_vendor_semver(ver, max_major=15, max_minor=20)


def _next_patch(ver: str) -> str:
    parts = [int(x) for x in ver.split(".")]
    return f"{parts[0]}.{parts[1]}.{parts[2] + 1}"


def _prev_patch(ver: str) -> str | None:
    parts = [int(x) for x in ver.split(".")]
    if parts[2] > 0:
        return f"{parts[0]}.{parts[1]}.{parts[2] - 1}"
    return None


def _branch_tuple(ver: str) -> tuple[int, int]:
    parts = [int(x) for x in ver.split(".")]
    return (parts[0], parts[1])


def _is_cross_branch(ranges: list[dict]) -> bool:
    for r in ranges:
        v_min = r.get("min")
        v_upper = r.get("end_excluding") or r.get("max")
        if not v_min or not v_upper:
            continue
        if v_min == "0.0.0":
            return True
        if _branch_tuple(v_min) != _branch_tuple(v_upper):
            return True
    return False


def _infer_module(description: str) -> str:
    d = (description or "").lower()
    if any(k in d for k in ("ssl-vpn", "ssl vpn", "sslvpn", "globalprotect", "anyconnect", "webvpn", "openvpn")):
        return "ssl_vpn"
    if any(k in d for k in ("fgfmd", "fgfm ", "fgfm)", "fgfm.", "fortimanager protocol")):
        return "fgfm"
    if any(
        k in d
        for k in (
            "administrative interface",
            "management interface",
            "web-based management",
            "webgui",
            "node.js websocket",
            "https management",
            "gui management",
            "asdm",
            "winbox",
        )
    ):
        return "wan_mgmt"
    return "any"


def _extract_advisory_info(cve_item: dict, vendor_id: str = "fortigate") -> tuple[str, str]:
    spec = VENDOR_NVD_SPECS.get(vendor_id, VENDOR_NVD_SPECS["fortigate"])
    pat = spec.get("advisory_re", r"(FG-IR-\d{2}-\d{3,5})")
    for ref in cve_item.get("references", []):
        url = ref.get("url", "")
        m = re.search(pat, url, re.I)
        if m:
            adv_id = m.group(1)
            if vendor_id == "fortigate":
                adv_id = adv_id.upper()
            return adv_id, url
    # Fallback para link principal do vendor se disponível
    for ref in cve_item.get("references", []):
        url = ref.get("url", "")
        if any(dom in url.lower() for dom in ("fortiguard", "paloaltonetworks", "cisco.com", "sonicwall", "sophos", "netgate", "opnsense", "mikrotik")):
            return "", url
    return "", ""


def _extract_cvss(cve_item: dict) -> tuple[float, str]:
    metrics = cve_item.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        entries = metrics.get(key) or []
        if entries:
            chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            cdata = chosen.get("cvssData", {})
            return float(cdata.get("baseScore", 0.0)), str(cdata.get("baseSeverity", "")).upper()
    entries_v2 = metrics.get("cvssMetricV2") or []
    if entries_v2:
        chosen = next((e for e in entries_v2 if e.get("type") == "Primary"), entries_v2[0])
        return float(chosen.get("cvssData", {}).get("baseScore", 0.0)), str(chosen.get("baseSeverity", "")).upper()
    return 0.0, ""


def _severity_label(cvss_score: float, is_kev: bool, base_sev: str = "") -> str:
    if is_kev or cvss_score >= 9.0 or base_sev == "CRITICAL":
        return "Crítica"
    if cvss_score >= 7.0 or base_sev == "HIGH":
        return "Alta"
    if cvss_score >= 4.0 or base_sev == "MEDIUM":
        return "Média"
    return "Baixa"


def _fetch_cisa_kev(terms: list[str]) -> set[str]:
    try:
        resp = requests.get(CISA_KEV_URL, timeout=20)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        low_terms = [t.lower() for t in terms]
        return {
            v["cveID"]
            for v in vulns
            if any(
                t in v.get("vendorProject", "").lower() or t in v.get("product", "").lower()
                for t in low_terms
            )
        }
    except Exception:
        return set()


def _extract_vendor_cpe_ranges(cve_item: dict, vendor_id: str = "fortigate") -> list[dict]:
    spec = VENDOR_NVD_SPECS.get(vendor_id, VENDOR_NVD_SPECS["fortigate"])
    cpe_tokens = spec["cpe_tokens"]
    exact_prods = spec["cpe_product_exact"]
    max_maj = spec.get("max_major", 15)
    max_min = spec.get("max_minor", 20)

    ranges = []
    seen = set()

    for cfg in cve_item.get("configurations", []):
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "").lower()
                if not match.get("vulnerable") or not any(tok in criteria for tok in cpe_tokens):
                    continue
                cpe_parts = criteria.split(":")
                if len(cpe_parts) < 6 or cpe_parts[4] not in exact_prods:
                    continue

                v_min_inc = _clean_vendor_semver(match.get("versionStartIncluding"), max_maj, max_min)
                v_min_exc = _clean_vendor_semver(match.get("versionStartExcluding"), max_maj, max_min)
                v_max_inc = _clean_vendor_semver(match.get("versionEndIncluding"), max_maj, max_min)
                v_end_exc = _clean_vendor_semver(match.get("versionEndExcluding"), max_maj, max_min)

                has_raw_bounds = any(
                    match.get(k)
                    for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
                )
                has_clean_bounds = any([v_min_inc, v_min_exc, v_max_inc, v_end_exc])
                if has_raw_bounds and not has_clean_bounds:
                    continue

                if not has_raw_bounds:
                    ver_field = cpe_parts[5]
                    if ver_field not in ("*", "-"):
                        exact = _clean_vendor_semver(ver_field, max_maj, max_min)
                        if exact:
                            v_min_inc = v_max_inc = exact
                    else:
                        continue

                if not any([v_min_inc, v_min_exc, v_max_inc, v_end_exc]):
                    continue

                v_min = v_min_inc or v_min_exc or "0.0.0"
                r_obj: dict[str, str] = {"min": v_min}
                if v_min_exc and not v_min_inc:
                    r_obj["start_excluding"] = v_min_exc

                if v_end_exc:
                    r_obj["end_excluding"] = v_end_exc
                    prev = _prev_patch(v_end_exc)
                    r_obj["max"] = prev or v_end_exc
                    r_obj["fixed"] = v_end_exc
                elif v_max_inc:
                    r_obj["max"] = v_max_inc
                    r_obj["fixed"] = _next_patch(v_max_inc)
                else:
                    maj, minor = _branch_tuple(v_min)
                    r_obj["max"] = f"{maj}.{minor}.999"
                    r_obj["fixed"] = f"Consultar boletim (>= {maj}.{minor})"

                try:
                    upper_cmp = Version(r_obj.get("end_excluding") or r_obj["max"])
                    if Version(r_obj["min"]) > upper_cmp:
                        continue
                except InvalidVersion:
                    continue

                key = (r_obj["min"], r_obj.get("start_excluding", ""), r_obj["max"], r_obj.get("end_excluding", ""))
                if key not in seen:
                    seen.add(key)
                    ranges.append(r_obj)

    return ranges


def _extract_fortios_desc_ranges(desc: str) -> list[dict]:
    if not desc or "fortios" not in desc.lower():
        return []
    if re.search(r"fortios\s+\d+\.\d+\s+running\s+(?:av|ips)\s+engine", desc, re.I):
        return []

    ranges: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def add_range(v_min: str, v_max: str, fixed: str = "", end_exc: str = "") -> None:
        v_min_c = "0.0.0" if v_min == "0.0.0" else _clean_fortios_semver(v_min)
        v_max_c = _clean_fortios_semver(v_max)
        end_exc_c = _clean_fortios_semver(end_exc) if end_exc else ""
        if not v_min_c or not v_max_c:
            return
        try:
            upper_v = Version(end_exc_c or v_max_c)
            if Version(v_min_c) > upper_v:
                return
        except InvalidVersion:
            return
        key = (v_min_c, v_max_c, end_exc_c)
        if key not in seen:
            seen.add(key)
            obj: dict[str, str] = {
                "min": v_min_c,
                "max": v_max_c,
                "fixed": fixed or (end_exc_c or _next_patch(v_max_c)),
            }
            if end_exc_c:
                obj["end_excluding"] = end_exc_c
            ranges.append(obj)

    for m in re.finditer(r"\bFortiOS\b(?!-6K7K)", desc, re.I):
        tail = desc[m.end() : m.end() + 500]
        m_stop = _DESC_STOP_RE.search(tail)
        if m_stop:
            tail = tail[: m_stop.start()]
        m_next = re.search(r"\bFortiOS\b", tail, re.I)
        if m_next:
            tail = tail[: m_next.start()]
        m_dot = re.search(r"\.\s", tail)
        if m_dot:
            tail = tail[: m_dot.start()]

        if not re.match(r"^\s*(?:versions?|v)?\s*(?:\d+\.\d+|through|below|under|prior|<=?)", tail, re.I):
            continue

        for rm in re.finditer(r"(\d+\.\d+\.\d+)\s*(?:through|to|-)\s*(\d+\.\d+\.\d+)", tail, re.I):
            v1, v2 = rm.group(1), rm.group(2)
            add_range(v1, v2, fixed=_next_patch(v2))
            tail = tail[: rm.start()] + " " * (rm.end() - rm.start()) + tail[rm.end() :]

        for rm in re.finditer(r"\b(\d+\.\d+)\s+all\s+versions\b", tail, re.I):
            br = rm.group(1)
            v_start = _clean_fortios_semver(f"{br}.0")
            if v_start:
                maj, minor = _branch_tuple(v_start)
                add_range(f"{maj}.{minor}.0", f"{maj}.{minor}.999", fixed=f"Migrar branch (todas {maj}.{minor}.x afetadas)")
            tail = tail[: rm.start()] + " " * (rm.end() - rm.start()) + tail[rm.end() :]

        for rm in re.finditer(r"(\d+\.\d+\.\d+)\s+and\s+(?:below|earlier|prior|older)", tail, re.I):
            v2 = _clean_fortios_semver(rm.group(1))
            if v2:
                maj, minor = _branch_tuple(v2)
                add_range(f"{maj}.{minor}.0", v2, fixed=_next_patch(v2))
            tail = tail[: rm.start()] + " " * (rm.end() - rm.start()) + tail[rm.end() :]

        for rm in re.finditer(r"(?:through|up\s+to)\s+(\d+\.\d+\.\d+)", tail, re.I):
            v2 = _clean_fortios_semver(rm.group(1))
            if v2:
                add_range("0.0.0", v2, fixed=_next_patch(v2))
            tail = tail[: rm.start()] + " " * (rm.end() - rm.start()) + tail[rm.end() :]

        for rm in re.finditer(r"(?:below|under|prior\s+to|before|<)\s*(\d+\.\d+\.\d+)", tail, re.I):
            v_exc = _clean_fortios_semver(rm.group(1))
            if v_exc:
                maj, minor = _branch_tuple(v_exc)
                prev = _prev_patch(v_exc) or v_exc
                add_range(f"{maj}.{minor}.0", prev, fixed=v_exc, end_exc=v_exc)
            tail = tail[: rm.start()] + " " * (rm.end() - rm.start()) + tail[rm.end() :]

        for rm in re.finditer(r"\b(\d+\.\d+\.\d+)\b", tail):
            v = _clean_fortios_semver(rm.group(1))
            if v:
                add_range(v, v, fixed=_next_patch(v))

    return ranges


def _extract_generic_desc_ranges(desc: str, vendor_id: str) -> list[dict]:
    """Fallback para CVEs recentes em 'Awaiting Analysis' de outros vendors (PAN-OS, RouterOS, pfSense, etc.)."""
    spec = VENDOR_NVD_SPECS.get(vendor_id, {})
    os_name = spec.get("os_name", "")
    if not desc or not os_name or os_name.lower() not in desc.lower():
        return []
    max_maj = spec.get("max_major", 20)
    max_min = spec.get("max_minor", 30)
    ranges: list[dict] = []
    seen = set()

    def _add(vmin, vmax, fixed="", end_exc=""):
        c1 = "0.0.0" if vmin == "0.0.0" else _clean_vendor_semver(vmin, max_maj, max_min)
        c2 = _clean_vendor_semver(vmax, max_maj, max_min)
        ce = _clean_vendor_semver(end_exc, max_maj, max_min) if end_exc else ""
        if not c1 or not c2:
            return
        try:
            if Version(c1) > Version(ce or c2):
                return
        except InvalidVersion:
            return
        k = (c1, c2, ce)
        if k not in seen:
            seen.add(k)
            r = {"min": c1, "max": c2, "fixed": fixed or (ce or _next_patch(c2))}
            if ce:
                r["end_excluding"] = ce
            ranges.append(r)

    for m in re.finditer(rf"\b{re.escape(os_name)}\b", desc, re.I):
        tail = desc[m.end() : m.end() + 260]
        m_dot = re.search(r"\.\s", tail)
        if m_dot:
            tail = tail[: m_dot.start()]
        for rm in re.finditer(r"(\d+\.\d+(?:\.\d+)?)\s*(?:through|to|-)\s*(\d+\.\d+(?:\.\d+)?)", tail, re.I):
            _add(rm.group(1), rm.group(2))
        for rm in re.finditer(r"(?:before|prior\s+to|below|<)\s*v?(\d+\.\d+\.\d+)", tail, re.I):
            ve = _clean_vendor_semver(rm.group(1), max_maj, max_min)
            if ve:
                maj, minor = _branch_tuple(ve)
                _add(f"{maj}.{minor}.0", _prev_patch(ve) or ve, fixed=ve, end_exc=ve)
        for rm in re.finditer(r"v?(\d+\.\d+\.\d+)\s+and\s+(?:earlier|below|prior)", tail, re.I):
            v2 = _clean_vendor_semver(rm.group(1), max_maj, max_min)
            if v2:
                maj, minor = _branch_tuple(v2)
                _add(f"{maj}.{minor}.0", v2, fixed=_next_patch(v2))
    return ranges


def _extract_vendor_ranges(cve_item: dict, desc_en: str, vendor_id: str = "fortigate") -> list[dict]:
    cpe_ranges = _extract_vendor_cpe_ranges(cve_item, vendor_id=vendor_id)
    desc_ranges = (
        _extract_fortios_desc_ranges(desc_en)
        if vendor_id == "fortigate"
        else _extract_generic_desc_ranges(desc_en, vendor_id)
    )
    if not cpe_ranges:
        return desc_ranges
    if not desc_ranges:
        return cpe_ranges
    if _is_cross_branch(cpe_ranges) and not _is_cross_branch(desc_ranges):
        return desc_ranges
    return cpe_ranges


def _fetch_nvd_paginated(
    base_params: dict,
    headers: dict,
    max_pages: int = 5,
    sleep_between_pages: float = 0.7,
) -> list[dict]:
    out: list[dict] = []
    start_index = 0
    for page in range(max_pages):
        params = dict(base_params, startIndex=start_index, resultsPerPage=2000)
        resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=45)
        resp.raise_for_status()
        payload = resp.json()
        vulns = payload.get("vulnerabilities", [])
        out.extend(vulns)
        total = int(payload.get("totalResults", 0))
        start_index += len(vulns)
        if not vulns or start_index >= total:
            break
        if page + 1 < max_pages and sleep_between_pages > 0:
            time.sleep(sleep_between_pages)
    return out


def sync_vendor_advisories(
    vendor_id: str = "fortigate",
    advisories_path: Path | None = None,
    days_back: int = 0,
    nvd_api_key: str | None = None,
) -> dict:
    """
    Sincroniza a base local de CVEs para um fabricante específico (NVD API 2.0 + CISA KEV).
    """
    vid = (vendor_id or "fortigate").strip().lower()
    if vid not in VENDOR_NVD_SPECS:
        raise ValueError(f"Vendor não suportado para sincronização de CVEs: {vid}")

    spec = VENDOR_NVD_SPECS[vid]
    target_path = advisories_path or get_advisories_path(vid)
    if target_path.exists():
        base = json.loads(target_path.read_text(encoding="utf-8"))
    else:
        base = {
            "vendor_id": vid,
            "os_name": spec["os_name"],
            "updated_at": "",
            "source": "NVD API 2.0 + CISA KEV",
            "branches": {},
            "cves": [],
        }

    merged_branches = dict(VENDOR_DEFAULT_BRANCHES.get(vid, {}))
    merged_branches.update(base.get("branches") or {})
    base["vendor_id"] = vid
    base["os_name"] = spec["os_name"]
    base["branches"] = merged_branches

    kev_set = _fetch_cisa_kev(spec["kev_terms"])

    has_key = bool(nvd_api_key and nvd_api_key.strip())
    headers = {"apiKey": nvd_api_key.strip()} if has_key else {}
    pause = 0.25 if has_key else 0.8

    date_params: dict[str, str] = {}
    if days_back and days_back > 0:
        end_dt = datetime.now(timezone.utc)
        start_dt = end_dt - timedelta(days=min(int(days_back), 120))
        date_params = {
            "lastModStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
        }

    vulns_cpe = _fetch_nvd_paginated(
        {"virtualMatchString": spec["cpe_match"], **date_params},
        headers=headers,
        sleep_between_pages=pause,
    )
    time.sleep(pause)
    vulns_kw = _fetch_nvd_paginated(
        {"keywordSearch": spec["keyword"], **date_params},
        headers=headers,
        sleep_between_pages=pause,
    )

    by_nvd_id: dict[str, dict] = {}
    for item in vulns_cpe + vulns_kw:
        cve = item.get("cve", {})
        cid = cve.get("id")
        if cid:
            by_nvd_id[cid] = cve

    existing_by_id = {c["cve"]: c for c in base.get("cves", [])}
    added, updated, skipped_no_range = 0, 0, 0

    for cve_id, cve in by_nvd_id.items():
        if cve.get("vulnStatus") == "Rejected":
            continue

        descs = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descs if d.get("lang") == "en"), "")

        ranges = _extract_vendor_ranges(cve, desc_en=desc_en, vendor_id=vid)
        if not ranges:
            skipped_no_range += 1
            continue

        cvss_score, base_sev = _extract_cvss(cve)
        is_kev = cve_id in kev_set
        severity = _severity_label(cvss_score, is_kev, base_sev)
        advisory_id, advisory_url = _extract_advisory_info(cve, vendor_id=vid)

        short_title = (desc_en[:160].rstrip() + "...") if len(desc_en) > 160 else desc_en
        if is_kev and "[CISA KEV]" not in short_title:
            short_title = f"[CISA KEV] {short_title}"

        adv_ref = f" ({advisory_id})" if advisory_id else ""
        entry = {
            "cve": cve_id,
            "advisory_id": advisory_id,
            "advisory_url": advisory_url,
            "cvss": cvss_score,
            "severity": severity,
            "title": short_title or f"Vulnerabilidade {spec['os_name']} {cve_id}",
            "module": _infer_module(desc_en),
            "known_exploited": is_kev,
            "published": (cve.get("published") or "")[:10],
            "affected_ranges": ranges,
            "recommendation": f"Atualizar {spec['os_name']} para a versão corrigida indicada no boletim do fabricante{adv_ref} ({cve_id}).",
        }

        if cve_id in existing_by_id:
            existing_by_id[cve_id].update(entry)
            updated += 1
        else:
            existing_by_id[cve_id] = entry
            added += 1

    sev_rank = {"Crítica": 4, "Alta": 3, "Média": 2, "Baixa": 1}
    merged_cves = sorted(
        existing_by_id.values(),
        key=lambda x: (
            x.get("known_exploited", False),
            sev_rank.get(x.get("severity", "Baixa"), 0),
            float(x.get("cvss", 0.0)),
            x.get("cve", ""),
        ),
        reverse=True,
    )

    base["updated_at"] = date.today().isoformat()
    base["source"] = f"NVD API 2.0 (CPE + {spec['os_name']}) + CISA KEV"
    base["cves"] = merged_cves
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(json.dumps(base, indent=2, ensure_ascii=False), encoding="utf-8")

    return {
        "vendor_id": vid,
        "os_name": spec["os_name"],
        "added": added,
        "updated": updated,
        "skipped_no_range": skipped_no_range,
        "fetched_raw": len(by_nvd_id),
        "total": len(merged_cves),
        "kev_vendor_total": len(kev_set),
        "kev_fortinet_total": len(kev_set),
        "mode": "full" if not days_back else f"incremental_{min(int(days_back), 120)}d",
        "updated_at": base["updated_at"],
    }


def sync_advisories(
    advisories_path: Path = ADVISORIES_PATH,
    days_back: int = 0,
    nvd_api_key: str | None = None,
    vendor_id: str = "fortigate",
) -> dict:
    """Wrapper retrocompatível para sincronização de CVEs por vendor."""
    target = advisories_path if vendor_id == "fortigate" else get_advisories_path(vendor_id)
    return sync_vendor_advisories(
        vendor_id=vendor_id,
        advisories_path=target,
        days_back=days_back,
        nvd_api_key=nvd_api_key,
    )


if __name__ == "__main__":
    summary = sync_vendor_advisories("fortigate")
    print(
        f"Base {summary['os_name']} atualizada em {summary['updated_at']} ({summary['mode']}): "
        f"+{summary['added']} novos, {summary['updated']} atualizados "
        f"(Total: {summary['total']} CVEs, KEV: {summary['kev_vendor_total']})."
    )
