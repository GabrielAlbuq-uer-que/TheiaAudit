"""
Motor Multi-Vendor de Parsing e Detecção Automática de Firewalls.

Suporta 8 fabricantes/plataformas no mesmo esquema normalizado consumido pelo
motor de auditoria CIS, topologia, panorama, relatórios e correlação de CVEs:
  - fortigate : Fortinet FortiGate (FortiOS)
  - pfsense   : Netgate pfSense (config.xml)
  - opnsense  : Deciso OPNsense (config.xml)
  - paloalto  : Palo Alto Networks (PAN-OS XML / set CLI)
  - cisco_asa : Cisco ASA / FTD (show running-config)
  - mikrotik  : MikroTik RouterOS (.rsc /export)
  - sophos    : Sophos Firewall / XG (SFOS XML / CLI)
  - sonicwall : SonicWall (SonicOS CLI / .exp texto)
"""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any

SUPPORTED_VENDORS: dict[str, dict[str, Any]] = {
    "fortigate": {
        "id": "fortigate",
        "label": "Fortinet FortiGate (FortiOS)",
        "short": "FortiGate",
        "os_name": "FortiOS",
        "extensions": [".conf", ".txt", ".log"],
        "supports_api": True,
        "cpe_match": "cpe:2.3:o:fortinet:fortios",
        "nvd_keyword": "FortiOS",
        "kev_terms": ["fortinet", "fortios"],
        "cli_hint": (
            "get system status\n"
            "show system interface\n"
            "show firewall policy\n"
            "show firewall vip\n"
            "show system sdwan\n"
            "show vpn ipsec phase1-interface\n"
            "show vpn ssl settings"
        ),
    },
    "pfsense": {
        "id": "pfsense",
        "label": "pfSense (Netgate)",
        "short": "pfSense",
        "os_name": "pfSense",
        "extensions": [".xml"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:a:netgate:pfsense",
        "nvd_keyword": "pfSense",
        "kev_terms": ["pfsense", "netgate"],
        "cli_hint": "Diagnostics -> Backup & Restore -> Download configuration as XML (config.xml)",
    },
    "opnsense": {
        "id": "opnsense",
        "label": "OPNsense (Deciso)",
        "short": "OPNsense",
        "os_name": "OPNsense",
        "extensions": [".xml"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:a:opnsense:opnsense",
        "nvd_keyword": "OPNsense",
        "kev_terms": ["opnsense", "deciso"],
        "cli_hint": "System -> Configuration -> Backups -> Download configuration (config.xml)",
    },
    "paloalto": {
        "id": "paloalto",
        "label": "Palo Alto Networks (PAN-OS)",
        "short": "Palo Alto",
        "os_name": "PAN-OS",
        "extensions": [".xml", ".txt", ".conf", ".log"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:o:paloaltonetworks:pan-os",
        "nvd_keyword": "PAN-OS",
        "kev_terms": ["palo alto", "pan-os"],
        "cli_hint": (
            "show system info\n"
            "set cli config-output-format set\n"
            "configure\n"
            "show"
        ),
    },
    "cisco_asa": {
        "id": "cisco_asa",
        "label": "Cisco ASA / FTD",
        "short": "Cisco ASA",
        "os_name": "Cisco ASA",
        "extensions": [".cfg", ".conf", ".txt", ".log"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:o:cisco:adaptive_security_appliance_software",
        "nvd_keyword": "Cisco ASA",
        "kev_terms": ["cisco", "adaptive security appliance"],
        "cli_hint": (
            "terminal pager 0\n"
            "show version\n"
            "show running-config"
        ),
    },
    "mikrotik": {
        "id": "mikrotik",
        "label": "MikroTik RouterOS",
        "short": "MikroTik",
        "os_name": "RouterOS",
        "extensions": [".rsc", ".txt", ".conf"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:o:mikrotik:routeros",
        "nvd_keyword": "RouterOS",
        "kev_terms": ["mikrotik", "routeros"],
        "cli_hint": "/export show-sensitive=no file=backup-audit",
    },
    "sophos": {
        "id": "sophos",
        "label": "Sophos Firewall / XG (SFOS)",
        "short": "Sophos",
        "os_name": "SFOS",
        "extensions": [".xml", ".txt", ".conf"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:o:sophos:sfos",
        "nvd_keyword": "Sophos Firewall",
        "kev_terms": ["sophos", "sfos"],
        "cli_hint": "Backup & firmware -> Import export -> Export full configuration (Entities.xml)",
    },
    "sonicwall": {
        "id": "sonicwall",
        "label": "SonicWall (SonicOS)",
        "short": "SonicWall",
        "os_name": "SonicOS",
        "extensions": [".txt", ".conf", ".exp", ".log"],
        "supports_api": False,
        "cpe_match": "cpe:2.3:o:sonicwall:sonicos",
        "nvd_keyword": "SonicOS",
        "kev_terms": ["sonicwall", "sonicos"],
        "cli_hint": (
            "show version\n"
            "show current-config"
        ),
    },
}


def list_supported_vendors() -> list[dict[str, Any]]:
    return [dict(v) for v in SUPPORTED_VENDORS.values()]


def _new_base_parsed(vendor_id: str, is_full_backup: bool = True) -> dict[str, Any]:
    meta = SUPPORTED_VENDORS.get(vendor_id, SUPPORTED_VENDORS["fortigate"])
    return {
        "vendor": meta["label"],
        "vendor_id": meta["id"],
        "os_name": meta["os_name"],
        "is_full_backup": is_full_backup,
        "sections_present": [],
        "hostname": "Não identificado",
        "model": "Não identificado",
        "serial": "Não identificado",
        "firmware": "Não identificado",
        "firmware_semver": None,
        "firmware_branch": None,
        "firmware_build": None,
        "firmware_semver_source": None,
        "vdom_mode": "N/A",
        "global_cfg": {},
        "interfaces": [],
        "vlans": [],
        "sdwan": {"enabled": False, "members": [], "health_checks": [], "zones": []},
        "policies": [],
        "local_in_policies": [],
        "vips": [],
        "vip_groups": {},
        "vpns_p1": [],
        "vpns_p2": [],
        "ssl_vpn": {"present": False, "enabled": False, "cfg": {}},
        "admins": [],
        "logging": {"syslog": False, "fortianalyzer": False, "faz_cloud": False},
        "snmp": {"v1v2_communities": [], "v3_users": []},
    }


def _norm_semver(text: str | None) -> str | None:
    if not text:
        return None
    s = str(text)
    # Cisco ASA estilo 9.16(4) ou 9.16(4)18 -> 9.16.4
    m_asa = re.search(r"(\d+)\.(\d+)\((\d+)\)", s)
    if m_asa:
        return f"{int(m_asa.group(1))}.{int(m_asa.group(2))}.{int(m_asa.group(3))}"
    m3 = re.search(r"(\d+)\.(\d+)\.(\d+)", s)
    if m3:
        return f"{int(m3.group(1))}.{int(m3.group(2))}.{int(m3.group(3))}"
    m2 = re.search(r"\b(\d+)\.(\d+)\b", s)
    if m2:
        return f"{int(m2.group(1))}.{int(m2.group(2))}.0"
    return None


def _norm_branch(text: str | None) -> str | None:
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)", str(text))
    return f"{int(m.group(1))}.{int(m.group(2))}" if m else None


def _sanitize_generic_secrets(text: str) -> str:
    """Mascara senhas, hashes, chaves privadas e PSKs antes de qualquer processamento."""
    # XML secrets
    text = re.sub(
        r"(<(?:password|bcrypt-hash|md5-hash|nt-hash|pre-shared-key|sharedsecret|shared-secret|phash|prv|private-key|passphrase|secret|rocommunity|authpass|privpass|psk|key)[^>]*>)(.*?)(</[^>]+>)",
        r"\1***REDACTED***\3",
        text,
        flags=re.I | re.S,
    )
    # CLI secrets (Cisco / MikroTik / PAN-OS / SonicWall)
    text = re.sub(
        r"(\b(?:password|passwd|secret|pre-shared-key|shared-secret|phash|psk|auth-password|encryption-password)\s*[= ]\s*)(\S+)",
        r"\1***REDACTED***",
        text,
        flags=re.I,
    )
    return text


def _safe_ipv4_cidr(ip: str, mask_or_prefix: str) -> tuple[str, str]:
    ip = (ip or "").strip()
    mask_or_prefix = (mask_or_prefix or "").strip()
    if not ip or ip in {"0.0.0.0", "dhcp", "pppoe", "dynamic", "none"}:
        return (ip.upper() if ip in {"dhcp", "pppoe"} else "DHCP/PPPoE"), "—"
    try:
        if "/" in ip:
            iface = ipaddress.IPv4Interface(ip)
        elif mask_or_prefix:
            iface = ipaddress.IPv4Interface(f"{ip}/{mask_or_prefix}")
        else:
            iface = ipaddress.IPv4Interface(f"{ip}/32")
        return str(iface), str(iface.network)
    except ValueError:
        return ip, "—"


def _xml_text(el: ET.Element | None, path: str, default: str = "") -> str:
    if el is None:
        return default
    found = el.find(path)
    if found is not None and found.text is not None:
        return found.text.strip()
    return default


def _parse_xml_root(raw_text: str) -> ET.Element | None:
    s = raw_text.lstrip("\ufeff \t\r\n")
    idx = s.find("<")
    if idx < 0:
        return None
    s = s[idx:]
    try:
        return ET.fromstring(s)
    except ET.ParseError:
        # Tenta remover caracteres de controle inválidos
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
        try:
            return ET.fromstring(cleaned)
        except ET.ParseError:
            return None


def detect_vendor(raw_text: str, filename: str = "") -> str:
    """Detecta automaticamente o fabricante/vendor a partir do conteúdo do backup ou dump CLI."""
    sample = (raw_text or "")[:12000]
    low = sample.lower()
    fname = (filename or "").lower()

    # 1. XML-based firewalls
    if "<opnsense" in low:
        return "opnsense"
    if "<pfsense" in low:
        return "pfsense"
    if "<configuration" in low and ("apiversion=" in low or "<firewallrule" in low or "sophos" in low):
        return "sophos"
    if ("<config" in low and ("<devices>" in low or "pan-os" in low or "<rulebase>" in low or "localhost.localdomain" in low)):
        return "paloalto"

    # 2. Fortinet FortiGate
    if (
        re.search(r"^#config-version=", sample, re.M)
        or "config firewall policy" in low
        or "config system interface" in low
        or "fortigate" in low
        or "fortios" in low
    ):
        return "fortigate"

    # 3. Palo Alto Networks (set CLI)
    if (
        re.search(r"^\s*set\s+(?:deviceconfig|rulebase|network|mgt-config|shared)\s+", sample, re.M | re.I)
        or "pan-os" in low
    ):
        return "paloalto"

    # 4. MikroTik RouterOS
    if (
        fname.endswith(".rsc")
        or "by routeros" in low
        or "/ip firewall filter" in low
        or "/interface vlan" in low
        or "/system identity" in low
    ):
        return "mikrotik"

    # 5. Cisco ASA / FTD
    if (
        "asa version" in low
        or "cisco adaptive security appliance" in low
        or (re.search(r"^\s*nameif\s+\S+", sample, re.M | re.I) and re.search(r"^\s*security-level\s+\d+", sample, re.M | re.I))
        or re.search(r"^\s*access-list\s+\S+\s+extended\s+(?:permit|deny)", sample, re.M | re.I)
    ):
        return "cisco_asa"

    # 6. SonicWall (SonicOS)
    if (
        "sonicos" in low
        or "sonicwall" in low
        or re.search(r"^\s*access-rule\s+from\s+\S+\s+to\s+\S+", sample, re.M | re.I)
        or re.search(r"^\s*administration\s+firewall-name", sample, re.M | re.I)
    ):
        return "sonicwall"

    # 7. Sophos CLI fallback
    if "sfos" in low or "sophos" in low:
        return "sophos"

    return "fortigate"


# ==============================================================================
# 1. pfSense / OPNsense (config.xml)
# ==============================================================================
def parse_pfsense_opnsense(raw_text: str, vendor_id: str) -> dict[str, Any]:
    clean_text = _sanitize_generic_secrets(raw_text)
    data = _new_base_parsed(vendor_id, is_full_backup=True)
    root = _parse_xml_root(clean_text)
    if root is None:
        return data

    sections: set[str] = set()
    sys_el = root.find("system")
    if sys_el is not None:
        sections.add("config system global")
        host = _xml_text(sys_el, "hostname", "Firewall")
        dom = _xml_text(sys_el, "domain")
        data["hostname"] = f"{host}.{dom}" if dom else host
        data["model"] = _xml_text(sys_el, "platform") or ("Netgate pfSense" if vendor_id == "pfsense" else "OPNsense Appliance")

        # Versão do firmware (pode estar em <version>, comentário XML ou <firmware>)
        ver_raw = _xml_text(root, "version") or _xml_text(sys_el, "firmware/version")
        m_comment = re.search(r"(?:pfSense|OPNsense)\s+v?(\d+\.\d+(?:\.\d+)?)", raw_text, re.I)
        if m_comment:
            data["firmware"] = m_comment.group(0)
            data["firmware_semver"] = _norm_semver(m_comment.group(1))
        elif ver_raw:
            data["firmware"] = f"config v{ver_raw}"
            # pfSense <version> é schema XML (ex: 23.3), não versão do SO se > 10 e sem 3 dígitos
            sem = _norm_semver(ver_raw)
            if sem and (vendor_id == "opnsense" or "." in ver_raw):
                data["firmware_semver"] = sem
        data["firmware_branch"] = _norm_branch(data["firmware_semver"] or data["firmware"])

        webgui = sys_el.find("webgui")
        web_proto = _xml_text(webgui, "protocol", "https").lower()
        sess_to = _xml_text(webgui, "session_timeout", "15")
        data["global_cfg"] = {
            "admintimeout": sess_to if sess_to.isdigit() else "15",
            "webgui-protocol": web_proto,
            "strong-crypto": "enable" if web_proto == "https" else "disable",
            "pre-login-banner": "enable" if _xml_text(sys_el, "loginbanner") else "disable",
        }

        # Admins / Users
        users = sys_el.findall("user")
        if users:
            sections.add("config system admin")
            has_totp = bool(sys_el.findall("authserver"))
            for u in users:
                uname = _xml_text(u, "name", "admin")
                scope = _xml_text(u, "scope", "user")
                privs = [p.text.strip() for p in u.findall("priv") if p.text]
                otp = bool(_xml_text(u, "otp_seed")) or has_totp
                data["admins"].append({
                    "user": uname,
                    "accprofile": "super_admin" if (scope == "system" or "page-all" in privs) else "admin",
                    "trusthosts": [],
                    "has_trusthost": False,
                    "mfa": otp,
                })

    # VLANs map (vlanif -> tag/parent)
    vlan_map: dict[str, tuple[int, str, str]] = {}
    vlans_el = root.find("vlans")
    if vlans_el is not None:
        for vl in vlans_el.findall("vlan"):
            tag_s = _xml_text(vl, "tag")
            if tag_s.isdigit():
                vif = _xml_text(vl, "vlanif") or f"{_xml_text(vl, 'if')}.{tag_s}"
                vlan_map[vif] = (int(tag_s), _xml_text(vl, "if", "—"), _xml_text(vl, "descr"))

    # Interfaces
    ifaces_el = root.find("interfaces")
    wan_keys: set[str] = set()
    if ifaces_el is not None:
        sections.add("config system interface")
        web_proto = data["global_cfg"].get("webgui-protocol", "https")
        ssh_on = root.find("system/ssh/enable") is not None or root.find("system/ssh/enabled") is not None
        for child in list(ifaces_el):
            iname = child.tag
            enabled = child.find("enable") is not None or iname in {"wan", "lan"}
            phys = _xml_text(child, "if", iname)
            alias = _xml_text(child, "descr") or iname
            ipaddr = _xml_text(child, "ipaddr")
            subnet = _xml_text(child, "subnet")
            gw = _xml_text(child, "gateway")
            is_wan = iname.lower().startswith("wan") or bool(gw) or ipaddr.lower() in {"dhcp", "pppoe"}
            role = "wan" if is_wan else "lan"
            if is_wan:
                wan_keys.add(iname.lower())
            ip_str, cidr = _safe_ipv4_cidr(ipaddr, subnet)
            vid, parent = None, "—"
            if phys in vlan_map:
                vid, parent, _ = vlan_map[phys]
            allowacc = []
            if not is_wan:
                allowacc.append(web_proto)
                if ssh_on:
                    allowacc.append("ssh")
            item = {
                "name": iname,
                "alias": alias,
                "type": "vlan" if vid is not None else "physical",
                "mode": ipaddr.lower() if ipaddr.lower() in {"dhcp", "pppoe"} else "static",
                "role": role,
                "sdwan_member": is_wan,
                "ip": ip_str,
                "cidr": cidr,
                "allowaccess": allowacc,
                "vlan_id": vid,
                "parent": parent,
                "status": "up" if enabled else "down",
            }
            data["interfaces"].append(item)
            if vid is not None:
                data["vlans"].append(item)

    # Gateways / Multi-WAN (SD-WAN equivalente)
    gws_el = root.find("gateways")
    if gws_el is not None:
        gw_items = gws_el.findall("gateway_item")
        gw_groups = gws_el.findall("gateway_group")
        if len(gw_items) >= 2 or gw_groups:
            data["sdwan"]["enabled"] = True
        for idx, g in enumerate(gw_items, start=1):
            data["sdwan"]["members"].append({
                "seq": str(idx),
                "interface": _xml_text(g, "interface", f"wan{idx}"),
                "zone": _xml_text(g, "name", "GW_GROUP"),
                "gateway": _xml_text(g, "gateway", "dynamic"),
            })
            mon = _xml_text(g, "monitor")
            if mon:
                data["sdwan"]["health_checks"].append({
                    "name": _xml_text(g, "name", f"GW-{idx}"),
                    "server": mon,
                    "protocol": "ping",
                })
        for gg in gw_groups:
            data["sdwan"]["zones"].append(_xml_text(gg, "name", "GW_GROUP"))

    # Firewall Filter Rules
    filter_el = root.find("filter")
    if filter_el is not None:
        sections.add("config firewall policy")
        sections.add("config firewall local-in-policy")
        wan_iface_objs = {i["name"].lower(): i for i in data["interfaces"] if i["role"] == "wan"}
        for idx, r in enumerate(filter_el.findall("rule"), start=1):
            iface_src = _xml_text(r, "interface", "any")
            action_raw = _xml_text(r, "type", "pass").lower()
            action = "accept" if action_raw == "pass" else "deny"
            disabled = r.find("disabled") is not None
            logged = r.find("log") is not None
            proto = _xml_text(r, "protocol", "any").upper()

            src_el = r.find("source")
            if src_el is not None and src_el.find("any") is not None:
                src_addr = ["all"]
            else:
                src_addr = [_xml_text(src_el, "network") or _xml_text(src_el, "address") or "all"]

            dst_el = r.find("destination")
            dst_port = _xml_text(dst_el, "port") if dst_el is not None else ""
            if dst_el is not None and dst_el.find("any") is not None:
                dst_addr = ["all"]
            else:
                dst_addr = [_xml_text(dst_el, "network") or _xml_text(dst_el, "address") or "all"]

            svc = "ALL" if (proto in {"ANY", ""} and not dst_port) else (f"{proto}/{dst_port}" if dst_port else proto)

            # Detecta gestão exposta na WAN (regras pass na WAN para (self)/wanip em 80/443/22/161)
            is_wan_rule = iface_src.lower() in wan_keys
            if is_wan_rule and action == "accept" and not disabled:
                dst_str = " ".join(dst_addr).lower()
                if any(k in dst_str for k in ("self", "wanip", "all")):
                    w_obj = wan_iface_objs.get(iface_src.lower())
                    if w_obj is not None:
                        port_low = dst_port.lower()
                        if "80" in port_low or port_low == "http":
                            if "http" not in w_obj["allowaccess"]:
                                w_obj["allowaccess"].append("http")
                        if "443" in port_low or port_low == "https":
                            if "https" not in w_obj["allowaccess"]:
                                w_obj["allowaccess"].append("https")
                        if "22" in port_low or port_low == "ssh":
                            if "ssh" not in w_obj["allowaccess"]:
                                w_obj["allowaccess"].append("ssh")
                        if "161" in port_low or port_low == "snmp":
                            if "snmp" not in w_obj["allowaccess"]:
                                w_obj["allowaccess"].append("snmp")
                    if "self" in dst_str or "wanip" in dst_str:
                        data["local_in_policies"].append({
                            "id": str(idx),
                            "intf": iface_src,
                            "srcaddr": src_addr,
                            "service": [svc],
                            "action": action,
                        })

            dst_intf = ["wan"] if (not is_wan_rule and dst_addr == ["all"]) else ["any"]
            data["policies"].append({
                "id": idx,
                "name": _xml_text(r, "descr") or f"Rule-{idx}",
                "srcintf": [iface_src],
                "dstintf": dst_intf,
                "srcaddr": src_addr,
                "dstaddr": dst_addr,
                "service": [svc],
                "action": action,
                "status": "disable" if disabled else "enable",
                "nat": "enable" if dst_intf == ["wan"] else "disable",
                "utm_status": "disable",
                "av_profile": "",
                "ips_sensor": "",
                "webfilter": "",
                "app_list": "",
                "ssl_ssh": "",
                "logtraffic": "all" if logged else "disable",
                "comments": _xml_text(r, "descr"),
            })

    # NAT Port Forwards / VIPs
    nat_el = root.find("nat")
    if nat_el is not None:
        sections.add("config firewall vip")
        for idx, nr in enumerate(nat_el.findall("rule"), start=1):
            extport = _xml_text(nr, "destination/port", "ALL")
            data["vips"].append({
                "name": _xml_text(nr, "descr") or f"NAT-{idx}",
                "extintf": _xml_text(nr, "interface", "wan"),
                "extip": _xml_text(nr, "destination/address") or "wanip",
                "mappedip": _xml_text(nr, "target"),
                "portforward": "enable" if extport != "ALL" else "disable",
                "protocol": _xml_text(nr, "protocol", "tcp").lower(),
                "extport": extport,
                "mappedport": _xml_text(nr, "local-port", extport),
            })

    # IPsec VPN
    ipsec_el = root.find("ipsec")
    if ipsec_el is not None:
        sections.add("config vpn ipsec phase1-interface")
        for p1 in ipsec_el.findall("phase1"):
            enc = _xml_text(p1, "encryption/item/encryption-algorithm/name", "aes256")
            hsh = _xml_text(p1, "encryption/item/hash-algorithm", "sha256")
            dh = _xml_text(p1, "encryption/item/dhgroup", "14")
            data["vpns_p1"].append({
                "name": _xml_text(p1, "descr") or f"IPsec-{_xml_text(p1, 'ikeid', '1')}",
                "interface": _xml_text(p1, "interface", "wan"),
                "remote_gw": _xml_text(p1, "remote-gateway", "Dialup"),
                "ike_version": "2" if "2" in _xml_text(p1, "iketype", "ikev2") else "1",
                "proposal": f"{enc}-{hsh}",
                "dhgrp": dh,
            })
        for p2 in ipsec_el.findall("phase2"):
            enc = _xml_text(p2, "encryption-algorithm-option/name", "aes256")
            hsh = _xml_text(p2, "hash-algorithm-option", "sha256")
            pfs = _xml_text(p2, "pfsgroup", "14")
            data["vpns_p2"].append({
                "name": _xml_text(p2, "descr") or f"P2-{_xml_text(p2, 'ikeid', '1')}",
                "phase1name": f"ikeid-{_xml_text(p2, 'ikeid', '1')}",
                "proposal": f"{enc}-{hsh}",
                "pfs": "disable" if pfs in {"0", "off", ""} else "enable",
                "dhgrp": pfs or "14",
            })

    # OpenVPN / SSL-VPN
    ovpn_el = root.find("openvpn")
    if ovpn_el is not None:
        sections.add("config vpn ssl settings")
        srvs = [s for s in ovpn_el.findall("openvpn-server") if s.find("disable") is None]
        if srvs:
            s0 = srvs[0]
            data["ssl_vpn"] = {
                "present": True,
                "enabled": True,
                "cfg": {
                    "port": _xml_text(s0, "local_port", "1194"),
                    "ssl-min-proto-ver": "tls1-2",
                    "servercert": _xml_text(s0, "certref", "custom-cert"),
                },
            }
        else:
            data["ssl_vpn"] = {"present": True, "enabled": False, "cfg": {}}

    # Syslog
    syslog_el = root.find("syslog")
    if syslog_el is not None:
        sections.add("config log syslogd setting")
        if syslog_el.find("enable") is not None and bool(_xml_text(syslog_el, "remoteserver")):
            data["logging"]["syslog"] = True

    # SNMP
    snmp_el = root.find("snmpd")
    if snmp_el is not None:
        sections.add("config system snmp community")
        if snmp_el.find("enable") is not None and _xml_text(snmp_el, "rocommunity"):
            data["snmp"]["v1v2_communities"].append("rocommunity (v1/v2c)")

    data["sections_present"] = sorted(sections)
    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


# ==============================================================================
# 2. Palo Alto Networks (PAN-OS XML & set CLI)
# ==============================================================================
def _parse_paloalto_xml(root: ET.Element, data: dict[str, Any]) -> dict[str, Any]:
    sections: set[str] = set()
    ver_attr = root.attrib.get("detail-version") or root.attrib.get("version") or ""
    if ver_attr:
        data["firmware"] = f"PAN-OS {ver_attr}"
        data["firmware_semver"] = _norm_semver(ver_attr)
        data["firmware_branch"] = _norm_branch(data["firmware_semver"])

    # System
    sys_el = root.find(".//deviceconfig/system")
    if sys_el is not None:
        sections.add("config system global")
        data["hostname"] = _xml_text(sys_el, "hostname", data["hostname"])
        data["model"] = _xml_text(sys_el, "type/model") or "Palo Alto PA-Series"
        if not data["firmware_semver"]:
            sw = _xml_text(sys_el, "sw-version")
            if sw:
                data["firmware"] = f"PAN-OS {sw}"
                data["firmware_semver"] = _norm_semver(sw)
                data["firmware_branch"] = _norm_branch(data["firmware_semver"])
        idle = _xml_text(sys_el, "setting/management/idle-timeout", "15")
        data["global_cfg"] = {
            "admintimeout": idle if idle.isdigit() else "15",
            "pre-login-banner": "enable" if _xml_text(sys_el, "login-banner") else "disable",
            "strong-crypto": "enable",
        }
        # Permitted IPs on management interface
        perm_ips = [m.attrib.get("name", "") for m in sys_el.findall("permitted-ip/entry") if m.attrib.get("name")]
        if perm_ips:
            sections.add("config firewall local-in-policy")
            data["local_in_policies"].append({
                "id": "mgmt-permitted-ip",
                "intf": "mgmt",
                "srcaddr": perm_ips,
                "service": ["HTTPS", "SSH"],
                "action": "accept",
            })

    # Admins
    users = root.findall(".//mgt-config/users/entry")
    if users:
        sections.add("config system admin")
        perm_ips = [m.attrib.get("name", "") for m in root.findall(".//deviceconfig/system/permitted-ip/entry") if m.attrib.get("name")]
        for u in users:
            uname = u.attrib.get("name", "admin")
            auth_prof = _xml_text(u, "authentication-profile")
            data["admins"].append({
                "user": uname,
                "accprofile": "super_admin" if u.find("permissions/role-based/superuser") is not None else "admin",
                "trusthosts": perm_ips,
                "has_trusthost": len(perm_ips) > 0,
                "mfa": bool(auth_prof),
            })

    # Management profiles -> allowaccess map
    mgmt_profiles: dict[str, list[str]] = {}
    for mp in root.findall(".//network/profiles/interface-management-profile/entry"):
        pname = mp.attrib.get("name", "")
        acc = []
        for proto in ("http", "https", "ssh", "telnet", "snmp", "ping"):
            if _xml_text(mp, proto).lower() == "yes":
                acc.append(proto)
        mgmt_profiles[pname] = acc

    # Zone -> interface mapping
    iface_zone: dict[str, str] = {}
    for z in root.findall(".//vsys/entry/zone/entry"):
        zname = z.attrib.get("name", "")
        for m in z.findall(".//member"):
            if m.text:
                iface_zone[m.text.strip()] = zname

    # Interfaces
    eth_entries = root.findall(".//network/interface/ethernet/entry")
    if eth_entries:
        sections.add("config system interface")
        for eth in eth_entries:
            ename = eth.attrib.get("name", "")
            l3 = eth.find("layer3")
            if l3 is not None:
                ip_entry = l3.find("ip/entry")
                ip_raw = ip_entry.attrib.get("name", "") if ip_entry is not None else ("dhcp" if l3.find("dhcp-client") is not None else "")
                ip_str, cidr = _safe_ipv4_cidr(ip_raw, "")
                zname = iface_zone.get(ename, "")
                is_wan = any(k in zname.lower() or k in ename.lower() for k in ("untrust", "wan", "internet", "outside", "ext"))
                mprof = _xml_text(l3, "interface-management-profile")
                data["interfaces"].append({
                    "name": ename,
                    "alias": zname or _xml_text(eth, "comment") or ename,
                    "type": "physical",
                    "mode": "dhcp" if l3.find("dhcp-client") is not None else "static",
                    "role": "wan" if is_wan else "lan",
                    "sdwan_member": is_wan,
                    "ip": ip_str,
                    "cidr": cidr,
                    "allowaccess": mgmt_profiles.get(mprof, []),
                    "vlan_id": None,
                    "parent": "—",
                    "status": "down" if _xml_text(eth, "link-state").lower() == "down" else "up",
                })
                # Subinterfaces (VLANs)
                for sub in l3.findall("units/entry"):
                    sname = sub.attrib.get("name", "")
                    tag_s = _xml_text(sub, "tag")
                    vid = int(tag_s) if tag_s.isdigit() else None
                    sip_e = sub.find("ip/entry")
                    sip_str, scidr = _safe_ipv4_cidr(sip_e.attrib.get("name", "") if sip_e is not None else "", "")
                    szone = iface_zone.get(sname, "")
                    s_wan = any(k in szone.lower() for k in ("untrust", "wan", "internet", "outside"))
                    s_mprof = _xml_text(sub, "interface-management-profile")
                    v_item = {
                        "name": sname,
                        "alias": szone or _xml_text(sub, "comment") or sname,
                        "type": "vlan" if vid is not None else "subinterface",
                        "mode": "static",
                        "role": "wan" if s_wan else "lan",
                        "sdwan_member": s_wan,
                        "ip": sip_str,
                        "cidr": scidr,
                        "allowaccess": mgmt_profiles.get(s_mprof, []),
                        "vlan_id": vid,
                        "parent": ename,
                        "status": "up",
                    }
                    data["interfaces"].append(v_item)
                    if vid is not None:
                        data["vlans"].append(v_item)

    # Decryption rules (SSL inspection)
    has_decrypt = bool(root.findall(".//rulebase/decryption/rules/entry"))

    # Security Policies
    sec_rules = root.findall(".//rulebase/security/rules/entry")
    if sec_rules:
        sections.add("config firewall policy")
        for idx, r in enumerate(sec_rules, start=1):
            rname = r.attrib.get("name", f"Rule-{idx}")
            src_z = [m.text.strip() for m in r.findall("from/member") if m.text] or ["any"]
            dst_z = [m.text.strip() for m in r.findall("to/member") if m.text] or ["any"]
            src_a = ["all" if m.text.strip().lower() == "any" else m.text.strip() for m in r.findall("source/member") if m.text] or ["all"]
            dst_a = ["all" if m.text.strip().lower() == "any" else m.text.strip() for m in r.findall("destination/member") if m.text] or ["all"]
            apps = [m.text.strip() for m in r.findall("application/member") if m.text]
            svcs = [m.text.strip() for m in r.findall("service/member") if m.text]
            combined_svc = [x for x in (apps + svcs) if x.lower() not in {"any", "application-default"}] or ["ALL"]
            act_raw = _xml_text(r, "action", "deny").lower()
            action = "accept" if act_raw == "allow" else "deny"
            disabled = _xml_text(r, "disabled", "no").lower() == "yes"
            prof_grp = _xml_text(r, "profile-setting/group/member")
            av = _xml_text(r, "profile-setting/profiles/virus/member") or prof_grp
            ips = _xml_text(r, "profile-setting/profiles/vulnerability/member") or prof_grp
            wf = _xml_text(r, "profile-setting/profiles/url-filtering/member") or prof_grp
            log_on = _xml_text(r, "log-end", "yes").lower() == "yes" or _xml_text(r, "log-start", "no").lower() == "yes"
            has_utm = bool(prof_grp or av or ips or wf)
            data["policies"].append({
                "id": idx,
                "name": rname,
                "srcintf": src_z,
                "dstintf": dst_z,
                "srcaddr": src_a,
                "dstaddr": dst_a,
                "service": combined_svc,
                "action": action,
                "status": "disable" if disabled else "enable",
                "nat": "enable" if any(k in " ".join(dst_z).lower() for k in ("untrust", "wan", "outside")) else "disable",
                "utm_status": "enable" if has_utm else "disable",
                "av_profile": av,
                "ips_sensor": ips,
                "webfilter": wf,
                "app_list": ", ".join(apps[:3]) if apps and apps != ["any"] else "",
                "ssl_ssh": "pan-decryption" if has_decrypt else "",
                "logtraffic": "all" if log_on else "disable",
                "comments": _xml_text(r, "description"),
            })

    # NAT / VIPs
    nat_rules = root.findall(".//rulebase/nat/rules/entry")
    if nat_rules:
        sections.add("config firewall vip")
        for nr in nat_rules:
            dst_tr = nr.find("destination-translation")
            if dst_tr is not None:
                nname = nr.attrib.get("name", "NAT")
                port = _xml_text(dst_tr, "translated-port", "ALL")
                data["vips"].append({
                    "name": nname,
                    "extintf": _xml_text(nr, "to/member", "untrust"),
                    "extip": _xml_text(nr, "destination/member", "any"),
                    "mappedip": _xml_text(dst_tr, "translated-address"),
                    "portforward": "enable" if port != "ALL" else "disable",
                    "protocol": "tcp",
                    "extport": port,
                    "mappedport": port,
                })

    # IPsec VPNs
    ike_gws = root.findall(".//network/ike/gateway/entry")
    if ike_gws:
        sections.add("config vpn ipsec phase1-interface")
        for gw in ike_gws:
            gname = gw.attrib.get("name", "IKE-GW")
            data["vpns_p1"].append({
                "name": gname,
                "interface": _xml_text(gw, "local-address/interface", "ethernet1/1"),
                "remote_gw": _xml_text(gw, "peer-address/ip", "Dynamic"),
                "ike_version": "2" if gw.find("protocol/ikev2") is not None else "1",
                "proposal": _xml_text(gw, "protocol/ikev2/ike-crypto-profile") or _xml_text(gw, "protocol/ikev1/ike-crypto-profile") or "aes256-sha256",
                "dhgrp": "14",
            })
        for tun in root.findall(".//network/tunnel/ipsec/entry"):
            data["vpns_p2"].append({
                "name": tun.attrib.get("name", "IPsec"),
                "phase1name": _xml_text(tun, "auto-key/ike-gateway/entry"),
                "proposal": _xml_text(tun, "auto-key/ipsec-crypto-profile", "aes256-sha256"),
                "pfs": "enable",
                "dhgrp": "14",
            })

    # GlobalProtect (SSL-VPN)
    gp = root.findall(".//global-protect/global-protect-portal/entry")
    if gp:
        sections.add("config vpn ssl settings")
        data["ssl_vpn"] = {
            "present": True,
            "enabled": True,
            "cfg": {"port": "443", "ssl-min-proto-ver": "tls1-2", "servercert": "custom-cert"},
        }

    # Syslog / Panorama
    if root.findall(".//log-settings/syslog/entry"):
        sections.add("config log syslogd setting")
        data["logging"]["syslog"] = True
    if root.find(".//deviceconfig/system/panorama") is not None:
        sections.add("config log syslogd setting")
        data["logging"]["fortianalyzer"] = True

    # SNMP
    snmp = root.find(".//deviceconfig/system/snmp-setting")
    if snmp is not None:
        sections.add("config system snmp community")
        if snmp.find("access-setting/version/v2c") is not None:
            data["snmp"]["v1v2_communities"].append("v2c-community")
        for u in snmp.findall("access-setting/version/v3/users/entry"):
            data["snmp"]["v3_users"].append(u.attrib.get("name", "snmpv3"))

    data["sections_present"] = sorted(sections)
    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


def _parse_paloalto_set(text: str, data: dict[str, Any]) -> dict[str, Any]:
    sections: set[str] = set()
    m_host = re.search(r"set\s+deviceconfig\s+system\s+hostname\s+(\S+)", text)
    if m_host:
        data["hostname"] = m_host.group(1).strip('"')
        sections.add("config system global")
    m_ver = re.search(r"(?:sw-version|PAN-OS)[:\s]+v?(\d+\.\d+\.\d+)", text, re.I)
    if m_ver:
        data["firmware"] = f"PAN-OS {m_ver.group(1)}"
        data["firmware_semver"] = _norm_semver(m_ver.group(1))
        data["firmware_branch"] = _norm_branch(data["firmware_semver"])
    m_mod = re.search(r"model:\s*(PA-\S+)", text, re.I)
    data["model"] = m_mod.group(1) if m_mod else "Palo Alto PA-Series"

    # Interfaces
    ifaces: dict[str, dict[str, Any]] = {}
    for m in re.finditer(r"set\s+network\s+interface\s+ethernet\s+(\S+)\s+layer3\s+ip\s+(\S+)", text):
        sections.add("config system interface")
        ename, ip_raw = m.group(1), m.group(2)
        ip_str, cidr = _safe_ipv4_cidr(ip_raw, "")
        is_wan = "1/1" in ename or "wan" in ename.lower()
        ifaces[ename] = {
            "name": ename, "alias": ename, "type": "physical", "mode": "static",
            "role": "wan" if is_wan else "lan", "sdwan_member": is_wan,
            "ip": ip_str, "cidr": cidr, "allowaccess": [], "vlan_id": None, "parent": "—", "status": "up",
        }
    data["interfaces"] = list(ifaces.values())

    # Rules
    rules_map: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*set\s+rulebase\s+security\s+rules\s+(?:\"([^\"]+)\"|(\S+))\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        sections.add("config firewall policy")
        rname = m.group(1) or m.group(2)
        field = m.group(3).lower()
        val = m.group(4).strip().strip("[]").strip()
        vals = [v.strip('"') for v in val.split() if v.strip('"')]
        r = rules_map.setdefault(rname, {
            "id": len(rules_map) + 1, "name": rname, "srcintf": ["any"], "dstintf": ["any"],
            "srcaddr": ["all"], "dstaddr": ["all"], "service": ["ALL"], "action": "deny",
            "status": "enable", "nat": "disable", "utm_status": "disable", "av_profile": "",
            "ips_sensor": "", "webfilter": "", "app_list": "", "ssl_ssh": "", "logtraffic": "all", "comments": "",
        })
        if field == "from":
            r["srcintf"] = vals
        elif field == "to":
            r["dstintf"] = vals
        elif field == "source":
            r["srcaddr"] = ["all" if v.lower() == "any" else v for v in vals]
        elif field == "destination":
            r["dstaddr"] = ["all" if v.lower() == "any" else v for v in vals]
        elif field in {"application", "service"}:
            clean_v = [v for v in vals if v.lower() not in {"any", "application-default"}]
            if clean_v:
                r["service"] = clean_v
        elif field == "action":
            r["action"] = "accept" if vals and vals[0].lower() == "allow" else "deny"
        elif field == "disabled" and vals and vals[0].lower() == "yes":
            r["status"] = "disable"
        elif field == "profile-setting":
            r["utm_status"] = "enable"
            r["ips_sensor"] = " ".join(vals)
        elif field == "log-end" and vals and vals[0].lower() == "no":
            r["logtraffic"] = "disable"
    data["policies"] = list(rules_map.values())

    # Admins
    for m in re.finditer(r"set\s+mgt-config\s+users\s+(\S+)\s+", text):
        sections.add("config system admin")
        uname = m.group(1)
        if not any(a["user"] == uname for a in data["admins"]):
            data["admins"].append({"user": uname, "accprofile": "super_admin", "trusthosts": [], "has_trusthost": False, "mfa": False})

    if "log-settings syslog" in text:
        sections.add("config log syslogd setting")
        data["logging"]["syslog"] = True

    data["sections_present"] = sorted(sections)
    return data


def parse_paloalto(raw_text: str) -> dict[str, Any]:
    clean_text = _sanitize_generic_secrets(raw_text)
    data = _new_base_parsed("paloalto", is_full_backup=True)
    root = _parse_xml_root(clean_text)
    if root is not None and (root.tag.lower() == "config" or root.find(".//rulebase") is not None):
        return _parse_paloalto_xml(root, data)
    return _parse_paloalto_set(clean_text, data)


# ==============================================================================
# 3. Cisco ASA / FTD (show running-config)
# ==============================================================================
def parse_cisco_asa(raw_text: str) -> dict[str, Any]:
    clean_text = _sanitize_generic_secrets(raw_text)
    data = _new_base_parsed("cisco_asa", is_full_backup="ASA Version" in raw_text or "interface " in raw_text)
    sections: set[str] = set()

    m_ver = re.search(r"ASA\s+Version\s+([\d\.\(\)]+)", clean_text, re.I)
    if m_ver:
        data["firmware"] = f"ASA {m_ver.group(1)}"
        data["firmware_semver"] = _norm_semver(m_ver.group(1))
        data["firmware_branch"] = _norm_branch(data["firmware_semver"])
    m_host = re.search(r"^hostname\s+(\S+)", clean_text, re.M)
    if m_host:
        data["hostname"] = m_host.group(1)
        sections.add("config system global")
    m_hw = re.search(r"Hardware:\s*([^,\n]+)", clean_text, re.I)
    data["model"] = m_hw.group(1).strip() if m_hw else "Cisco ASA"
    m_ser = re.search(r"Serial Number:\s*(\S+)", clean_text, re.I)
    if m_ser:
        data["serial"] = m_ser.group(1)

    # Management access (http / ssh / telnet)
    mgmt_acc: dict[str, list[str]] = {}
    mgmt_sources: dict[str, list[str]] = {}
    for proto in ("http", "ssh", "telnet"):
        for m in re.finditer(rf"^{proto}\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", clean_text, re.M | re.I):
            ip_s, mask_s, intf = m.group(1), m.group(2), m.group(3)
            mgmt_acc.setdefault(intf.lower(), [])
            if proto == "http":
                # No ASA, 'http' habilita HTTPS ASDM
                if "https" not in mgmt_acc[intf.lower()]:
                    mgmt_acc[intf.lower()].append("https")
            elif proto not in mgmt_acc[intf.lower()]:
                mgmt_acc[intf.lower()].append(proto)
            if ip_s != "0.0.0.0":
                mgmt_sources.setdefault(intf.lower(), []).append(f"{ip_s}/{mask_s}")

    # Interfaces
    iface_blocks = re.split(r"(?m)^(?=interface\s+\S+)", clean_text)
    for blk in iface_blocks:
        m_hdr = re.match(r"^interface\s+(\S+)", blk)
        if not m_hdr:
            continue
        sections.add("config system interface")
        phys = m_hdr.group(1)
        m_nameif = re.search(r"^\s+nameif\s+(\S+)", blk, re.M)
        nameif = m_nameif.group(1) if m_nameif else phys
        m_sec = re.search(r"^\s+security-level\s+(\d+)", blk, re.M)
        sec_lvl = int(m_sec.group(1)) if m_sec else 50
        m_vlan = re.search(r"^\s+vlan\s+(\d+)", blk, re.M)
        vid = int(m_vlan.group(1)) if m_vlan else (int(phys.split(".")[1]) if "." in phys and phys.split(".")[1].isdigit() else None)
        m_ip = re.search(r"^\s+ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", blk, re.M)
        ip_str, cidr = _safe_ipv4_cidr(m_ip.group(1), m_ip.group(2)) if m_ip else ("DHCP/PPPoE" if "dhcp" in blk.lower() else "—", "—")
        is_down = bool(re.search(r"^\s+shutdown\s*$", blk, re.M))
        is_wan = sec_lvl == 0 or any(k in nameif.lower() for k in ("outside", "wan", "internet", "untrust"))
        item = {
            "name": nameif,
            "alias": f"{nameif} ({phys})" if nameif != phys else phys,
            "type": "vlan" if vid is not None else "physical",
            "mode": "dhcp" if "dhcp" in blk.lower() else "static",
            "role": "wan" if is_wan else "lan",
            "sdwan_member": is_wan,
            "ip": ip_str,
            "cidr": cidr,
            "allowaccess": mgmt_acc.get(nameif.lower(), []),
            "vlan_id": vid,
            "parent": phys.split(".")[0] if "." in phys else "—",
            "status": "down" if is_down else "up",
        }
        data["interfaces"].append(item)
        if vid is not None:
            data["vlans"].append(item)

    # Access-group -> interface binding
    acl_iface: dict[str, tuple[str, str]] = {}
    for m in re.finditer(r"^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)", clean_text, re.M | re.I):
        acl_iface[m.group(1)] = (m.group(3), m.group(2).lower())

    # Access-lists -> Policies
    pid = 1
    for m in re.finditer(
        r"^access-list\s+(\S+)\s+extended\s+(permit|deny)\s+(\S+)\s+(any4?|any6?|host\s+\S+|object(?:-group)?\s+\S+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)\s+(any4?|any6?|host\s+\S+|object(?:-group)?\s+\S+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)(.*)$",
        clean_text,
        re.M | re.I,
    ):
        sections.add("config firewall policy")
        acl_name, act, proto, src, dst, rest = m.group(1), m.group(2).lower(), m.group(3).upper(), m.group(4), m.group(5), m.group(6)
        intf, direction = acl_iface.get(acl_name, ("any", "in"))
        src_clean = "all" if src.lower().startswith("any") else src
        dst_clean = "all" if dst.lower().startswith("any") else dst
        m_port = re.search(r"\b(?:eq|range)\s+([^\n]+?)(?:\s+log|\s+inactive|$)", rest, re.I)
        svc = f"{proto}/{m_port.group(1).strip()}" if m_port else ("ALL" if proto == "IP" else proto)
        data["policies"].append({
            "id": pid,
            "name": f"{acl_name} #{pid}",
            "srcintf": [intf] if direction == "in" else ["any"],
            "dstintf": ["any"] if direction == "in" else [intf],
            "srcaddr": [src_clean],
            "dstaddr": [dst_clean],
            "service": [svc],
            "action": "accept" if act == "permit" else "deny",
            "status": "disable" if "inactive" in rest.lower() else "enable",
            "nat": "disable",
            "utm_status": "disable",
            "av_profile": "", "ips_sensor": "", "webfilter": "", "app_list": "", "ssl_ssh": "",
            "logtraffic": "all" if re.search(r"\blog\b", rest, re.I) else "disable",
            "comments": f"ACL {acl_name}",
        })
        pid += 1

    # Static NAT / VIPs
    for idx, m in enumerate(re.finditer(r"^\s*nat\s+\(([^,]+),([^)]+)\)\s+.*?\bstatic\s+(\S+)(.*)$", clean_text, re.M | re.I), start=1):
        sections.add("config firewall vip")
        src_if, dst_if, mapped, tail = m.group(1), m.group(2), m.group(3), m.group(4)
        m_svc = re.search(r"service\s+(tcp|udp)\s+(\S+)\s+(\S+)", tail, re.I)
        data["vips"].append({
            "name": f"NAT-{idx}-{mapped}",
            "extintf": dst_if,
            "extip": mapped,
            "mappedip": src_if,
            "portforward": "enable" if m_svc else "disable",
            "protocol": m_svc.group(1).lower() if m_svc else "tcp",
            "extport": m_svc.group(3) if m_svc else "ALL",
            "mappedport": m_svc.group(2) if m_svc else "ALL",
        })

    # Admins
    for m in re.finditer(r"^username\s+(\S+)\s+", clean_text, re.M):
        sections.add("config system admin")
        uname = m.group(1)
        all_sources = [ip for lst in mgmt_sources.values() for ip in lst]
        data["admins"].append({
            "user": uname,
            "accprofile": "super_admin",
            "trusthosts": all_sources,
            "has_trusthost": len(all_sources) > 0,
            "mfa": bool(re.search(r"aaa-server\s+.*protocol\s+(?:radius|ldap|sdi)", clean_text, re.I)),
        })

    # IPsec VPN
    for m in re.finditer(r"^tunnel-group\s+(\d+\.\d+\.\d+\.\d+)\s+type\s+ipsec-l2l", clean_text, re.M | re.I):
        sections.add("config vpn ipsec phase1-interface")
        gw = m.group(1)
        data["vpns_p1"].append({
            "name": f"L2L-{gw}", "interface": "outside", "remote_gw": gw,
            "ike_version": "2" if "crypto ikev2" in clean_text.lower() else "1",
            "proposal": "aes256-sha256" if "aes-256" in clean_text.lower() else ("3des-sha1" if "3des" in clean_text.lower() else "aes128-sha256"),
            "dhgrp": "14" if "group 14" in clean_text.lower() else ("2" if "group 2" in clean_text.lower() else "14"),
        })

    # WebVPN / AnyConnect
    if re.search(r"^webvpn\s*$", clean_text, re.M | re.I):
        sections.add("config vpn ssl settings")
        enabled = bool(re.search(r"^\s+enable\s+\S+", clean_text, re.M | re.I))
        data["ssl_vpn"] = {
            "present": True,
            "enabled": enabled,
            "cfg": {
                "port": "443",
                "ssl-min-proto-ver": "tls1-0" if "ssl server-version tlsv1 " in clean_text.lower() else "tls1-2",
                "servercert": "custom-cert",
            },
        }

    # Global hardening
    m_to = re.search(r"^ssh\s+timeout\s+(\d+)", clean_text, re.M | re.I)
    data["global_cfg"] = {
        "admintimeout": m_to.group(1) if m_to else "5",
        "pre-login-banner": "enable" if re.search(r"^banner\s+login", clean_text, re.M | re.I) else "disable",
        "strong-crypto": "disable" if "ssl server-version sslv3" in clean_text.lower() else "enable",
    }

    # Logging
    if re.search(r"^logging\s+host\s+", clean_text, re.M | re.I):
        sections.add("config log syslogd setting")
        data["logging"]["syslog"] = True

    # SNMP
    if re.search(r"^snmp-server\s+", clean_text, re.M | re.I):
        sections.add("config system snmp community")
        for m in re.finditer(r"^snmp-server\s+community\s+\S+", clean_text, re.M | re.I):
            data["snmp"]["v1v2_communities"].append("snmp-v1v2c")
        for m in re.finditer(r"^snmp-server\s+user\s+(\S+)", clean_text, re.M | re.I):
            data["snmp"]["v3_users"].append(m.group(1))

    data["sections_present"] = sorted(sections)
    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


# ==============================================================================
# 4. MikroTik RouterOS (.rsc /export)
# ==============================================================================
def _parse_kv_ros(line: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for m in re.finditer(r'([a-zA-Z0-9\-]+)=(?:"([^"]*)"|(\S+))', line):
        pairs[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
    return pairs


def parse_mikrotik(raw_text: str) -> dict[str, Any]:
    clean_text = _sanitize_generic_secrets(raw_text)
    # Desfaz continuações de linha com '\' típicas de /export do RouterOS
    joined = re.sub(r"\\\r?\n\s*", "", clean_text)
    data = _new_base_parsed("mikrotik", is_full_backup=True)
    sections: set[str] = set()

    m_ver = re.search(r"by\s+RouterOS\s+([\d\.]+)", joined, re.I)
    if m_ver:
        data["firmware"] = f"RouterOS v{m_ver.group(1)}"
        data["firmware_semver"] = _norm_semver(m_ver.group(1))
        data["firmware_branch"] = _norm_branch(data["firmware_semver"])
    m_mod = re.search(r"#\s*model\s*=\s*(.+)", joined, re.I)
    data["model"] = m_mod.group(1).strip() if m_mod else "MikroTik RouterBoard"
    m_ser = re.search(r"#\s*serial\s+number\s*=\s*(\S+)", joined, re.I)
    if m_ser:
        data["serial"] = m_ser.group(1).strip()

    cur_ctx = ""
    wan_ifaces: set[str] = set()
    ip_by_iface: dict[str, tuple[str, str]] = {}
    vlan_defs: dict[str, tuple[int, str]] = {}
    enabled_services: list[str] = []
    service_trusthosts: list[str] = []

    lines = joined.splitlines()
    # Pass 1: interfaces, IPs, WAN list, services, identity
    for raw_line in lines:
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("/"):
            cur_ctx = s.lower()
            continue
        kv = _parse_kv_ros(s)
        if cur_ctx == "/system identity" and "name" in kv:
            data["hostname"] = kv["name"]
            sections.add("config system global")
        elif cur_ctx == "/interface list member":
            if kv.get("list", "").lower() == "wan" and kv.get("interface"):
                wan_ifaces.add(kv["interface"])
        elif cur_ctx == "/interface pppoe-client" and kv.get("name"):
            wan_ifaces.add(kv["name"])
            if kv.get("interface"):
                wan_ifaces.add(kv["interface"])
        elif cur_ctx == "/interface vlan" and kv.get("name") and kv.get("vlan-id", "").isdigit():
            vlan_defs[kv["name"]] = (int(kv["vlan-id"]), kv.get("interface", "—"))
        elif cur_ctx == "/ip address" and kv.get("interface") and kv.get("address"):
            ip_by_iface[kv["interface"]] = _safe_ipv4_cidr(kv["address"], "")
        elif cur_ctx == "/ip service":
            # 'set telnet disabled=yes' ou 'set www address=...'
            m_svc = re.match(r"set\s+(\S+)", s)
            if m_svc:
                sname = m_svc.group(1).lower()
                if kv.get("disabled", "no") != "yes":
                    mapped_p = {"www": "http", "www-ssl": "https", "ssh": "ssh", "telnet": "telnet"}.get(sname)
                    if mapped_p:
                        enabled_services.append(mapped_p)
                    if kv.get("address"):
                        service_trusthosts.append(kv["address"])

    # Monta interfaces
    all_if_names = sorted(set(ip_by_iface.keys()) | set(vlan_defs.keys()) | wan_ifaces)
    if all_if_names:
        sections.add("config system interface")
        for iname in all_if_names:
            is_wan = iname in wan_ifaces or any(k in iname.lower() for k in ("wan", "pppoe", "ether1"))
            ip_str, cidr = ip_by_iface.get(iname, ("DHCP/PPPoE" if is_wan else "—", "—"))
            vid, parent = vlan_defs.get(iname, (None, "—"))
            item = {
                "name": iname,
                "alias": iname,
                "type": "vlan" if vid is not None else "physical",
                "mode": "dhcp" if ip_str == "DHCP/PPPoE" else "static",
                "role": "wan" if is_wan else "lan",
                "sdwan_member": is_wan,
                "ip": ip_str,
                "cidr": cidr,
                "allowaccess": list(enabled_services) if not is_wan else [],
                "vlan_id": vid,
                "parent": parent,
                "status": "up",
            }
            data["interfaces"].append(item)
            if vid is not None:
                data["vlans"].append(item)

    # Pass 2: firewall filter, NAT, IPsec, users, logging, SNMP
    cur_ctx = ""
    pol_id = 1
    vip_id = 1
    for raw_line in lines:
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("/"):
            cur_ctx = s.lower()
            continue
        kv = _parse_kv_ros(s)
        if cur_ctx == "/ip firewall filter" and s.startswith("add"):
            chain = kv.get("chain", "forward").lower()
            act_raw = kv.get("action", "accept").lower()
            action = "accept" if act_raw in {"accept", "fasttrack-connection"} else "deny"
            src_if = [kv["in-interface"]] if "in-interface" in kv else ([kv["in-interface-list"]] if "in-interface-list" in kv else ["any"])
            dst_if = [kv["out-interface"]] if "out-interface" in kv else ([kv["out-interface-list"]] if "out-interface-list" in kv else ["any"])
            src_a = [kv.get("src-address") or kv.get("src-address-list") or "all"]
            dst_a = [kv.get("dst-address") or kv.get("dst-address-list") or "all"]
            proto = kv.get("protocol", "").upper()
            dport = kv.get("dst-port", "")
            svc = f"{proto}/{dport}" if (proto and dport) else (proto or dport or "ALL")

            if chain == "input":
                sections.add("config firewall local-in-policy")
                data["local_in_policies"].append({
                    "id": str(len(data["local_in_policies"]) + 1),
                    "intf": src_if[0],
                    "srcaddr": src_a,
                    "service": [svc],
                    "action": action,
                })
                # Detecta gestão WAN liberada no chain=input
                if action == "accept" and kv.get("disabled") != "yes" and any(x.lower() == "wan" or x in wan_ifaces for x in src_if):
                    for iface in data["interfaces"]:
                        if iface["role"] == "wan":
                            for port_num, p_lbl in (("80", "http"), ("443", "https"), ("22", "ssh"), ("23", "telnet"), ("161", "snmp")):
                                if port_num in dport and p_lbl not in iface["allowaccess"]:
                                    iface["allowaccess"].append(p_lbl)
            elif chain == "forward":
                sections.add("config firewall policy")
                data["policies"].append({
                    "id": pol_id,
                    "name": kv.get("comment") or f"Filter-{pol_id}",
                    "srcintf": src_if,
                    "dstintf": dst_if,
                    "srcaddr": src_a,
                    "dstaddr": dst_a,
                    "service": [svc],
                    "action": action,
                    "status": "disable" if kv.get("disabled") == "yes" else "enable",
                    "nat": "disable",
                    "utm_status": "disable",
                    "av_profile": "", "ips_sensor": "", "webfilter": "", "app_list": "", "ssl_ssh": "",
                    "logtraffic": "all" if kv.get("log") == "yes" else "disable",
                    "comments": kv.get("comment", ""),
                })
                pol_id += 1
        elif cur_ctx == "/ip firewall nat" and s.startswith("add"):
            if kv.get("chain") == "dstnat" and kv.get("action") in {"dst-nat", "netmap"}:
                sections.add("config firewall vip")
                data["vips"].append({
                    "name": kv.get("comment") or f"DSTNAT-{vip_id}",
                    "extintf": kv.get("in-interface") or kv.get("in-interface-list") or "wan",
                    "extip": kv.get("dst-address", "wan-ip"),
                    "mappedip": kv.get("to-addresses", ""),
                    "portforward": "enable" if kv.get("dst-port") else "disable",
                    "protocol": kv.get("protocol", "tcp").lower(),
                    "extport": kv.get("dst-port", "ALL"),
                    "mappedport": kv.get("to-ports", kv.get("dst-port", "ALL")),
                })
                vip_id += 1
        elif cur_ctx == "/user" and s.startswith("add"):
            sections.add("config system admin")
            addr = kv.get("address", "")
            th = [addr] if addr else list(service_trusthosts)
            data["admins"].append({
                "user": kv.get("name", "admin"),
                "accprofile": kv.get("group", "full"),
                "trusthosts": th,
                "has_trusthost": len(th) > 0,
                "mfa": False,
            })
        elif cur_ctx == "/ip ipsec peer" and s.startswith("add"):
            sections.add("config vpn ipsec phase1-interface")
            data["vpns_p1"].append({
                "name": kv.get("name", f"Peer-{len(data['vpns_p1'])+1}"),
                "interface": "wan",
                "remote_gw": kv.get("address", "Dynamic"),
                "ike_version": "2" if "ike2" in kv.get("exchange-mode", "") else "1",
                "proposal": kv.get("profile", "aes256-sha256"),
                "dhgrp": "14",
            })
        elif cur_ctx == "/system logging action" and kv.get("target") == "remote":
            sections.add("config log syslogd setting")
            data["logging"]["syslog"] = True
        elif cur_ctx == "/snmp":
            sections.add("config system snmp community")
            if kv.get("enabled") == "yes":
                data["snmp"]["v1v2_communities"].append("public/configured")

    data["global_cfg"] = {"admintimeout": "10", "pre-login-banner": "disable", "strong-crypto": "enable"}
    data["sections_present"] = sorted(sections)
    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


# ==============================================================================
# 5. Sophos Firewall / XG (SFOS XML / CLI)
# ==============================================================================
def parse_sophos(raw_text: str) -> dict[str, Any]:
    clean_text = _sanitize_generic_secrets(raw_text)
    data = _new_base_parsed("sophos", is_full_backup=True)
    sections: set[str] = set()
    root = _parse_xml_root(clean_text)

    m_sfos = re.search(r"SFOS\s+v?(\d+\.\d+(?:\.\d+)?)", clean_text, re.I)
    m_api = re.search(r"APIVersion=[\"']?(\d{4})\.(\d+)", clean_text, re.I)
    if m_sfos:
        data["firmware"] = f"SFOS {m_sfos.group(1)}"
        data["firmware_semver"] = _norm_semver(m_sfos.group(1))
    elif m_api:
        # Sophos codifica SFOS 20.0 MR2 como APIVersion="2000.2" e 19.5 MR3 como "1905.3"
        code = m_api.group(1)
        maj, minor, mr = int(code[:2]), int(code[2:]), int(m_api.group(2))
        sem = f"{maj}.{minor}.{mr}"
        data["firmware"] = f"SFOS {sem}"
        data["firmware_semver"] = sem
    data["firmware_branch"] = _norm_branch(data["firmware_semver"])
    data["model"] = "Sophos XGS / XG Firewall"

    if root is None:
        return data

    # Hostname / Admin Settings
    host = _xml_text(root, ".//HostName") or _xml_text(root, ".//AdminSettings/HostName")
    if host:
        data["hostname"] = host
        sections.add("config system global")
    data["global_cfg"] = {
        "admintimeout": _xml_text(root, ".//AdminSettings/WebAdminSettings/LoginSessionTimeout", "10"),
        "pre-login-banner": "enable" if _xml_text(root, ".//LoginDisclaimer") else "disable",
        "strong-crypto": "enable",
    }

    # WAN local service ACL
    wan_allow: list[str] = []
    for acl in root.findall(".//LocalServiceACL"):
        if _xml_text(acl, "WAN/HTTPS").lower() == "enable":
            wan_allow.append("https")
        if _xml_text(acl, "WAN/SSH").lower() == "enable":
            wan_allow.append("ssh")
        if _xml_text(acl, "WAN/SNMP").lower() == "enable":
            wan_allow.append("snmp")

    # Interfaces & VLANs
    for if_el in root.findall(".//Interface"):
        sections.add("config system interface")
        iname = _xml_text(if_el, "Name", "Port1")
        zone = _xml_text(if_el, "NetworkZone", "LAN")
        is_wan = zone.lower() == "wan"
        ip_str, cidr = _safe_ipv4_cidr(_xml_text(if_el, "IPAddress"), _xml_text(if_el, "Netmask"))
        data["interfaces"].append({
            "name": iname, "alias": f"{iname} ({zone})", "type": "physical",
            "mode": _xml_text(if_el, "IPv4Assignment", "Static").lower(),
            "role": "wan" if is_wan else "lan", "sdwan_member": is_wan,
            "ip": ip_str, "cidr": cidr,
            "allowaccess": list(wan_allow) if is_wan else ["https", "ssh"],
            "vlan_id": None, "parent": "—",
            "status": "down" if _xml_text(if_el, "Status").lower() == "disable" else "up",
        })
    for vl in root.findall(".//VLAN"):
        sections.add("config system interface")
        vid_s = _xml_text(vl, "VLANID")
        if not vid_s.isdigit():
            continue
        vid = int(vid_s)
        vname = _xml_text(vl, "Name", f"VLAN{vid}")
        zone = _xml_text(vl, "Zone", "LAN")
        ip_str, cidr = _safe_ipv4_cidr(_xml_text(vl, "IPAddress"), _xml_text(vl, "Netmask"))
        v_item = {
            "name": vname, "alias": f"{vname} ({zone})", "type": "vlan", "mode": "static",
            "role": "wan" if zone.lower() == "wan" else "lan", "sdwan_member": zone.lower() == "wan",
            "ip": ip_str, "cidr": cidr, "allowaccess": [],
            "vlan_id": vid, "parent": _xml_text(vl, "Interface", "—"), "status": "up",
        }
        data["interfaces"].append(v_item)
        data["vlans"].append(v_item)

    # Firewall Rules
    for idx, r in enumerate(root.findall(".//FirewallRule"), start=1):
        sections.add("config firewall policy")
        nr = r.find("NetworkPolicy") or r
        src_z = [z.text.strip() for z in nr.findall("SourceZones/Zone") if z.text] or ["any"]
        dst_z = [z.text.strip() for z in nr.findall("DestinationZones/Zone") if z.text] or ["any"]
        src_a = ["all" if x.text.strip().lower() == "any" else x.text.strip() for x in nr.findall("SourceNetworks/Network") if x.text] or ["all"]
        dst_a = ["all" if x.text.strip().lower() == "any" else x.text.strip() for x in nr.findall("DestinationNetworks/Network") if x.text] or ["all"]
        svcs = ["ALL" if x.text.strip().lower() == "any" else x.text.strip() for x in nr.findall("Services/Service") if x.text] or ["ALL"]
        act = "accept" if _xml_text(nr, "Action", "Accept").lower() == "accept" else "deny"
        ips = _xml_text(nr, "IntrusionPrevention")
        wf = _xml_text(nr, "WebFilter")
        app = _xml_text(nr, "ApplicationControl")
        av = "ScanHTTP" if _xml_text(nr, "ScanHTTP").lower() == "enable" else ""
        ssl_p = "ScanHTTPS" if _xml_text(nr, "ScanHTTPS").lower() == "enable" else ""
        has_utm = any(x and x.lower() != "none" for x in (ips, wf, app, av))
        data["policies"].append({
            "id": idx,
            "name": _xml_text(r, "Name", f"Rule-{idx}"),
            "srcintf": src_z, "dstintf": dst_z, "srcaddr": src_a, "dstaddr": dst_a, "service": svcs,
            "action": act,
            "status": "disable" if _xml_text(r, "Status", "Enable").lower() == "disable" else "enable",
            "nat": "enable" if _xml_text(nr, "RewriteSourceAddress").lower() == "enable" else "disable",
            "utm_status": "enable" if has_utm else "disable",
            "av_profile": av, "ips_sensor": "" if ips.lower() == "none" else ips,
            "webfilter": "" if wf.lower() == "none" else wf,
            "app_list": "" if app.lower() == "none" else app,
            "ssl_ssh": ssl_p,
            "logtraffic": "all" if _xml_text(nr, "LogTraffic", "Enable").lower() == "enable" else "disable",
            "comments": _xml_text(r, "Description"),
        })

    # NAT / VIPs
    for idx, nr in enumerate(root.findall(".//NATRule"), start=1):
        mapped = _xml_text(nr, "TranslatedDestination")
        if mapped and mapped.lower() != "original":
            sections.add("config firewall vip")
            svc = _xml_text(nr, "OriginalServices/Service", "ALL")
            data["vips"].append({
                "name": _xml_text(nr, "Name", f"DNAT-{idx}"),
                "extintf": _xml_text(nr, "InboundInterfaces/Interface", "WAN"),
                "extip": _xml_text(nr, "OriginalDestinationNetworks/Network", "WAN"),
                "mappedip": mapped,
                "portforward": "enable" if svc != "ALL" else "disable",
                "protocol": "tcp",
                "extport": svc,
                "mappedport": _xml_text(nr, "TranslatedService", svc),
            })

    # IPsec VPNs
    for vpn in root.findall(".//VPNIPSecConnection") + root.findall(".//IPSecConnection"):
        sections.add("config vpn ipsec phase1-interface")
        data["vpns_p1"].append({
            "name": _xml_text(vpn, "Name", "IPsec"),
            "interface": _xml_text(vpn, "LocalGateway", "WAN"),
            "remote_gw": _xml_text(vpn, "RemoteHost", "Dynamic"),
            "ike_version": "2",
            "proposal": _xml_text(vpn, "Policy", "aes256-sha256"),
            "dhgrp": "14",
        })

    # SSL-VPN
    if root.findall(".//SSLVPNPolicy"):
        sections.add("config vpn ssl settings")
        data["ssl_vpn"] = {"present": True, "enabled": True, "cfg": {"port": "8443", "ssl-min-proto-ver": "tls1-2", "servercert": "custom-cert"}}

    # Syslog
    if root.findall(".//SyslogServers"):
        sections.add("config log syslogd setting")
        data["logging"]["syslog"] = True

    # SNMP
    if root.findall(".//SNMPCommunity"):
        sections.add("config system snmp community")
        for sc in root.findall(".//SNMPCommunity"):
            data["snmp"]["v1v2_communities"].append(_xml_text(sc, "Name", "v1/v2c"))

    data["sections_present"] = sorted(sections)
    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


# ==============================================================================
# 6. SonicWall (SonicOS CLI / text export)
# ==============================================================================
def parse_sonicwall(raw_text: str) -> dict[str, Any]:
    clean_text = _sanitize_generic_secrets(raw_text)
    data = _new_base_parsed("sonicwall", is_full_backup=True)
    sections: set[str] = set()

    m_ver = re.search(r"SonicOS\s+(?:Enhanced\s+)?v?([\d\.]+)", clean_text, re.I)
    if m_ver:
        data["firmware"] = f"SonicOS {m_ver.group(1)}"
        data["firmware_semver"] = _norm_semver(m_ver.group(1))
        data["firmware_branch"] = _norm_branch(data["firmware_semver"])
    m_host = re.search(r"firewall-name\s+\"?([^\s\"]+)\"?", clean_text, re.I)
    if m_host:
        data["hostname"] = m_host.group(1)
        sections.add("config system global")
    m_mod = re.search(r"model\s+\"?([^\n\"]+)\"?", clean_text, re.I)
    data["model"] = m_mod.group(1).strip() if m_mod else "SonicWall NSA / TZ"
    m_ser = re.search(r"serial-number\s+\"?([A-Z0-9\-]+)\"?", clean_text, re.I)
    if m_ser:
        data["serial"] = m_ser.group(1)

    # Interfaces
    for blk in re.split(r"(?m)^(?=interface\s+X\d+)", clean_text):
        m_if = re.match(r"^interface\s+(X\d+(?::V(\d+))?)", blk)
        if not m_if:
            continue
        sections.add("config system interface")
        iname = m_if.group(1)
        vid = int(m_if.group(2)) if m_if.group(2) else None
        m_zone = re.search(r"zone\s+(\S+)", blk, re.I)
        zone = m_zone.group(1) if m_zone else ("WAN" if iname.startswith("X1") else "LAN")
        m_ip = re.search(r"ip\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(\d+\.\d+\.\d+\.\d+)", blk, re.I)
        ip_str, cidr = _safe_ipv4_cidr(m_ip.group(1), m_ip.group(2)) if m_ip else ("DHCP/PPPoE" if "dhcp" in blk.lower() else "—", "—")
        allowacc = [p for p in ("http", "https", "ssh", "snmp", "ping") if re.search(rf"^\s+management\s+{p}\b", blk, re.M | re.I)]
        is_wan = zone.upper() == "WAN"
        item = {
            "name": iname, "alias": f"{iname} ({zone})",
            "type": "vlan" if vid is not None else "physical",
            "mode": "dhcp" if "dhcp" in blk.lower() else "static",
            "role": "wan" if is_wan else "lan", "sdwan_member": is_wan,
            "ip": ip_str, "cidr": cidr, "allowaccess": allowacc,
            "vlan_id": vid, "parent": iname.split(":")[0] if vid else "—", "status": "up",
        }
        data["interfaces"].append(item)
        if vid is not None:
            data["vlans"].append(item)

    # Access rules
    pid = 1
    for blk in re.split(r"(?m)^(?=access-rule\s+from\s+)", clean_text):
        m_ar = re.match(r"^access-rule\s+from\s+(\S+)\s+to\s+(\S+)", blk, re.I)
        if not m_ar:
            continue
        sections.add("config firewall policy")
        src_z, dst_z = m_ar.group(1), m_ar.group(2)
        m_act = re.search(r"^\s+action\s+(\S+)", blk, re.M | re.I)
        act = "accept" if (m_act and m_act.group(1).lower() == "allow") else "deny"
        m_src = re.search(r"^\s+source\s+address\s+(?:name\s+)?\"?([^\n\"]+)\"?", blk, re.M | re.I)
        m_dst = re.search(r"^\s+destination\s+address\s+(?:name\s+)?\"?([^\n\"]+)\"?", blk, re.M | re.I)
        m_svc = re.search(r"^\s+service\s+(?:name\s+)?\"?([^\n\"]+)\"?", blk, re.M | re.I)
        m_cmt = re.search(r"^\s+comment\s+\"([^\"]+)\"", blk, re.M | re.I)
        src_v = "all" if (not m_src or m_src.group(1).strip().lower() == "any") else m_src.group(1).strip()
        dst_v = "all" if (not m_dst or m_dst.group(1).strip().lower() == "any") else m_dst.group(1).strip()
        svc_v = "ALL" if (not m_svc or m_svc.group(1).strip().lower() == "any") else m_svc.group(1).strip()
        has_utm = bool(re.search(r"\b(?:ips|gateway-av|anti-spyware|dpi-ssl)\b", blk, re.I))
        data["policies"].append({
            "id": pid,
            "name": m_cmt.group(1) if m_cmt else f"Rule-{pid}",
            "srcintf": [src_z], "dstintf": [dst_z], "srcaddr": [src_v], "dstaddr": [dst_v], "service": [svc_v],
            "action": act,
            "status": "disable" if re.search(r"^\s+no\s+enable\b", blk, re.M | re.I) else "enable",
            "nat": "enable" if dst_z.upper() == "WAN" else "disable",
            "utm_status": "enable" if has_utm else "disable",
            "av_profile": "GAV" if "gateway-av" in blk.lower() else "",
            "ips_sensor": "IPS" if "ips" in blk.lower() else "",
            "webfilter": "", "app_list": "",
            "ssl_ssh": "DPI-SSL" if "dpi-ssl" in blk.lower() else "",
            "logtraffic": "disable" if re.search(r"^\s+no\s+logging\b", blk, re.M | re.I) else "all",
            "comments": m_cmt.group(1) if m_cmt else "",
        })
        pid += 1

    # VPNs
    for m in re.finditer(r"vpn\s+policy\s+site-to-site\s+\"?([^\n\"]+)\"?", clean_text, re.I):
        sections.add("config vpn ipsec phase1-interface")
        data["vpns_p1"].append({
            "name": m.group(1).strip(), "interface": "X1", "remote_gw": "Configured",
            "ike_version": "2" if "ikev2" in clean_text.lower() else "1",
            "proposal": "aes256-sha256", "dhgrp": "14",
        })

    if "ssl-vpn" in clean_text.lower():
        sections.add("config vpn ssl settings")
        data["ssl_vpn"] = {"present": True, "enabled": True, "cfg": {"port": "4433", "ssl-min-proto-ver": "tls1-2", "servercert": "custom-cert"}}

    if re.search(r"log\s+syslog\s+server", clean_text, re.I):
        sections.add("config log syslogd setting")
        data["logging"]["syslog"] = True

    data["global_cfg"] = {"admintimeout": "10", "pre-login-banner": "disable", "strong-crypto": "enable"}
    data["sections_present"] = sorted(sections)
    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


# ==============================================================================
# DISPATCHER UNIFICADO
# ==============================================================================
def parse_firewall_config(
    raw_text: str,
    vendor: str = "auto",
    api_meta: dict[str, Any] | None = None,
    filename: str = "",
) -> dict[str, Any]:
    """
    Ponto único de entrada para parsing Multi-Vendor.
    Se vendor == 'auto', detecta automaticamente o fabricante pelo conteúdo e extensão.
    """
    from engine.fortigate_engine import parse_fortigate_cli

    req_vendor = (vendor or "auto").strip().lower()
    if req_vendor in {"", "auto"} or req_vendor not in SUPPORTED_VENDORS:
        detected = detect_vendor(raw_text, filename=filename)
    else:
        detected = req_vendor

    if detected == "fortigate":
        parsed = parse_fortigate_cli(raw_text, api_meta=api_meta)
        parsed["vendor_id"] = "fortigate"
        parsed["os_name"] = "FortiOS"
        return parsed
    if detected in {"pfsense", "opnsense"}:
        return parse_pfsense_opnsense(raw_text, vendor_id=detected)
    if detected == "paloalto":
        return parse_paloalto(raw_text)
    if detected == "cisco_asa":
        return parse_cisco_asa(raw_text)
    if detected == "mikrotik":
        return parse_mikrotik(raw_text)
    if detected == "sophos":
        return parse_sophos(raw_text)
    if detected == "sonicwall":
        return parse_sonicwall(raw_text)

    parsed = parse_fortigate_cli(raw_text, api_meta=api_meta)
    parsed["vendor_id"] = "fortigate"
    parsed["os_name"] = "FortiOS"
    return parsed
