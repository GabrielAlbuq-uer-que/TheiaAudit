import ipaddress
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path
from packaging.version import InvalidVersion, Version

DEFAULT_ADVISORIES_PATH = Path(__file__).resolve().parent.parent / "data" / "fortios_advisories.json"


def sanitize_fortios_cli(text: str) -> str:
    text = re.sub(
        r"(set\s+(?:password|psksecret|passwd|auth-password|priv-password|community|secret|private-key)\s+).*",
        r"\1***REDACTED***",
        text,
        flags=re.I,
    )
    text = re.sub(r"ENC\s+[A-Za-z0-9+/=]{16,}", "ENC ***REDACTED***", text)
    return text


def _tokenize_forti_values(val_str: str) -> list[str]:
    tokens = re.findall(r'"([^"]*)"|(\S+)', val_str.strip())
    return [a if a != "" else b for a, b in tokens]


def extract_config_blocks(text: str) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    stack: list[tuple[str, list[str]]] = []
    wrapper_headers = {"config global", "config vdom"}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not stack and line.lower() in wrapper_headers:
            continue
        if not stack and (re.match(r"^edit\s+\S+$", line, re.I) or line.lower() in {"next", "end"}):
            continue

        if line.lower().startswith("config "):
            header = re.sub(r"\s+", " ", line).lower()
            stack.append((header, [raw_line]))
        elif line.lower() == "end":
            if stack:
                header, buf = stack.pop()
                buf.append(raw_line)
                if stack:
                    stack[-1][1].extend(buf)
                else:
                    blocks.setdefault(header, []).append("\n".join(buf))
        elif stack:
            stack[-1][1].append(raw_line)
    return blocks


def parse_edit_entries(block_text: str):
    entries = []
    lines = block_text.splitlines()
    if len(lines) < 2:
        return entries

    in_edit, current_id = False, ""
    fields, subblocks = {}, {}
    sub_stack: list[tuple[str, list[str]]] = []

    for raw in lines[1:-1]:
        s = raw.strip()
        if not s:
            continue
        if sub_stack:
            if s.lower().startswith("config "):
                sub_stack.append((re.sub(r"\s+", " ", s).lower(), [raw]))
            elif s.lower() == "end":
                sh, sbuf = sub_stack.pop()
                sbuf.append(raw)
                if sub_stack:
                    sub_stack[-1][1].extend(sbuf)
                else:
                    subblocks.setdefault(sh, []).append("\n".join(sbuf))
            else:
                sub_stack[-1][1].append(raw)
            continue

        m_edit = re.match(r'^edit\s+"?([^"]+)"?$', s, re.I)
        if m_edit and not in_edit:
            in_edit, current_id, fields, subblocks = True, m_edit.group(1).strip(), {}, {}
        elif s.lower() == "next" and in_edit:
            entries.append((current_id, fields, subblocks))
            in_edit = False
        elif in_edit:
            if s.lower().startswith("config "):
                sub_stack.append((re.sub(r"\s+", " ", s).lower(), [raw]))
            else:
                m_set = re.match(r"^set\s+(\S+)\s+(.*)$", s, re.I)
                if m_set:
                    fields[m_set.group(1).lower()] = _tokenize_forti_values(m_set.group(2))
    return entries


def parse_simple_set_block(block_text: str):
    lines = block_text.splitlines()
    inner = lines[1:-1] if len(lines) >= 2 else lines
    fields, subblocks = {}, {}
    sub_stack: list[tuple[str, list[str]]] = []

    for raw in inner:
        s = raw.strip()
        if not s:
            continue
        if sub_stack:
            if s.lower().startswith("config "):
                sub_stack.append((re.sub(r"\s+", " ", s).lower(), [raw]))
            elif s.lower() == "end":
                sh, sbuf = sub_stack.pop()
                sbuf.append(raw)
                if sub_stack:
                    sub_stack[-1][1].extend(sbuf)
                else:
                    subblocks.setdefault(sh, []).append("\n".join(sbuf))
            else:
                sub_stack[-1][1].append(raw)
            continue

        if s.lower().startswith("config "):
            sub_stack.append((re.sub(r"\s+", " ", s).lower(), [raw]))
        else:
            m_set = re.match(r"^set\s+(\S+)\s+(.*)$", s, re.I)
            if m_set:
                fields[m_set.group(1).lower()] = _tokenize_forti_values(m_set.group(2))
    return fields, subblocks


# Mapa de builds oficiais FortiOS (branch, build) -> semver exato,
# usado quando o cabeçalho '#config-version=' de um backup .conf traz apenas 2 dígitos (ex.: 7.04-FW-build2902).
FORTIOS_BUILD_MAP: dict[tuple[str, str], str] = {
    # 7.4.x
    ("7.4", "2902"): "7.4.12",
    ("7.4", "2878"): "7.4.11",
    ("7.4", "2867"): "7.4.10",
    ("7.4", "2829"): "7.4.9",
    ("7.4", "2795"): "7.4.8",
    ("7.4", "2731"): "7.4.7",
    ("7.4", "2726"): "7.4.6",
    ("7.4", "2702"): "7.4.5",
    ("7.4", "2662"): "7.4.4",
    ("7.4", "2573"): "7.4.3",
    ("7.4", "2571"): "7.4.2",
    ("7.4", "2463"): "7.4.1",
    ("7.4", "2360"): "7.4.0",
    # 7.2.x
    ("7.2", "1740"): "7.2.11",
    ("7.2", "1706"): "7.2.10",
    ("7.2", "1688"): "7.2.9",
    ("7.2", "1639"): "7.2.8",
    ("7.2", "1577"): "7.2.7",
    ("7.2", "1575"): "7.2.6",
    ("7.2", "1517"): "7.2.5",
    ("7.2", "1396"): "7.2.4",
    ("7.2", "1262"): "7.2.3",
    ("7.2", "1255"): "7.2.2",
    ("7.2", "1254"): "7.2.1",
    ("7.2", "1157"): "7.2.0",
    # 7.0.x
    ("7.0", "0673"): "7.0.17",
    ("7.0", "673"): "7.0.17",
    ("7.0", "0632"): "7.0.16",
    ("7.0", "632"): "7.0.16",
    ("7.0", "0601"): "7.0.15",
    ("7.0", "601"): "7.0.15",
    ("7.0", "0600"): "7.0.14",
    ("7.0", "600"): "7.0.14",
    ("7.0", "0566"): "7.0.13",
    ("7.0", "566"): "7.0.13",
    ("7.0", "0523"): "7.0.12",
    ("7.0", "523"): "7.0.12",
    # 7.6.x
    ("7.6", "3401"): "7.6.0",
    ("7.6", "3425"): "7.6.1",
    ("7.6", "3462"): "7.6.2",
    ("7.6", "3510"): "7.6.3",
    ("7.6", "3596"): "7.6.4",
}


def _normalize_semver(firmware_str: str | None) -> str | None:
    """Extrai semver 'X.Y.Z' normalizado (removendo zeros à esquerda como 7.04.12 -> 7.4.12)."""
    if not firmware_str:
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", str(firmware_str))
    if not m:
        return None
    return f"{int(m.group(1))}.{int(m.group(2))}.{int(m.group(3))}"


def _extract_branch(firmware_str: str | None) -> str | None:
    """Extrai branch 'X.Y' normalizada mesmo quando o backup .conf traz apenas 2 dígitos (ex.: 7.04 -> 7.4)."""
    if not firmware_str:
        return None
    m = re.search(r"(\d+)\.(\d+)", str(firmware_str))
    if not m:
        return None
    return f"{int(m.group(1))}.{int(m.group(2))}"


def _extract_build(firmware_str: str | None) -> str | None:
    if not firmware_str:
        return None
    m = re.search(r"build\s*0*(\d+)", str(firmware_str), re.I)
    return m.group(1) if m else None


def _extract_semver(firmware_str: str) -> str | None:
    return _normalize_semver(firmware_str)


def parse_fortigate_cli(raw_text: str, api_meta: dict | None = None) -> dict:
    text = sanitize_fortios_cli(raw_text)
    is_full_backup = bool(re.search(r"^#config-version=", text, re.M))
    blocks = extract_config_blocks(text)

    data = {
        "vendor": "Fortinet (FortiGate)",
        "is_full_backup": is_full_backup,
        "sections_present": sorted(blocks.keys()),
        "hostname": "Não identificado",
        "model": "Não identificado",
        "serial": "Não identificado",
        "firmware": "Não identificado",
        "firmware_semver": None,
        "firmware_branch": None,
        "firmware_build": None,
        "firmware_semver_source": None,
        "vdom_mode": "Não informado",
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

    # Aceita modelos com hífen/underscore (ex.: FG100F, FGT_60F, FG-100F, FGVM64_KVM) e versões 2 ou 3 dígitos (ex.: 7.04 ou 7.4.12)
    m_cfgver = re.search(r"^#config-version=([A-Za-z0-9_\-]+?)-(\d+\.\d+(?:\.\d+)?)-FW-build(\d+)", text, re.M)
    if m_cfgver:
        data["model"] = m_cfgver.group(1)
        data["firmware"] = f"v{m_cfgver.group(2)} build{m_cfgver.group(3)}"
        data["firmware_build"] = m_cfgver.group(3).lstrip("0") or m_cfgver.group(3)

    m_buildno = re.search(r"^#buildno=(\d+)", text, re.M)
    if m_buildno and not data["firmware_build"]:
        data["firmware_build"] = m_buildno.group(1).lstrip("0") or m_buildno.group(1)

    m_ver = re.search(
        r"(?:Current\s+Firmware\s+)?Version:\s*((?:FortiGate|FortiWiFi|FortiFirewall|FG)[A-Za-z0-9_\-]*)\s+(v?\d+\.\d+(?:\.\d+)?[^\n]*)",
        text,
        re.I,
    )
    if m_ver:
        data["model"], data["firmware"] = m_ver.group(1).strip(), m_ver.group(2).strip()
    m_ser = re.search(r"Serial-Number:\s*([A-Z0-9]+)", text, re.I)
    if m_ser:
        data["serial"] = m_ser.group(1).strip()
    m_host = re.search(r"Hostname:\s*(\S+)", text, re.I)
    if m_host:
        data["hostname"] = m_host.group(1).strip()
    m_vdom = re.search(r"Virtual domain configuration:\s*([^\n]+)", text, re.I)
    if m_vdom:
        data["vdom_mode"] = m_vdom.group(1).strip()

    # Enriquece com metadados da REST API FortiOS quando disponíveis (possuem versão exata X.Y.Z, build e serial)
    if api_meta:
        api_ver = str(api_meta.get("version") or "").strip()
        api_build = str(api_meta.get("build") or "").strip()
        api_serial = str(api_meta.get("serial") or "").strip()
        if api_serial and data["serial"] == "Não identificado":
            data["serial"] = api_serial
        if api_build and not data["firmware_build"]:
            data["firmware_build"] = api_build.lstrip("0") or api_build
        if api_ver:
            api_semver = _normalize_semver(api_ver)
            if api_semver:
                b_suffix = f" build{api_build}" if api_build else ""
                data["firmware"] = f"v{api_semver}{b_suffix}"
                data["firmware_semver"] = api_semver
                data["firmware_semver_source"] = "api"

    if not data["firmware_build"]:
        data["firmware_build"] = _extract_build(data["firmware"])

    if not data["firmware_semver"]:
        exact_semver = _normalize_semver(data["firmware"])
        if exact_semver:
            data["firmware_semver"] = exact_semver
            data["firmware_semver_source"] = "exact"

    data["firmware_branch"] = _extract_branch(data["firmware_semver"] or data["firmware"])

    # Se o dump trouxe apenas branch (ex.: 7.04) + build (ex.: 2902), tenta resolver o semver exato pelo build map
    if not data["firmware_semver"] and data["firmware_branch"] and data["firmware_build"]:
        mapped = FORTIOS_BUILD_MAP.get((data["firmware_branch"], data["firmware_build"]))
        if mapped:
            data["firmware_semver"] = mapped
            data["firmware_semver_source"] = "build_map"
            data["firmware"] = f"v{mapped} build{data['firmware_build']}"
        else:
            data["firmware_semver_source"] = "branch_only"

    if "config system global" in blocks:
        g_fields, _ = parse_simple_set_block(blocks["config system global"][0])
        data["global_cfg"] = {k: " ".join(v) for k, v in g_fields.items()}
        if "hostname" in g_fields:
            data["hostname"] = g_fields["hostname"][0]

    sdwan_key = (
        "config system sdwan"
        if "config system sdwan" in blocks
        else ("config system virtual-wan-link" if "config system virtual-wan-link" in blocks else None)
    )
    sdwan_member_names = set()
    if sdwan_key:
        sd_fields, sd_subs = parse_simple_set_block(blocks[sdwan_key][0])
        data["sdwan"]["enabled"] = sd_fields.get("status", ["enable"])[0].lower() == "enable"
        for z_blk in sd_subs.get("config zone", []):
            for zname, _, _ in parse_edit_entries(z_blk):
                data["sdwan"]["zones"].append(zname)
        for m_blk in sd_subs.get("config members", []):
            for mid, mf, _ in parse_edit_entries(m_blk):
                iface_name = mf.get("interface", [""])[0]
                if iface_name:
                    sdwan_member_names.add(iface_name)
                    data["sdwan"]["members"].append(
                        {"seq": mid, "interface": iface_name, "zone": mf.get("zone", ["virtual-wan-link"])[0], "gateway": mf.get("gateway", ["automático"])[0]}
                    )
        for hc_blk in sd_subs.get("config health-check", []):
            for hc_name, hcf, _ in parse_edit_entries(hc_blk):
                data["sdwan"]["health_checks"].append(
                    {"name": hc_name, "server": ", ".join(hcf.get("server", [])), "protocol": hcf.get("protocol", ["ping"])[0]}
                )

    if "config system interface" in blocks:
        for blk in blocks["config system interface"]:
            for name, f, _ in parse_edit_entries(blk):
                ip_vals = f.get("ip", [])
                ip_addr, cidr = "DHCP/PPPoE", "—"
                if len(ip_vals) >= 2 and ip_vals[0] != "0.0.0.0":
                    try:
                        iface = ipaddress.IPv4Interface(f"{ip_vals[0]}/{ip_vals[1]}")
                        ip_addr, cidr = str(iface), str(iface.network)
                    except ValueError:
                        ip_addr = " ".join(ip_vals)

                mode = f.get("mode", ["static"])[0].lower()
                role = f.get("role", [""])[0].lower()
                if not role:
                    role = "wan" if (name in sdwan_member_names or mode == "pppoe" or any(k in name.lower() for k in ("wan", "ppp", "link"))) else "lan"

                vid = int(f["vlanid"][0]) if "vlanid" in f and f["vlanid"][0].isdigit() else None
                item = {
                    "name": name, "alias": f.get("alias", [name])[0], "type": f.get("type", ["physical"])[0].lower(),
                    "mode": mode, "role": role, "sdwan_member": name in sdwan_member_names,
                    "ip": ip_addr, "cidr": cidr, "allowaccess": [a.lower() for a in f.get("allowaccess", [])],
                    "vlan_id": vid, "parent": f.get("interface", ["—"])[0], "status": f.get("status", ["up"])[0].lower(),
                }
                data["interfaces"].append(item)
                if vid is not None:
                    data["vlans"].append(item)

    if "config system admin" in blocks:
        for blk in blocks["config system admin"]:
            for uname, f, _ in parse_edit_entries(blk):
                trusthosts = [" ".join(f[k]) for k in sorted(f.keys()) if re.match(r"^trusthost\d+$", k) and f[k][0] != "0.0.0.0"]
                data["admins"].append({
                    "user": uname, "accprofile": f.get("accprofile", ["super_admin"])[0],
                    "trusthosts": trusthosts, "has_trusthost": len(trusthosts) > 0,
                    "mfa": f.get("two-factor", ["disable"])[0].lower() != "disable",
                })

    if "config firewall policy" in blocks:
        for blk in blocks["config firewall policy"]:
            for pid, f, _ in parse_edit_entries(blk):
                if not pid.isdigit():
                    continue
                data["policies"].append({
                    "id": int(pid), "name": f.get("name", [f"Policy-{pid}"])[0],
                    "srcintf": f.get("srcintf", []), "dstintf": f.get("dstintf", []),
                    "srcaddr": f.get("srcaddr", []), "dstaddr": f.get("dstaddr", []),
                    "service": f.get("service", []), "action": f.get("action", ["deny"])[0].lower(),
                    "status": f.get("status", ["enable"])[0].lower(), "nat": f.get("nat", ["disable"])[0].lower(),
                    "utm_status": f.get("utm-status", ["disable"])[0].lower(),
                    "av_profile": f.get("av-profile", [""])[0], "ips_sensor": f.get("ips-sensor", [""])[0],
                    "webfilter": f.get("webfilter-profile", [""])[0], "app_list": f.get("application-list", [""])[0],
                    "ssl_ssh": f.get("ssl-ssh-profile", [""])[0], "logtraffic": f.get("logtraffic", ["utm"])[0].lower(),
                    "comments": f.get("comments", [""])[0],
                })

    if "config firewall local-in-policy" in blocks:
        for blk in blocks["config firewall local-in-policy"]:
            for pid, f, _ in parse_edit_entries(blk):
                if f.get("status", ["enable"])[0].lower() != "disable":
                    data["local_in_policies"].append({
                        "id": pid, "intf": f.get("intf", ["any"])[0],
                        "srcaddr": f.get("srcaddr", ["all"]), "service": f.get("service", ["ALL"]),
                        "action": f.get("action", ["deny"])[0].lower(),
                    })

    if "config firewall vip" in blocks:
        for blk in blocks["config firewall vip"]:
            for vname, f, _ in parse_edit_entries(blk):
                data["vips"].append({
                    "name": vname, "extintf": f.get("extintf", ["any"])[0], "extip": f.get("extip", [""])[0],
                    "mappedip": ", ".join(f.get("mappedip", [])), "portforward": f.get("portforward", ["disable"])[0].lower(),
                    "protocol": f.get("protocol", ["tcp"])[0].lower(), "extport": f.get("extport", ["ALL"])[0],
                    "mappedport": f.get("mappedport", ["ALL"])[0],
                })
    if "config firewall vipgrp" in blocks:
        for blk in blocks["config firewall vipgrp"]:
            for gname, f, _ in parse_edit_entries(blk):
                data["vip_groups"][gname] = f.get("member", [])

    if "config vpn ipsec phase1-interface" in blocks:
        for blk in blocks["config vpn ipsec phase1-interface"]:
            for vname, f, _ in parse_edit_entries(blk):
                data["vpns_p1"].append({
                    "name": vname, "interface": f.get("interface", [""])[0], "remote_gw": f.get("remote-gw", ["Dialup"])[0],
                    "ike_version": f.get("ike-version", ["1"])[0], "proposal": " ".join(f.get("proposal", ["aes128-sha256"])),
                    "dhgrp": " ".join(f.get("dhgrp", ["14"])),
                })
    if "config vpn ipsec phase2-interface" in blocks:
        for blk in blocks["config vpn ipsec phase2-interface"]:
            for vname, f, _ in parse_edit_entries(blk):
                data["vpns_p2"].append({
                    "name": vname, "phase1name": f.get("phase1name", [""])[0],
                    "proposal": " ".join(f.get("proposal", ["aes128-sha256"])),
                    "pfs": f.get("pfs", ["enable"])[0].lower(), "dhgrp": " ".join(f.get("dhgrp", ["14"])),
                })

    if "config vpn ssl settings" in blocks:
        ssl_f, _ = parse_simple_set_block(blocks["config vpn ssl settings"][0])
        src_if = ssl_f.get("source-interface", [])
        status_ssl = ssl_f.get("status", ["enable" if src_if else "disable"])[0].lower()
        data["ssl_vpn"] = {"present": True, "enabled": status_ssl == "enable" and len(src_if) > 0, "cfg": {k: " ".join(v) for k, v in ssl_f.items()}}

    for k in ("config log syslogd setting", "config log syslogd2 setting", "config log syslogd3 setting"):
        if k in blocks:
            sf, _ = parse_simple_set_block(blocks[k][0])
            if sf.get("status", ["disable"])[0].lower() == "enable":
                data["logging"]["syslog"] = True
    if "config log fortianalyzer setting" in blocks:
        sf, _ = parse_simple_set_block(blocks["config log fortianalyzer setting"][0])
        if sf.get("status", ["disable"])[0].lower() == "enable":
            data["logging"]["fortianalyzer"] = True
    if "config log fortianalyzer-cloud setting" in blocks:
        sf, _ = parse_simple_set_block(blocks["config log fortianalyzer-cloud setting"][0])
        if sf.get("status", ["disable"])[0].lower() == "enable":
            data["logging"]["faz_cloud"] = True

    if "config system snmp community" in blocks:
        for blk in blocks["config system snmp community"]:
            for cid, f, _ in parse_edit_entries(blk):
                if f.get("status", ["enable"])[0].lower() == "enable":
                    data["snmp"]["v1v2_communities"].append(f.get("name", [f"id-{cid}"])[0])
    if "config system snmp user" in blocks:
        for blk in blocks["config system snmp user"]:
            for uname, f, _ in parse_edit_entries(blk):
                if f.get("status", ["enable"])[0].lower() == "enable":
                    data["snmp"]["v3_users"].append(uname)

    data["vlans"].sort(key=lambda x: x["vlan_id"])
    return data


def _covers(broad: list[str], narrow: list[str], wildcards: set[str]) -> bool:
    b_low, n_low = {x.lower() for x in broad}, {x.lower() for x in narrow}
    return bool(b_low & wildcards) or (bool(n_low) and n_low.issubset(b_low))


def detect_shadow_rules(policies: list[dict]) -> list[dict]:
    active = [p for p in policies if p["status"] == "enable"]
    shadows = []
    for idx, lower in enumerate(active):
        for upper in active[:idx]:
            if (
                _covers(upper["srcintf"], lower["srcintf"], {"any"})
                and _covers(upper["dstintf"], lower["dstintf"], {"any"})
                and _covers(upper["srcaddr"], lower["srcaddr"], {"all"})
                and _covers(upper["dstaddr"], lower["dstaddr"], {"all"})
                and _covers(upper["service"], lower["service"], {"all"})
            ):
                shadows.append({
                    "shadowed_id": lower["id"], "shadowed_name": lower["name"],
                    "shadowed_by_id": upper["id"], "shadowed_by_name": upper["name"],
                    "reason": f"Política #{upper['id']} ({upper['name']}) no topo já cobre {', '.join(lower['srcintf'])}->{', '.join(lower['dstintf'])} / {', '.join(lower['service'])}.",
                })
                break
    return shadows


def detect_orphan_vips(parsed: dict) -> list[dict]:
    referenced_dst = {dst for p in parsed["policies"] for dst in p["dstaddr"]}
    referenced_vips = set(referenced_dst)
    for gname, members in parsed["vip_groups"].items():
        if gname in referenced_dst:
            referenced_vips.update(members)
    return [v for v in parsed["vips"] if v["name"] not in referenced_vips]


def detect_outbound_no_ssl_inspection(parsed: dict) -> list[dict]:
    wan_targets = {i["name"].lower() for i in parsed["interfaces"] if i["role"] == "wan"} | {"virtual-wan-link", "sd-wan"} | {z.lower() for z in parsed["sdwan"].get("zones", [])}
    missing = []
    for p in parsed["policies"]:
        if p["status"] == "enable" and p["action"] == "accept" and (set(d.lower() for d in p["dstintf"]) & wan_targets):
            ssl_prof = (p.get("ssl_ssh") or "").strip().lower()
            if not ssl_prof or ssl_prof == "no-inspection":
                missing.append(p)
    return missing


def _version_in_range(current_v: Version, rng: dict) -> bool:
    """Verifica com precisão matemática (limites inclusivos e exclusivos) se current_v pertence à faixa afetada."""
    try:
        start_exc = rng.get("start_excluding")
        v_min = rng.get("min")
        end_exc = rng.get("end_excluding")
        v_max = rng.get("max")

        if start_exc:
            if current_v <= Version(start_exc):
                return False
        elif v_min:
            if current_v < Version(v_min):
                return False

        if end_exc:
            if current_v >= Version(end_exc):
                return False
        elif v_max:
            if current_v > Version(v_max):
                return False
        return True
    except InvalidVersion:
        return False


def check_firmware_and_cves(parsed: dict, advisories_path: Path | None = None) -> dict:
    from engine.sync_cves import VENDOR_DEFAULT_BRANCHES, get_advisories_path

    vendor_id = str(parsed.get("vendor_id") or "fortigate").lower()
    os_name = parsed.get("os_name") or ("FortiOS" if vendor_id == "fortigate" else parsed.get("vendor", "Firewall"))
    resolved_path = advisories_path or get_advisories_path(vendor_id)

    semver_str = _normalize_semver(parsed.get("firmware_semver") or parsed.get("firmware"))
    branch_str = parsed.get("firmware_branch") or _extract_branch(semver_str or parsed.get("firmware"))
    build_str = parsed.get("firmware_build") or _extract_build(parsed.get("firmware"))

    # Tenta resolver semver via build map apenas para FortiGate
    if vendor_id == "fortigate" and not semver_str and branch_str and build_str:
        semver_str = FORTIOS_BUILD_MAP.get((branch_str, build_str))

    report = {
        "vendor_id": vendor_id,
        "os_name": os_name,
        "semver": semver_str,
        "branch": branch_str,
        "build": build_str,
        "semver_source": parsed.get("firmware_semver_source"),
        "needs_patch_version": bool(branch_str and not semver_str),
        "advisories_missing": not resolved_path.exists(),
        "branch_status": "Desconhecido",
        "eos_date": None,
        "is_eos": False,
        "matched_cves": [],
        "active_critical_cves": [],
        "severity_counts": {"Crítica": 0, "Alta": 0, "Média": 0, "Baixa": 0},
        "active_severity_counts": {"Crítica": 0, "Alta": 0, "Média": 0, "Baixa": 0},
        "advisories_updated_at": None,
    }

    adv: dict = {}
    if resolved_path.exists():
        adv = json.loads(resolved_path.read_text(encoding="utf-8"))
        report["advisories_updated_at"] = adv.get("updated_at")

    if vendor_id == "fortigate" and not semver_str and branch_str and build_str:
        extra_map = adv.get("build_map") or {}
        mapped = extra_map.get(f"{branch_str}:{build_str}") or extra_map.get(str(build_str))
        if mapped:
            semver_str = _normalize_semver(mapped)
            report["semver"] = semver_str
            report["needs_patch_version"] = False

    current_v = None
    if semver_str:
        try:
            current_v = Version(semver_str)
            branch_str = f"{current_v.major}.{current_v.minor}"
            report["branch"] = branch_str
        except InvalidVersion:
            current_v = None

    branches_map = dict(VENDOR_DEFAULT_BRANCHES.get(vendor_id, {}))
    branches_map.update(adv.get("branches") or {})

    if branch_str:
        b_info = branches_map.get(branch_str)
        if b_info:
            report["eos_date"] = b_info.get("eos")
            report["is_eos"] = b_info.get("status") == "EoS" or date.today() > date.fromisoformat(b_info["eos"])
            report["branch_status"] = "End-of-Support (EoS)" if report["is_eos"] else f"Suportada (EoS em {b_info['eos']})"

    if current_v is None or not adv:
        return report

    wan_ifaces = [i for i in parsed.get("interfaces", []) if i.get("role") == "wan" and i.get("status") != "down"]
    module_state = {
        "ssl_vpn": parsed.get("ssl_vpn", {}).get("enabled", False),
        "wan_mgmt": any(any(p in {"http", "https"} for p in w.get("allowaccess", [])) for w in wan_ifaces),
        "fgfm": any("fgfm" in w.get("allowaccess", []) for w in wan_ifaces),
        "any": True,
    }

    sev_rank = {"Crítica": 0, "Alta": 1, "Média": 2, "Baixa": 3}

    for cve in adv.get("cves", []):
        for rng in cve.get("affected_ranges", []):
            if _version_in_range(current_v, rng):
                mod = cve.get("module", "any")
                is_exposed = module_state.get(mod, True)
                base_sev = cve.get("severity", "Média")
                if base_sev not in sev_rank:
                    base_sev = "Média"
                eff_sev = base_sev if is_exposed else "Baixa (Módulo inativo)"
                entry = {
                    "cve": cve["cve"],
                    "advisory_id": cve.get("advisory_id", ""),
                    "advisory_url": cve.get("advisory_url", ""),
                    "cvss": cve.get("cvss", 0.0),
                    "base_severity": base_sev,
                    "title": cve["title"],
                    "module": mod,
                    "module_exposed": is_exposed,
                    "known_exploited": bool(cve.get("known_exploited", False)),
                    "published": cve.get("published", ""),
                    "effective_severity": eff_sev,
                    "fixed_in": rng.get("fixed", "Consultar boletim"),
                    "recommendation": cve.get("recommendation", ""),
                }
                report["matched_cves"].append(entry)
                report["severity_counts"][base_sev] = report["severity_counts"].get(base_sev, 0) + 1
                if is_exposed:
                    report["active_severity_counts"][base_sev] = report["active_severity_counts"].get(base_sev, 0) + 1
                    if base_sev in {"Crítica", "Alta"}:
                        report["active_critical_cves"].append(entry)
                break

    report["matched_cves"].sort(
        key=lambda x: (
            0 if x["module_exposed"] else 1,
            sev_rank.get(x["base_severity"], 9),
            0 if x["known_exploited"] else 1,
            -float(x["cvss"]),
            x["cve"],
        )
    )
    report["active_critical_cves"].sort(
        key=lambda x: (
            sev_rank.get(x["base_severity"], 9),
            0 if x["known_exploited"] else 1,
            -float(x["cvss"]),
            x["cve"],
        )
    )
    return report


def audit_fortigate(parsed: dict, advisories_path: Path | None = None) -> dict:
    vendor_id = str(parsed.get("vendor_id") or "fortigate").lower()
    os_name = parsed.get("os_name") or ("FortiOS" if vendor_id == "fortigate" else parsed.get("vendor", "Firewall"))
    is_fg = vendor_id == "fortigate"
    bench_ref = "CIS FortiGate" if is_fg else f"CIS Firewall Benchmark ({os_name})"
    sections = set(parsed["sections_present"])
    is_full = parsed["is_full_backup"]
    criteria, findings = [], []

    shadow_rules = detect_shadow_rules(parsed["policies"])
    orphan_vips = detect_orphan_vips(parsed)
    no_ssl_outbound = detect_outbound_no_ssl_inspection(parsed)
    fw_check = check_firmware_and_cves(parsed, advisories_path)

    def record_criterion(cid, pilar, nome, ref, peso, status, pontos, regra, evidencia):
        criteria.append({
            "id": cid, "pilar": pilar, "criterio": nome, "referencia": ref, "peso_max": peso,
            "status": status, "pontos_obtidos": round(pontos, 2), "regra_calculo": regra, "evidencia": evidencia,
        })

    def add_finding(sev, cat, title, plain, tech, rec, cli_fix="", ref=bench_ref):
        findings.append({
            "severidade": sev, "categoria": cat, "titulo": title, "linguagem_simples": plain,
            "detalhe_tecnico": tech, "recomendacao": rec, "correcao_cli": cli_fix if is_fg else "", "referencia": ref,
        })

    has_ifaces = "config system interface" in sections
    has_global = "config system global" in sections or is_full

    # C01 (14 pts)
    if not has_ifaces:
        record_criterion("C01", "Gestão & Acesso", "Superfície de Gestão WAN", "CIS 2.1.1", 14, "Não avaliado", 0,
                         "14 pts sem gestão na WAN; 4 pts apenas HTTPS/SSH; 0 pts se HTTP/Telnet/SNMP.", "Bloco ausente.")
    else:
        wans = [i for i in parsed["interfaces"] if i["role"] == "wan" and i["status"] != "down"]
        critical_exp = [f"{w['name']} ({', '.join(p for p in w['allowaccess'] if p in {'http', 'telnet', 'snmp'})})" for w in wans if any(p in {'http', 'telnet', 'snmp'} for p in w["allowaccess"])]
        high_exp = [f"{w['name']} ({', '.join(p for p in w['allowaccess'] if p in {'https', 'ssh', 'fgfm'})})" for w in wans if any(p in {'https', 'ssh', 'fgfm'} for p in w["allowaccess"])]
        if not critical_exp and not high_exp:
            record_criterion("C01", "Gestão & Acesso", "Superfície de Gestão WAN", "CIS 2.1.1", 14, "Aprovado", 14,
                             "14 pts sem gestão na WAN; 4 pts HTTPS/SSH; 0 pts HTTP/Telnet/SNMP.", f"{len(wans)} WAN(s) sem gestão exposta.")
        elif critical_exp:
            record_criterion("C01", "Gestão & Acesso", "Superfície de Gestão WAN", "CIS 2.1.1", 14, "Reprovado", 0,
                             "14 pts sem gestão na WAN; 4 pts HTTPS/SSH; 0 pts HTTP/Telnet/SNMP.", f"Exposição crítica: {'; '.join(critical_exp + high_exp)}.")
            add_finding("Crítica", "Superfície de Ataque", "Serviços administrativos inseguros na WAN",
                        "Administração aberta na internet com protocolos sem criptografia ou de alto risco.",
                        f"WANs expostas: {'; '.join(critical_exp + high_exp)}.",
                        "Remover HTTP, Telnet, SNMP e gestão direta da WAN; administrar apenas via VPN.",
                        'config system interface\n  edit "<WAN>"\n    set allowaccess ping\n  next\nend', "CIS 2.1.1")
        else:
            record_criterion("C01", "Gestão & Acesso", "Superfície de Gestão WAN", "CIS 2.1.1", 14, "Parcial", 4,
                             "14 pts sem gestão na WAN; 4 pts HTTPS/SSH; 0 pts HTTP/Telnet/SNMP.", f"Gestão exposta na WAN: {'; '.join(high_exp)}.")
            add_finding("Alta", "Superfície de Ataque", "Gestão HTTPS/SSH/FGFM exposta na WAN",
                        "Portal administrativo acessível pela internet, sujeito a força bruta e CVEs.",
                        f"WANs com gestão: {'; '.join(high_exp)}.",
                        "Desabilitar HTTPS/SSH/FGFM na WAN e administrar via VPN ou IP dedicado com local-in-policy.",
                        'config system interface\n  edit "<WAN>"\n    set allowaccess ping\n  next\nend', "CIS 2.1.1")

    # C02 (5 pts)
    if not has_ifaces and not has_global:
        record_criterion("C02", "Gestão & Acesso", "Protocolos Seguros (LAN/Global)", "CIS 2.1.2 / 2.5.1", 5, "Não avaliado", 0,
                         "2.5 pts sem HTTP/Telnet em LAN + 2.5 pts strong-crypto ativo.", "Blocos ausentes.")
    else:
        lan_clear = [f"{i['name']} ({', '.join(p for p in i['allowaccess'] if p in {'http', 'telnet'})})" for i in parsed["interfaces"] if i["role"] != "wan" and any(p in {"http", "telnet"} for p in i["allowaccess"])]
        strong_ok = parsed["global_cfg"].get("strong-crypto", "enable").lower() != "disable"
        peso_c02 = (2.5 if has_ifaces else 0) + (2.5 if has_global else 0)
        pts = (2.5 if (has_ifaces and not lan_clear) else 0.0) + (2.5 if (has_global and strong_ok) else 0.0)
        record_criterion("C02", "Gestão & Acesso", "Protocolos Seguros (LAN/Global)", "CIS 2.1.2 / 2.5.1", peso_c02,
                         "Aprovado" if pts == peso_c02 else ("Parcial" if pts > 0 else "Reprovado"), pts,
                         "2.5 pts sem HTTP/Telnet em LAN + 2.5 pts strong-crypto ativo.",
                         f"LAN em texto claro: {len(lan_clear)} | strong-crypto: {'ativo' if strong_ok else 'inativo'}.")
        if has_ifaces and lan_clear:
            add_finding("Média", "Criptografia de Gestão", "HTTP ou Telnet habilitado em interface interna",
                        "Credenciais trafegam sem criptografia na rede interna.", f"Interfaces: {', '.join(lan_clear)}.",
                        "Manter apenas HTTPS e SSH nas interfaces internas.", "", "CIS 2.1.2")

    # C03 (10 pts)
    if "config system admin" not in sections:
        record_criterion("C03", "Gestão & Acesso", "Controle de Acesso Admin (TrustedHosts & MFA)", "CIS 2.4.2", 10, "Não avaliado", 0,
                         "5 pts (trusthost) + 3 pts (MFA) + 2 pts (conta 'admin' protegida).", "Bloco ausente.")
    else:
        admins = parsed["admins"]
        t_adm = len(admins)
        w_th = sum(1 for a in admins if a["has_trusthost"])
        w_mfa = sum(1 for a in admins if a["mfa"])
        def_risk = any(a["user"].lower() == "admin" and not a["has_trusthost"] for a in admins)
        pts = (5.0 * (w_th / t_adm) if t_adm else 5.0) + (3.0 * (w_mfa / t_adm) if t_adm else 3.0) + (0.0 if def_risk else 2.0)
        record_criterion("C03", "Gestão & Acesso", "Controle de Acesso Admin (TrustedHosts & MFA)", "CIS 2.4.2", 10,
                         "Aprovado" if pts >= 9.9 else ("Parcial" if pts >= 4 else "Reprovado"), pts,
                         "5 pts (trusthost) + 3 pts (MFA) + 2 pts (conta 'admin' protegida).",
                         f"{w_th}/{t_adm} com trusthost; {w_mfa}/{t_adm} com MFA; 'admin' exposta: {'Sim' if def_risk else 'Não'}.")
        no_th = [a["user"] for a in admins if not a["has_trusthost"]]
        if no_th:
            add_finding("Alta", "Controle de Acesso", "Administradores sem TrustedHosts",
                        "Qualquer origem que alcance a porta de gestão pode tentar login.", f"Contas: {', '.join(no_th)}.",
                        "Restringir acesso apenas aos IPs da equipe de TI/SOC.",
                        'config system admin\n  edit "<USER>"\n    set trusthost1 <IP_TI> 255.255.255.255\n  next\nend', "CIS 2.4.2")
        no_mfa = [a["user"] for a in admins if not a["mfa"]]
        if no_mfa:
            add_finding("Média", "Controle de Acesso", "Contas administrativas sem MFA",
                        "Sem segundo fator, vazamento de senha concede controle total.", f"Contas: {', '.join(no_mfa)}.",
                        "Ativar FortiToken / TOTP para todos os super_admins.", "", "CIS 2.4.3")

    # C04 (4 pts)
    has_li_sec = "config firewall local-in-policy" in sections or is_full
    if not has_global and not has_li_sec:
        record_criterion("C04", "Gestão & Acesso", "Hardening Global & Local-in Policies", "CIS 2.4.1 / Local-in", 4, "Não avaliado", 0,
                         "1 pt (timeout <= 15m) + 1 pt (banner) + 2 pts (local-in-policy ativa).", "Blocos ausentes.")
    else:
        g = parsed["global_cfg"]
        timeout = int(g["admintimeout"]) if g.get("admintimeout", "").isdigit() else 5
        banner = g.get("pre-login-banner", "disable").lower() == "enable"
        has_li = len(parsed["local_in_policies"]) > 0
        peso_c04 = (2 if has_global else 0) + (2 if has_li_sec else 0)
        pts = ((1.0 if timeout <= 15 else 0.0) + (1.0 if banner else 0.0) if has_global else 0.0) + (2.0 if (has_li_sec and has_li) else 0.0)
        record_criterion("C04", "Gestão & Acesso", "Hardening Global & Local-in Policies", "CIS 2.4.1 / Local-in", peso_c04,
                         "Aprovado" if pts == peso_c04 else ("Parcial" if pts >= peso_c04 / 2 else "Reprovado"), pts,
                         "1 pt (timeout <= 15m) + 1 pt (banner) + 2 pts (local-in-policy ativa).",
                         f"timeout={timeout}m | banner={'enable' if banner else 'disable'} | local-in-policies={len(parsed['local_in_policies'])}.")
        if has_li_sec and not has_li:
            add_finding("Média", "Hardening de Gestão", "Ausência de Local-in Policies restringindo acesso ao firewall",
                        "Sem Local-in Policies, o plano de controle responde a qualquer origem antes mesmo da autenticação.",
                        "Nenhuma regra ativa em 'config firewall local-in-policy'.",
                        "Criar Local-in Policies liberando HTTPS/SSH/SNMP apenas para IPs autorizados e negando o restante.",
                        'config firewall local-in-policy\n  edit 1\n    set intf "wan1"\n    set srcaddr "GRP_IPS_SOC"\n    set dstaddr "all"\n    set action accept\n    set service "HTTPS" "SSH"\n  next\n  edit 2\n    set intf "wan1"\n    set srcaddr "all"\n    set dstaddr "all"\n    set action deny\n    set service "HTTPS" "SSH"\n  next\nend',
                        "Fortinet Hardening Guide")

    # C05 (7 pts)
    if not has_ifaces:
        record_criterion("C05", "Arquitetura & Rede", "Segmentação VLAN & Redundância WAN/SD-WAN", "RFC 1918 / SD-WAN", 7, "Não avaliado", 0,
                         "3.5 pts sem CIDR duplicado + 3.5 pts redundância WAN/SD-WAN com Health-Check.", "Bloco ausente.")
    else:
        valid_vlans = [v for v in parsed["vlans"] if v["cidr"] != "—"]
        dups = [c for c, q in Counter(v["cidr"] for v in valid_vlans).items() if q > 1]
        wans = [i for i in parsed["interfaces"] if i["role"] == "wan" and i["status"] != "down"]
        has_red = len(wans) >= 2 or len(parsed["sdwan"]["members"]) >= 2
        has_hc = len(parsed["sdwan"]["health_checks"]) > 0
        pts = (3.5 if not dups else 0.0) + (3.5 if (has_red and (has_hc or not parsed["sdwan"]["enabled"])) else (1.5 if has_red else 0.0))
        record_criterion("C05", "Arquitetura & Rede", "Segmentação VLAN & Redundância WAN/SD-WAN", "RFC 1918 / SD-WAN", 7,
                         "Aprovado" if pts == 7 else ("Parcial" if pts >= 3.5 else "Reprovado"), pts,
                         "3.5 pts sem CIDR duplicado + 3.5 pts redundância WAN/SD-WAN monitorada.",
                         f"VLANs duplicadas: {len(dups)} | WANs/SD-WAN: {max(len(wans), len(parsed['sdwan']['members']))} | Health-Checks: {len(parsed['sdwan']['health_checks'])}.")
        for cidr in dups:
            names = ", ".join(f"VLAN {v['vlan_id']} ({v['alias']})" for v in valid_vlans if v["cidr"] == cidr)
            add_finding("Alta", "Arquitetura de Rede", f"Sub-rede duplicada ({cidr}) entre VLANs",
                        "Duas redes usam a mesma faixa IP, gerando conflito de roteamento.", f"Duplicidade em: {names}.",
                        "Reendereçar uma das VLANs para faixa exclusiva.", "", "RFC 1918")
        if not has_red:
            add_finding("Média", "Disponibilidade", "Apenas 1 link WAN ativo (sem failover)",
                        "Queda da operadora paralisa a operação externa da unidade.", f"{len(wans)} link WAN identificado.",
                        "Avaliar link secundário integrado em SD-WAN com Performance SLA.", "", "Continuidade")

    # C06 (12 pts)
    if "config firewall policy" not in sections:
        record_criterion("C06", "Políticas & Proteção", "Menor Privilégio (Any-Any) & Shadow Rules", "CIS 3.2", 12, "Não avaliado", 0,
                         "8 pts sem Any-Any + 4 pts sem Shadow Rules.", "Bloco ausente.")
    else:
        active_accept = [p for p in parsed["policies"] if p["status"] == "enable" and p["action"] == "accept"]
        any_any = [p for p in active_accept if "all" in [x.lower() for x in p["srcaddr"]] and "all" in [x.lower() for x in p["dstaddr"]] and "all" in [x.lower() for x in p["service"]]]
        tot_p = len(active_accept)
        pts_any = 8.0 if not any_any else min(8.0 * ((tot_p - len(any_any)) / tot_p if tot_p else 1.0), 5.5)
        pts_sh = 4.0 if not shadow_rules else max(0.0, 4.0 - 1.5 * len(shadow_rules))
        pts = pts_any + pts_sh
        record_criterion("C06", "Políticas & Proteção", "Menor Privilégio (Any-Any) & Shadow Rules", "CIS 3.2", 12,
                         "Aprovado" if (not any_any and not shadow_rules) else ("Parcial" if pts >= 6 else "Reprovado"), pts,
                         "8 pts (0 Any-Any; teto 5.5 se >=1) + 4 pts (0 Shadow Rules; -1.5/regra).",
                         f"Any-Any: {len(any_any)}/{tot_p} | Shadow Rules: {len(shadow_rules)}.")
        if any_any:
            any_ids = ", ".join(f"#{p['id']} ({p['name']})" for p in any_any[:10])
            add_finding("Alta", "Políticas de Firewall", f"{len(any_any)} política(s) Any-Any (all -> all / ALL)",
                        "Regras abertas facilitam movimentação lateral e exfiltração.", f"Políticas: {any_ids}.",
                        "Restringir origem, destino e portas ao mínimo necessário.", "", "CIS 3.2")
        if shadow_rules:
            details = "; ".join(f"#{s['shadowed_id']} ofuscada por #{s['shadowed_by_id']}" for s in shadow_rules[:8])
            add_finding("Média", "Auditoria Profunda de Políticas", f"{len(shadow_rules)} Shadow Rule(s) detectada(s)",
                        "Regras específicas abaixo de regras amplas nunca são atingidas, anulando controles planejados.",
                        f"Sombreamentos: {details}.",
                        "Mover políticas mais específicas para acima das genéricas ou remover duplicidades.",
                        "config firewall policy\n  move <ID_ESPECIFICA> before <ID_AMPLA>\nend", "Boas Práticas FortiOS")

    # C07 (12 pts)
    if "config firewall policy" not in sections:
        record_criterion("C07", "Políticas & Proteção", "Inspeção UTM & Inspeção SSL de Saída", "CIS 4.x", 12, "Não avaliado", 0,
                         "8 pts UTM + 4 pts ssl-ssh-profile nas saídas WAN.", "Bloco ausente.")
    else:
        active_accept = [p for p in parsed["policies"] if p["status"] == "enable" and p["action"] == "accept"]
        with_utm = [p for p in active_accept if p["utm_status"] == "enable" or any([p["av_profile"], p["ips_sensor"], p["webfilter"], p["app_list"]])]
        utm_ratio = (len(with_utm) / len(active_accept)) if active_accept else 1.0
        wan_t = {i["name"].lower() for i in parsed["interfaces"] if i["role"] == "wan"} | {"virtual-wan-link", "sd-wan"} | {z.lower() for z in parsed["sdwan"].get("zones", [])}
        out_p = [p for p in active_accept if set(d.lower() for d in p["dstintf"]) & wan_t]
        ssl_ratio = ((len(out_p) - len(no_ssl_outbound)) / len(out_p)) if out_p else 1.0
        pts = 8.0 * utm_ratio + 4.0 * ssl_ratio
        record_criterion("C07", "Políticas & Proteção", "Inspeção UTM & Inspeção SSL de Saída", "CIS 4.x", 12,
                         "Aprovado" if pts >= 10.5 else ("Parcial" if pts >= 5 else "Reprovado"), pts,
                         "8 pts × (% ativas com UTM) + 4 pts × (% saídas WAN com ssl-ssh-profile).",
                         f"Com UTM: {len(with_utm)}/{len(active_accept)} ({round(utm_ratio*100)}%) | Saídas WAN sem SSL Inspection: {len(no_ssl_outbound)}/{len(out_p)}.")
        no_utm = [p for p in active_accept if p not in with_utm]
        if no_utm:
            no_utm_txt = ", ".join(f"#{p['id']} ({p['name']})" for p in no_utm[:10])
            add_finding("Alta" if utm_ratio < 0.5 else "Média", "Proteção UTM", f"{len(no_utm)} política(s) sem inspeção UTM",
                        "Tráfego passa sem AV, IPS ou WebFilter.", f"Políticas: {no_utm_txt}.",
                        "Aplicar perfis UTM nas saídas e acessos a servidores críticos.", "", "CIS 4.1 - 4.4")
        if no_ssl_outbound:
            no_ssl_txt = ", ".join(f"#{p['id']} ({p['name']})" for p in no_ssl_outbound[:10])
            add_finding("Média", "Inspeção SSL", f"{len(no_ssl_outbound)} política(s) WAN sem inspeção SSL",
                        "Sem inspeção SSL, o filtro web e o controle de aplicações ficam cegos para tráfego HTTPS.",
                        f"Políticas WAN sem ssl-ssh-profile: {no_ssl_txt}.",
                        "Aplicar ao menos 'certificate-inspection' (ou 'deep-inspection' com PKI interna).",
                        'config firewall policy\n  edit <ID>\n    set ssl-ssh-profile "certificate-inspection"\n  next\nend', "CIS 4.5")

    # C08 (8 pts)
    if "config firewall vip" not in sections and not is_full:
        record_criterion("C08", "Políticas & Proteção", "VIPs Publicados & VIPs Órfãos", "MITRE T1133 / Higiene", 8, "Não avaliado", 0,
                         "6 pts sem portas críticas/NAT 1:1 + 2 pts sem VIPs órfãos.", "Bloco ausente.")
    else:
        vips = parsed["vips"]
        full_nat = [v for v in vips if v["portforward"] != "enable"]
        risky_set = {"22", "23", "445", "1433", "3306", "3389", "5432", "5900"}
        risky_vips = []
        for v in vips:
            hit = sorted(set(re.findall(r"\d+", f"{v['extport']} {v['mappedport']}")) & risky_set)
            if hit:
                risky_vips.append(f"{v['name']} (porta {', '.join(hit)})")
        pts = (0.0 if risky_vips else (3.0 if full_nat else 6.0)) + (2.0 if not orphan_vips else max(0.0, 2.0 - 0.5 * len(orphan_vips)))
        record_criterion("C08", "Políticas & Proteção", "VIPs Publicados & VIPs Órfãos", "MITRE T1133 / Higiene", 8,
                         "Aprovado" if pts == 8 else ("Parcial" if pts >= 4 else "Reprovado"), pts,
                         "6 pts sem portas críticas/NAT 1:1 + 2 pts sem VIPs órfãos.",
                         f"VIPs: {len(vips)} | Críticos: {len(risky_vips)} | NAT 1:1: {len(full_nat)} | Órfãos: {len(orphan_vips)}.")
        if risky_vips:
            add_finding("Crítica", "Publicação de Serviços (VIP)", "Portas críticas expostas via VIP",
                        "RDP/SMB/DB expostos diretamente na internet são o principal vetor de ransomware.",
                        f"VIPs: {'; '.join(risky_vips)}.", "Remover exposição direta e exigir VPN com MFA.", "", "MITRE T1133")
        if orphan_vips:
            del_cli = "\n".join(f'config firewall vip\n  delete "{v["name"]}"\nend' for v in orphan_vips[:3])
            add_finding("Baixa", "Higiene de Objetos", f"{len(orphan_vips)} VIP(s) órfão(s) sem uso em políticas",
                        "VIPs antigos não referenciados poluem a base e aumentam chance de publicação acidental.",
                        f"VIPs órfãos: {', '.join(v['name'] for v in orphan_vips[:10])}.",
                        "Validar e remover VIPs obsoletos.", del_cli, "Higiene de Base")

    # C09 (6 pts)
    if "config vpn ipsec phase1-interface" not in sections and not is_full:
        record_criterion("C09", "VPN & Criptografia", "Criptografia VPN IPsec (Phase 1/2)", "NIST SP 800-77", 6, "Não avaliado", 0,
                         "6 pts sem algoritmos legados e com PFS ativo.", "Bloco ausente.")
    elif not parsed["vpns_p1"]:
        record_criterion("C09", "VPN & Criptografia", "Criptografia VPN IPsec (Phase 1/2)", "NIST SP 800-77", 6, "Não avaliado", 0,
                         "Aplicável apenas quando há túneis IPsec.", "Nenhum túnel IPsec configurado.")
    else:
        weak_a, weak_d = {"des", "3des", "md5", "sha1"}, {"1", "2", "5"}
        bad_t = []
        for v in parsed["vpns_p1"]:
            bad = sorted((set(re.split(r"[\s\-]+", v["proposal"].lower())) & weak_a) | (set(v["dhgrp"].split()) & weak_d))
            if bad:
                bad_t.append(f"P1:{v['name']} ({', '.join(bad)})")
        for v2 in parsed["vpns_p2"]:
            bad = sorted((set(re.split(r"[\s\-]+", v2["proposal"].lower())) & weak_a) | (set(v2["dhgrp"].split()) & weak_d))
            if bad or v2["pfs"] == "disable":
                bad_t.append(f"P2:{v2['name']} ({', '.join(bad + (['PFS off'] if v2['pfs'] == 'disable' else []))})")
        pts = 6.0 if not bad_t else 0.0
        record_criterion("C09", "VPN & Criptografia", "Criptografia VPN IPsec (Phase 1/2)", "NIST SP 800-77", 6,
                         "Aprovado" if not bad_t else "Reprovado", pts, "6 pts sem algoritmos legados e PFS ativo.",
                         f"{len(parsed['vpns_p1'])} P1 / {len(parsed['vpns_p2'])} P2 em conformidade." if not bad_t else f"Desvios: {'; '.join(bad_t)}.")
        if bad_t:
            add_finding("Alta", "Criptografia VPN", "Túneis IPsec com criptografia legada ou PFS desativado",
                        "Padrões antigos comprometem a confidencialidade dos túneis.", f"Itens: {'; '.join(bad_t)}.",
                        "Migrar para AES256-SHA256 / AES256GCM, DH 14/19/20, IKEv2 e PFS ativo.", "", "NIST SP 800-77")

    # C10 (4 pts)
    ssl = parsed["ssl_vpn"]
    if not ssl["present"] and not is_full:
        record_criterion("C10", "VPN & Criptografia", "Hardening da SSL-VPN", "Fortinet PSIRT", 4, "Não avaliado", 0,
                         "4 pts se desativada ou TLS>=1.2 + porta !=443 + cert válido.", "Bloco ausente.")
    elif not ssl["enabled"]:
        record_criterion("C10", "VPN & Criptografia", "Hardening da SSL-VPN", "Fortinet PSIRT", 4, "Aprovado", 4,
                         "4 pts se SSL-VPN desativada ou endurecida.", "SSL-VPN desabilitada.")
    else:
        c = ssl["cfg"]
        issues = []
        min_tls = c.get("ssl-min-proto-ver", c.get("tls-min-proto-ver", "tls1-2")).lower()
        if any(old in min_tls for old in ("ssl", "tls1-0", "tls1-1")):
            issues.append(f"TLS antigo ({min_tls})")
        if c.get("port", "443") == "443":
            issues.append("Porta padrão 443")
        if "fortinet_factory" in c.get("servercert", "Fortinet_Factory").lower():
            issues.append("Certificado Fortinet_Factory")
        pts = max(0.0, 4.0 - 1.5 * len(issues))
        record_criterion("C10", "VPN & Criptografia", "Hardening da SSL-VPN", "Fortinet PSIRT", 4,
                         "Aprovado" if not issues else ("Parcial" if pts >= 2 else "Reprovado"), pts,
                         "4 pts com TLS>=1.2, porta !=443 e cert válido; -1.5 pt/desvio.",
                         "Em conformidade" if not issues else f"Desvios: {', '.join(issues)}.")
        if issues:
            add_finding("Alta" if any("TLS" in x for x in issues) else "Média", "SSL-VPN", "SSL-VPN requer endurecimento",
                        "Portal remoto exposto com parâmetros padrão ou TLS antigo.", f"Pendências: {', '.join(issues)}.",
                        "Exigir TLS 1.2+, porta custom, cert válido e MFA (ou migrar para IPsec IKEv2).",
                        "config vpn ssl settings\n  set ssl-min-proto-ver tls1-2\n  set port 10443\n  set algorithm high\nend", "Fortinet PSIRT")

    # C11 (5 pts)
    has_pol = "config firewall policy" in sections
    has_log_sec = any(k in sections for k in ("config log syslogd setting", "config log fortianalyzer setting", "config log fortianalyzer-cloud setting")) or is_full
    if not has_pol and not has_log_sec:
        record_criterion("C11", "Monitoramento & SOC", "Logging & SIEM/FortiAnalyzer", "CIS 7.1 / 7.2", 5, "Não avaliado", 0,
                         "2.5 pts logging nas políticas + 2.5 pts Syslog/FortiAnalyzer.", "Blocos ausentes.")
    else:
        active_accept = [p for p in parsed["policies"] if p["status"] == "enable" and p["action"] == "accept"]
        no_log = [p for p in active_accept if p["logtraffic"] == "disable"]
        log_ratio = ((len(active_accept) - len(no_log)) / len(active_accept)) if active_accept else 1.0
        ext_ok = any(parsed["logging"].values())
        peso_c11 = (2.5 if has_pol else 0) + (2.5 if has_log_sec else 0)
        pts = (2.5 * log_ratio if has_pol else 0.0) + (2.5 if (has_log_sec and ext_ok) else 0.0)
        st = "Aprovado" if pts >= peso_c11 * 0.9 else ("Parcial" if pts >= peso_c11 * 0.4 else "Reprovado")
        record_criterion("C11", "Monitoramento & SOC", "Logging & SIEM/FortiAnalyzer", "CIS 7.1 / 7.2", peso_c11, st, pts,
                         "2.5 pts proporcional a políticas com log + 2.5 pts Syslog/FortiAnalyzer ativo.",
                         f"Políticas sem log: {len(no_log)}/{len(active_accept)} | Syslog: {'Sim' if parsed['logging']['syslog'] else 'Não'} | FAZ: {'Sim' if (parsed['logging']['fortianalyzer'] or parsed['logging']['faz_cloud']) else 'Não'}.")
        if has_pol and no_log:
            no_log_ids = ", ".join(f"#{p['id']}" for p in no_log[:10])
            add_finding("Média", "Visibilidade & SOC", f"{len(no_log)} política(s) sem registro de logs",
                        "Incidentes nessas regras ficam invisíveis para investigação.", f"IDs: {no_log_ids}.",
                        "Habilitar 'set logtraffic all' nas políticas críticas.", "", "CIS 7.1")
        if has_log_sec and not ext_ok:
            add_finding("Média", "Visibilidade & SOC", "Sem envio externo de logs (Syslog / FortiAnalyzer)",
                        "Em falha ou invasão, logs locais podem ser perdidos.", "Nenhum coletor Syslog/FAZ ativo.",
                        "Integrar ao SIEM (ex.: Wazuh) ou FortiAnalyzer.",
                        "config log syslogd setting\n  set status enable\n  set server <IP_SIEM>\nend", "CIS 7.2")

    # C12 (3 pts)
    has_snmp = ("config system snmp community" in sections or "config system snmp user" in sections or is_full)
    if not has_snmp and not has_pol:
        record_criterion("C12", "Monitoramento & SOC", "SNMPv3 & Higiene de Políticas", "CIS 2.2.2", 3, "Não avaliado", 0,
                         "1.5 pts sem SNMP v1/v2c + 1.5 pts se <=10% políticas desabilitadas.", "Blocos ausentes.")
    else:
        has_v1v2 = len(parsed["snmp"]["v1v2_communities"]) > 0
        tot_pol = len(parsed["policies"])
        dis_pol = [p for p in parsed["policies"] if p["status"] == "disable"]
        dis_ratio = (len(dis_pol) / tot_pol) if tot_pol else 0.0
        peso_c12 = (1.5 if has_snmp else 0) + (1.5 if has_pol else 0)
        pts = (0.0 if has_v1v2 else (1.5 if has_snmp else 0.0)) + ((1.5 if dis_ratio <= 0.10 else (0.75 if dis_ratio <= 0.25 else 0.0)) if has_pol else 0.0)
        st = "Aprovado" if pts == peso_c12 else ("Parcial" if pts >= peso_c12 / 2 else "Reprovado")
        record_criterion("C12", "Monitoramento & SOC", "SNMPv3 & Higiene de Políticas", "CIS 2.2.2", peso_c12, st, pts,
                         "1.5 pts sem SNMP v1/v2c + 1.5 pts com <=10% políticas desabilitadas.",
                         f"SNMP v1/v2c: {len(parsed['snmp']['v1v2_communities'])} | SNMPv3: {len(parsed['snmp']['v3_users'])} | Desabilitadas: {len(dis_pol)}/{tot_pol}.")
        if has_snmp and has_v1v2:
            add_finding("Média", "Monitoramento", "SNMP v1/v2c ativo",
                        "Community SNMP trafega sem criptografia na rede.",
                        f"Communities: {', '.join(parsed['snmp']['v1v2_communities'])}.",
                        "Migrar monitoramento para SNMPv3 (SHA256 + AES).", "", "CIS 2.2.2")

    # C13 (10 pts)
    psirt_ref = "Fortinet PSIRT" if is_fg else f"{os_name} Advisory / NVD"
    if not fw_check["semver"] and not fw_check.get("branch"):
        record_criterion("C13", "Ciclo de Vida & CVEs", "Firmware EoS & Vulnerabilidades (CVEs)", psirt_ref, 10, "Não avaliado", 0,
                         "4 pts branch em suporte (não EoS) + 6 pts sem CVEs críticos/altos em módulos ativos.", "Versão semver não encontrada.")
    elif not fw_check["semver"] and fw_check.get("branch"):
        pts_eos = 0.0 if fw_check["is_eos"] else 4.0
        record_criterion("C13", "Ciclo de Vida & CVEs", "Firmware EoS & Vulnerabilidades (CVEs)", psirt_ref, 4,
                         "Aprovado" if pts_eos == 4.0 else "Reprovado", pts_eos,
                         "4 pts branch em suporte (patch exato não informado no dump; informe o semver na aba Firmware para cruzar CVEs).",
                         f"Branch {os_name} {fw_check['branch']} ({fw_check['branch_status']}) | Build: {fw_check.get('build') or 'N/D'} (patch não identificado).")
        if fw_check["is_eos"]:
            add_finding("Alta", "Ciclo de Vida (EoS)", f"Firmware {os_name} {fw_check['branch']}.x em branch End-of-Support ({fw_check['branch']})",
                        "O fabricante encerrou as correções de segurança para esta família do sistema.",
                        f"Branch {fw_check['branch']} atingiu EoS em {fw_check['eos_date']}.",
                        f"Planejar upgrade do {os_name} para uma branch oficialmente suportada pelo fabricante.", "", f"{os_name} Lifecycle")
    else:
        pts_eos = 0.0 if fw_check["is_eos"] else 4.0
        active_cves = fw_check["active_critical_cves"]
        other_exposed = [c for c in fw_check["matched_cves"] if c["module_exposed"] and c not in active_cves]
        passive_cves = [c for c in fw_check["matched_cves"] if not c["module_exposed"]]
        pts_cve = 0.0 if active_cves else (4.0 if (other_exposed or passive_cves) else 6.0)
        pts = pts_eos + pts_cve
        st = "Aprovado" if pts == 10 else ("Parcial" if pts >= 4 else "Reprovado")
        record_criterion("C13", "Ciclo de Vida & CVEs", "Firmware EoS & Vulnerabilidades (CVEs)", psirt_ref, 10, st, pts,
                         "4 pts branch em suporte + 6 pts sem CVEs críticos/altos em módulos ativos (4 pts se apenas médios/baixos ou módulos inativos).",
                         f"{os_name} {fw_check['semver']} ({fw_check['branch_status']}) | CVEs críticos/altos expostos: {len(active_cves)} | Outros mapeados: {len(other_exposed) + len(passive_cves)}.")
        if fw_check["is_eos"]:
            add_finding("Alta", "Ciclo de Vida (EoS)", f"Firmware {os_name} {fw_check['semver']} em branch End-of-Support ({fw_check['branch']})",
                        "O fabricante encerrou as correções de segurança para esta família do sistema.",
                        f"Branch {fw_check['branch']} atingiu EoS em {fw_check['eos_date']}.",
                        f"Planejar upgrade do {os_name} seguindo o caminho oficial para uma branch suportada.", "", f"{os_name} Lifecycle")
        for cve in active_cves[:15]:
            sev_lbl = cve.get("base_severity") if cve.get("base_severity") in {"Crítica", "Alta"} else "Crítica"
            adv_txt = f" ({cve['advisory_id']})" if cve.get("advisory_id") else ""
            add_finding(sev_lbl, "Vulnerabilidade (CVE)", f"{cve['cve']}{adv_txt} (CVSS {cve['cvss']}) — {cve['title']}",
                        f"Falha de severidade crítica/alta aplicável à versão atual do {os_name}.",
                        f"{os_name} {fw_check['semver']} vulnerável no módulo ativo '{cve['module']}'. Corrigido em: {cve['fixed_in']}.",
                        cve["recommendation"], "", f"{psirt_ref} ({cve.get('advisory_id') or cve['cve']})")
        if len(active_cves) > 15:
            extra_ids = ", ".join(c["cve"] for c in active_cves[15:35])
            add_finding("Alta", "Vulnerabilidade (CVE)", f"+{len(active_cves) - 15} vulnerabilidade(s) Crítica/Alta adicional(is) no {os_name} {fw_check['semver']}",
                        "Existem vulnerabilidades adicionais de severidade crítica ou alta listadas na aba Firmware & CVEs.",
                        f"CVEs adicionais: {extra_ids}.",
                        "Consultar a aba Firmware & CVEs para lista completa e planejar upgrade imediato de firmware.", "", psirt_ref)
        if other_exposed:
            med_cnt = sum(1 for c in other_exposed if c.get("base_severity") == "Média")
            low_cnt = len(other_exposed) - med_cnt
            sample_ids = ", ".join(c["cve"] for c in other_exposed[:10])
            add_finding("Média" if med_cnt > 0 else "Baixa", "Vulnerabilidade (CVE)",
                        f"{len(other_exposed)} vulnerabilidade(s) Média/Baixa aplicável(is) ao {os_name} {fw_check['semver']} ({med_cnt} Média, {low_cnt} Baixa)",
                        "A versão do firmware possui vulnerabilidades de severidade média/baixa documentadas.",
                        f"Exemplos: {sample_ids}. Consulte a aba Firmware & CVEs para triagem individual.",
                        "Incluir atualização de firmware na próxima janela programada de manutenção.", "", psirt_ref)
        if passive_cves:
            sample_p = ", ".join(f"{c['cve']} ({c['module']})" for c in passive_cves[:8])
            add_finding("Baixa", "Vulnerabilidade (Módulo Inativo)",
                        f"{len(passive_cves)} CVE(s) aplicável(is) à versão {fw_check['semver']} em módulos atualmente inativos",
                        "A versão possui falhas conhecidas em recursos atualmente desligados; risco imediato reduzido.",
                        f"CVEs em módulos inativos: {sample_p}.",
                        "Manter os módulos desativados e incluir upgrade de firmware na próxima janela programada.", "", psirt_ref)

    evaluated = [c for c in criteria if c["status"] != "Não avaliado"]
    peso_aplicavel = round(sum(c["peso_max"] for c in evaluated), 2)
    pontos_obtidos = round(sum(c["pontos_obtidos"] for c in evaluated), 2)
    score_final = round((pontos_obtidos / peso_aplicavel) * 100, 1) if peso_aplicavel > 0 else 0.0
    grade = "Excelente" if score_final >= 90 else ("Bom" if score_final >= 75 else ("Atenção" if score_final >= 55 else "Crítico"))

    sev_order = {"Crítica": 0, "Alta": 1, "Média": 2, "Baixa": 3}
    findings.sort(key=lambda x: sev_order.get(x["severidade"], 9))

    return {
        "score": score_final,
        "grade": grade,
        "pontos_obtidos": round(pontos_obtidos, 1),
        "peso_aplicavel": round(peso_aplicavel, 1),
        "cobertura_pct": round((peso_aplicavel / 100) * 100),
        "formula_texto": f"Score = ({round(pontos_obtidos, 1)} pts obtidos ÷ {round(peso_aplicavel, 1)} pts avaliados) × 100 = {score_final}/100",
        "criteria": criteria,
        "findings": findings,
        "deep_insights": {
            "shadow_rules": shadow_rules,
            "orphan_vips": orphan_vips,
            "no_ssl_outbound": [{"id": p["id"], "name": p["name"], "dstintf": ", ".join(p["dstintf"])} for p in no_ssl_outbound],
            "firmware_check": fw_check,
        },
    }