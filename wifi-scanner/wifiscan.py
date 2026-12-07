#!/usr/bin/env python3
"""WiFi Scanner — escanea las redes WiFi cercanas y analiza su seguridad
ANTES de conectarte. Solo escucha (escaneo pasivo del adaptador del equipo);
no se conecta, no ataca ni intenta descifrar nada.

Uso:
    python3 wifiscan.py               # abre la interfaz web en http://127.0.0.1:8765
    python3 wifiscan.py --cli         # tabla en la terminal
    python3 wifiscan.py --demo        # datos de ejemplo (sin adaptador WiFi)

Solo biblioteca estándar de Python 3.8+. Backends: Linux (nmcli),
Windows (netsh) y macOS (system_profiler).
"""
import argparse
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# Utilidades de radio
# --------------------------------------------------------------------------


def freq_to_channel(f):
    if not f:
        return None
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 <= f < 5925:
        return (f - 5000) // 5
    if 5925 <= f <= 7125:
        return (f - 5950) // 5
    return None


def channel_to_freq(ch, band_hint=None):
    if not ch:
        return None
    if ch <= 14 and band_hint != "5":
        return 2484 if ch == 14 else 2407 + 5 * ch
    return 5000 + 5 * ch


def band_of(freq, ch):
    if freq:
        return "2.4 GHz" if freq < 3000 else ("5 GHz" if freq < 5925 else "6 GHz")
    if ch:
        return "2.4 GHz" if ch <= 14 else "5 GHz"
    return "?"


def pct_to_dbm(pct):
    return round(pct / 2 - 100)


def dbm_to_pct(dbm):
    return max(0, min(100, round(2 * (dbm + 100))))


def est_distance(dbm, freq):
    """Distancia aproximada (m). Muy orientativa: depende de paredes, antenas, etc."""
    if dbm is None:
        return None
    tx_at_1m = -40 if (freq or 2400) < 3000 else -45
    return round(10 ** ((tx_at_1m - dbm) / (10 * 2.8)), 1)


def strip_accents(s):
    return "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")


# --------------------------------------------------------------------------
# Fabricantes por prefijo OUI (orientativo; usa listas del sistema si existen)
# --------------------------------------------------------------------------

BUILTIN_OUI = {
    "00:00:0C": "Cisco", "00:1A:A1": "Cisco", "00:0C:41": "Linksys", "00:1D:7E": "Linksys",
    "00:14:BF": "Linksys", "00:1F:33": "Netgear", "00:24:B2": "Netgear", "00:09:5B": "Netgear",
    "14:CC:20": "TP-Link", "50:C7:BF": "TP-Link", "98:DA:C4": "TP-Link", "C0:4A:00": "TP-Link",
    "EC:08:6B": "TP-Link", "F4:EC:38": "TP-Link", "00:27:19": "TP-Link",
    "00:15:6D": "Ubiquiti", "24:A4:3C": "Ubiquiti", "44:D9:E7": "Ubiquiti", "78:8A:20": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti", "80:2A:A8": "Ubiquiti",
    "4C:5E:0C": "MikroTik", "E4:8D:8C": "MikroTik", "00:0C:42": "MikroTik",
    "00:E0:FC": "Huawei", "00:9A:CD": "Huawei", "28:6E:D4": "Huawei",
    "00:0C:6E": "ASUS", "04:92:26": "ASUS", "08:60:6E": "ASUS",
    "00:05:5D": "D-Link", "00:0D:88": "D-Link", "1C:7E:E5": "D-Link",
    "00:19:C6": "ZTE", "00:03:93": "Apple", "00:02:B3": "Intel",
}
_OUI_CACHE = {}


def _load_system_oui():
    for p in ("/usr/share/ieee-data/oui.txt", "/usr/share/hwdata/oui.txt",
              "/usr/share/wireshark/manuf", "/usr/share/nmap/nmap-mac-prefixes"):
        if not os.path.exists(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    m = re.match(r"^([0-9A-Fa-f]{2})[-:]?([0-9A-Fa-f]{2})[-:]?([0-9A-Fa-f]{2})\s+(?:\(hex\)\s+)?(.+)$", line)
                    if m:
                        key = ":".join(m.group(i).upper() for i in (1, 2, 3))
                        name = m.group(4).split("\t")[-1].strip()
                        _OUI_CACHE.setdefault(key, name)
        except OSError:
            pass
        if _OUI_CACHE:
            return


_load_system_oui()


def vendor_of(bssid):
    if not bssid:
        return None
    p = bssid.upper()[:8]
    return BUILTIN_OUI.get(p) or _OUI_CACHE.get(p)


def is_locally_administered(bssid):
    try:
        return bool(int(bssid.split(":")[0], 16) & 2)
    except (ValueError, AttributeError, IndexError):
        return False


# --------------------------------------------------------------------------
# Seguridad: normalización y puntuación
# --------------------------------------------------------------------------


def parse_sec_text(auth, enc=""):
    """Deduce protocolos/AKM/cifrados de texto libre (Windows, macOS)."""
    t = strip_accents(f"{auth} {enc}").lower()
    proto, akm, ciph = set(), set(), set()
    if "wpa3" in t:
        proto.add("WPA3")
    if "wpa2" in t:
        proto.add("WPA2")
    if re.search(r"wpa(?![23])", t):
        proto.add("WPA")
    if "wep" in t or re.search(r"\bshared\b|compartid", t):
        proto.add("WEP")
        ciph.add("WEP")
    if "owe" in t or "enhanced open" in t:
        proto.add("OWE")
        akm.add("OWE")
    if "transition" in t:
        proto.update({"WPA2", "WPA3"})
        akm.update({"PSK", "SAE"})
    if any(k in t for k in ("enterprise", "802.1x", "eap", "empresa")):
        akm.add("EAP")
    elif "wpa3" in t and "transition" not in t:
        akm.add("SAE")
    elif proto & {"WPA", "WPA2"}:
        akm.add("PSK")
    if "tkip" in t:
        ciph.add("TKIP")
    if "ccmp" in t or "aes" in t:
        ciph.add("CCMP")
    if "gcmp" in t:
        ciph.add("GCMP")
    return proto, akm, ciph


def assess_security(proto, akm, ciph):
    """Devuelve dict con etiqueta, puntuación 0-100 (más alto = más seguro) y nivel."""
    proto, akm, ciph = set(proto), set(akm), set(ciph)
    order = ["WEP", "WPA", "WPA2", "WPA3", "OWE"]
    ent = "EAP" in akm
    if not proto:
        label, score = "Abierta (sin contraseña)", 3
    elif "WEP" in proto:
        label, score = "WEP", 5
    elif proto == {"OWE"}:
        label, score = "OWE (Enhanced Open)", 62
    else:
        names = [p for p in order if p in proto and p != "OWE"]
        label = "/".join(names) + ("-Enterprise" if ent else "-Personal")
        if proto == {"WPA"}:
            score = 22
        elif "WPA3" in proto and "WPA2" not in proto:
            score = 95 if ent else 92
        elif "WPA3" in proto:
            score = 86 if ent else 78
        else:  # WPA2 (con o sin WPA)
            score = 85 if ent else 68
            if "WPA" in proto:
                score -= 18
            if "TKIP" in ciph:
                score -= 18
    score = max(0, min(100, score))
    level = ("critical" if score < 20 else "high" if score < 45 else
             "medium" if score < 70 else "low" if score < 85 else "good")
    return {"label": label, "score": score, "level": level, "protocols": sorted(proto),
            "akm": sorted(akm), "ciphers": sorted(ciph)}


ROUTER_PATTERNS = [
    (r"^TP-?LINK[_-]", "TP-Link"), (r"^NETGEAR\d", "Netgear"), (r"^Linksys", "Linksys"),
    (r"^dlink", "D-Link"), (r"^D-?Link", "D-Link"), (r"^HUAWEI[-_]", "Huawei"),
    (r"^ASUS", "ASUS"), (r"^MOVISTAR[_-]", "Movistar (módem del operador)"),
    (r"^(WiFi-?)?Telmex|^INFINITUM", "Telmex/Infinitum (módem del operador)"),
    (r"^Fibertel|^FiberCorp", "Fibertel/Cablevisión (módem del operador)"),
    (r"^Telecentro", "Telecentro (módem del operador)"), (r"^CLARO[_-]", "Claro (módem del operador)"),
    (r"^VTR", "VTR (módem del operador)"), (r"^ZTE", "ZTE"), (r"^Vodafone", "Vodafone (módem del operador)"),
    (r"^Orange-", "Orange (módem del operador)"), (r"^MiFibra|^MIWIFI", "Orange/MásMóvil (módem del operador)"),
    (r"^DIRECT-", "Wi-Fi Direct (impresora/TV/móvil, no es un router)"),
    (r"^AndroidAP|iPhone|Galaxy|^Redmi|^Xiaomi", "Teléfono compartiendo datos (hotspot)"),
]
DEFAULT_NAME_RE = re.compile(
    r"^(TP-?LINK_|NETGEAR\d|Linksys\d*|dlink|HUAWEI-|MOVISTAR_|INFINITUM\w*|Fibertel WiFi\d|"
    r"Telecentro-|CLARO_|VTR-|ZTE_|WLAN_?\w{4}|MiFibra-|MIWIFI_|vodafone\w{4}|Orange-\w{4})", re.I)
PUBLIC_NAME_RE = re.compile(r"free|gratis|guest|invitad|public|hotel|airport|aeropuerto|starbucks|cafe|mall|wifi ?zone", re.I)


def build_network(raw):
    """Completa una red 'cruda' con análisis. raw: ssid,bssid,signal_dbm,freq,channel,proto,akm,ciph,..."""
    ssid = raw.get("ssid") or ""
    bssid = (raw.get("bssid") or "").upper()
    freq = raw.get("freq") or channel_to_freq(raw.get("channel"))
    ch = raw.get("channel") or freq_to_channel(freq)
    dbm = raw.get("signal_dbm")
    sec = assess_security(raw.get("proto", []), raw.get("akm", []), raw.get("ciph", []))
    vendor = vendor_of(bssid)
    hint = next((name for rx, name in ROUTER_PATTERNS if re.search(rx, ssid, re.I)), None)
    n = {
        "ssid": ssid, "hidden": not ssid, "bssid": bssid or None, "vendor": vendor,
        "locally_administered": is_locally_administered(bssid),
        "signal_dbm": dbm, "quality_pct": dbm_to_pct(dbm) if dbm is not None else None,
        "freq": freq, "channel": ch, "band": band_of(freq, ch), "rate_mbps": raw.get("rate_mbps"),
        "phy": raw.get("phy"), "mode": raw.get("mode"), "in_use": bool(raw.get("in_use")),
        "distance_m": est_distance(dbm, freq), "security": sec,
        "router_hint": hint or (f"Equipo de {vendor}" if vendor else None), "findings": [],
    }
    return n


def analyze(networks):
    """Hallazgos por red + detección de gemelos maliciosos + congestión de canales."""
    F = lambda n, sev, text: n["findings"].append({"sev": sev, "text": text})  # noqa: E731
    by_ssid = {}
    for n in networks:
        if n["ssid"]:
            by_ssid.setdefault(n["ssid"], []).append(n)

    for n in networks:
        s = n["security"]
        p = set(s["protocols"])
        if s["score"] < 20 and not p:
            F(n, "crit", "Red abierta: el tráfico viaja sin cifrar y cualquiera cercano puede espiarlo o suplantar la red. "
                         "Si debes usarla, usa solo HTTPS y una VPN, y no inicies sesión en cuentas sensibles.")
        elif "WEP" in p:
            F(n, "crit", "WEP está roto desde hace más de 20 años: la clave se recupera en minutos. Trátala como una red abierta.")
        elif p == {"WPA"}:
            F(n, "crit", "WPA (original) con TKIP está obsoleto y es vulnerable. Evítala.")
        elif p == {"OWE"}:
            F(n, "warn", "OWE cifra el tráfico sin contraseña, pero no autentica el punto de acceso: un AP falso es posible.")
        else:
            if "TKIP" in s["ciphers"]:
                F(n, "warn", "Admite cifrado TKIP (heredado y débil). El router debería usar solo AES/CCMP.")
            if "WPA" in p and "WPA2" in p:
                F(n, "warn", "Modo mixto WPA/WPA2: permite dispositivos antiguos y baja la seguridad efectiva.")
            if p == {"WPA2"} and "EAP" not in s["akm"]:
                F(n, "info", "WPA2-Personal es aceptable con una contraseña larga y única. Sin WPA3 no hay protección contra "
                             "ataques de diccionario offline si se captura el handshake.")
            if "WPA3" in p and "WPA2" in p:
                F(n, "info", "Modo de transición WPA2/WPA3: buena compatibilidad; los equipos WPA3 quedan bien protegidos.")
            if p == {"WPA3"}:
                F(n, "ok", "WPA3 (SAE): protege contra diccionario offline y da secreto hacia adelante. Es la mejor opción personal.")
            if "EAP" in s["akm"]:
                F(n, "ok", "Autenticación empresarial (802.1X): cada usuario tiene credenciales propias. "
                           "Verifica el certificado del servidor al conectar.")
        if n["hidden"]:
            F(n, "info", "Red oculta: ocultar el nombre NO la hace más segura y obliga a tu equipo a anunciarla al buscar, "
                         "lo que facilita el rastreo y los AP falsos.")
        if n["ssid"] and DEFAULT_NAME_RE.search(n["ssid"]):
            F(n, "info", "Nombre de fábrica: suele indicar router sin personalizar. Si es el tuyo, cambia nombre y contraseña "
                         "(las claves por defecto de algunos modelos son predecibles).")
        if n["ssid"] and PUBLIC_NAME_RE.search(n["ssid"]) and not s["protocols"]:
            F(n, "warn", "Parece un WiFi público/de cortesía abierto. Es el escenario típico de portales falsos (captive portal) y ataques MITM.")
        if n["locally_administered"]:
            F(n, "info", "La dirección MAC es 'administrada localmente' (aleatoria/virtual): común en SSID de invitados, "
                         "repetidores o hotspots de teléfono. No es malo por sí solo.")
        if n["router_hint"] and "hotspot" in n["router_hint"].lower():
            F(n, "info", "Parece un teléfono compartiendo datos: conéctate solo si es de alguien que conoces.")

    # Gemelo maliciosos / inconsistencias entre BSSID con el mismo nombre
    for ssid, group in by_ssid.items():
        if len(group) < 2:
            continue
        labels = {g["security"]["label"] for g in group}
        has_open = any(not g["security"]["protocols"] for g in group)
        has_secured = any(g["security"]["protocols"] for g in group)
        if has_open and has_secured:
            for g in group:
                F(g, "crit", f"POSIBLE GEMELO MALICIOSO: «{ssid}» aparece con y sin contraseña a la vez. "
                             "Un atacante suele clonar el nombre de una red conocida como abierta para atraer equipos.")
        elif len(labels) > 1:
            for g in group:
                F(g, "warn", f"El nombre «{ssid}» se anuncia con distintas seguridades ({', '.join(sorted(labels))}). "
                             "Puede ser un AP mal configurado o un gemelo malicioso: confirma cuál es el legítimo.")
        else:
            vendors = {g["vendor"] for g in group if g["vendor"]}
            if len(vendors) > 1:
                for g in group:
                    F(g, "info", f"«{ssid}» lo emiten equipos de fabricantes distintos ({', '.join(sorted(vendors))}). "
                                 "Es normal con repetidores/mesh, pero también podría ser un AP clonado.")
            else:
                for g in group:
                    F(g, "info", f"Hay {len(group)} puntos de acceso con este nombre (bandas 2.4/5 GHz, repetidores o mesh).")

    # Congestión
    for n in networks:
        ch = n["channel"]
        if not ch:
            continue
        if n["band"] == "2.4 GHz":
            same = [m for m in networks if m is not n and m["band"] == "2.4 GHz" and m["channel"] and abs(m["channel"] - ch) <= 4]
            n["channel_overlap"] = len(same)
            if ch not in (1, 6, 11):
                F(n, "info", f"Usa el canal {ch} de 2.4 GHz: solapa con los canales 1/6/11. Lo ideal sería uno de esos tres.")
        else:
            same = [m for m in networks if m is not n and m["band"] == n["band"] and m["channel"] == ch]
            n["channel_overlap"] = len(same)
        if n["channel_overlap"] >= 4:
            F(n, "info", f"Canal congestionado ({n['channel_overlap']} redes interfiriendo): velocidad y estabilidad pueden ser bajas.")

    for n in networks:
        s, f = n["security"], n["findings"]
        crit = any(x["sev"] == "crit" for x in f)
        warn = any(x["sev"] == "warn" for x in f)
        if crit or s["score"] < 40:
            n["verdict"] = {"level": "avoid", "text": "Evitar"}
        elif warn or s["score"] < 70:
            n["verdict"] = {"level": "caution", "text": "Con precauciones"}
        else:
            n["verdict"] = {"level": "ok", "text": "Razonablemente segura"}
        order = {"crit": 0, "warn": 1, "info": 2, "ok": 3}
        f.sort(key=lambda x: order[x["sev"]])
    return networks


def summarize(networks):
    ch = {}
    for n in networks:
        if n["channel"]:
            ch.setdefault(n["band"], {}).setdefault(n["channel"], 0)
            ch[n["band"]][n["channel"]] += 1
    return {
        "total": len(networks),
        "open": sum(1 for n in networks if not n["security"]["protocols"]),
        "weak": sum(1 for n in networks if n["security"]["score"] < 45),
        "strong": sum(1 for n in networks if n["security"]["score"] >= 70),
        "avoid": sum(1 for n in networks if n["verdict"]["level"] == "avoid"),
        "channels": {b: sorted(c.items()) for b, c in ch.items()},
    }


# --------------------------------------------------------------------------
# Backends de escaneo
# --------------------------------------------------------------------------


class ScanError(Exception):
    pass


def _run(cmd, timeout=40):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise ScanError(f"No se encontró el comando «{cmd[0]}».")
    except subprocess.TimeoutExpired:
        raise ScanError("El escaneo tardó demasiado (timeout).")
    enc = "cp850" if os.name == "nt" else "utf-8"
    out = r.stdout.decode(enc, errors="replace")
    if r.returncode != 0:
        raise ScanError((r.stderr.decode(enc, errors="replace") or out).strip() or f"{cmd[0]} falló ({r.returncode})")
    return out


def _split_terse(line):
    parts = re.split(r"(?<!\\):", line)
    return [p.replace("\\:", ":").replace("\\\\", "\\") for p in parts]


def parse_nmcli(text):
    """Salida de: nmcli -t -f IN-USE,BSSID,SSID,MODE,CHAN,FREQ,RATE,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS dev wifi list"""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        f = _split_terse(line)
        if len(f) < 11:
            continue
        inuse, bssid, ssid, mode, chan, freq, rate, sig, security, wpaf, rsnf = f[:11]
        flags = f"{wpaf} {rsnf}".lower()
        sec = security.upper()
        proto, akm, ciph = set(), set(), set()
        if "WPA1" in sec:
            proto.add("WPA")
        for k in ("WPA2", "WPA3", "WEP", "OWE"):
            if k in sec:
                proto.add(k)
        if "802.1X" in sec or "802.1x" in flags:
            akm.add("EAP")
        if "psk" in flags:
            akm.add("PSK")
        if "sae" in flags:
            akm.add("SAE")
        if "owe" in flags:
            akm.add("OWE")
        if "WPA3" in proto and not akm:
            akm.add("SAE")
        if proto & {"WPA", "WPA2"} and not akm:
            akm.add("PSK")
        if "tkip" in flags:
            ciph.add("TKIP")
        if "ccmp" in flags:
            ciph.add("CCMP")
        if "WEP" in proto:
            ciph.add("WEP")
        num = lambda s: int(re.search(r"\d+", s).group()) if re.search(r"\d+", s) else None  # noqa: E731
        out.append({
            "ssid": ssid, "bssid": bssid, "mode": mode, "channel": num(chan), "freq": num(freq),
            "rate_mbps": num(rate), "signal_dbm": pct_to_dbm(num(sig) or 0),
            "in_use": inuse.strip() == "*", "proto": proto, "akm": akm, "ciph": ciph,
        })
    return out


def scan_linux():
    if not shutil.which("nmcli"):
        raise ScanError("Se requiere NetworkManager (comando «nmcli»). En Debian/Ubuntu: sudo apt install network-manager")
    fields = "IN-USE,BSSID,SSID,MODE,CHAN,FREQ,RATE,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS"
    try:
        _run(["nmcli", "device", "wifi", "rescan"], timeout=15)
    except ScanError:
        pass  # el rescan puede fallar por rate-limit; se listan los resultados en caché
    time.sleep(2)
    txt = _run(["nmcli", "-t", "-f", fields, "device", "wifi", "list"])
    nets = parse_nmcli(txt)
    if not nets:
        raise ScanError("No se detectaron redes. ¿Hay un adaptador WiFi activo y el WiFi está encendido?")
    return nets


def parse_netsh(text):
    nets, cur, bss = [], {}, None

    def flush():
        nonlocal bss
        if bss is not None:
            nets.append(bss)
            bss = None

    for line in text.splitlines():
        m = re.match(r"^\s*([^:]+?)\s*:\s*(.*)$", line)
        if not m:
            continue
        k, v = strip_accents(m.group(1)).lower(), m.group(2).strip()
        if re.match(r"^ssid \d+$", k):
            flush()
            cur = {"ssid": v}
        elif k in ("authentication", "autenticacion"):
            cur["auth"] = v
        elif k in ("encryption", "cifrado"):
            cur["enc"] = v
        elif re.match(r"^bssid \d+$", k):
            flush()
            proto, akm, ciph = parse_sec_text(cur.get("auth", ""), cur.get("enc", ""))
            if cur.get("auth", "").lower() == "open" and cur.get("enc", "").lower() == "wep":
                proto, ciph = {"WEP"}, {"WEP"}
            if cur.get("auth", "").lower() in ("open", "abrir", "abierta") and cur.get("enc", "").lower() in ("none", "ninguno"):
                proto, akm, ciph = set(), set(), set()
            bss = {"ssid": cur.get("ssid", ""), "bssid": v.upper(), "proto": proto, "akm": akm, "ciph": ciph}
        elif bss is not None:
            if k in ("signal", "senal"):
                bss["signal_dbm"] = pct_to_dbm(int(re.sub(r"\D", "", v) or 0))
            elif k in ("channel", "canal"):
                bss["channel"] = int(re.sub(r"\D", "", v) or 0) or None
            elif k in ("radio type", "tipo de radio"):
                bss["phy"] = v
            elif k.startswith("band") or k == "banda":
                bss["band_txt"] = v
    flush()
    for n in nets:
        if n.get("band_txt") and "5" in n["band_txt"] and n.get("channel") and n["channel"] <= 14:
            n["freq"] = channel_to_freq(n["channel"], "5")
    return nets


def scan_windows():
    txt = _run(["netsh", "wlan", "show", "networks", "mode=bssid"])
    nets = parse_netsh(txt)
    if not nets:
        raise ScanError("No se detectaron redes. Activa el WiFi y el servicio «WLAN AutoConfig»; en Windows 11 24H2+ "
                        "hace falta activar los Servicios de ubicación para que netsh liste redes.")
    return nets


def parse_macos(text):
    data = json.loads(text)
    nets = []
    for sec in data.get("SPAirPortDataType", []):
        for itf in sec.get("spairport_airport_interfaces", []):
            lst = list(itf.get("spairport_airport_other_local_wireless_networks", []))
            cur = itf.get("spairport_current_network_information")
            if cur:
                cur = dict(cur)
                cur["_cur"] = True
                lst.insert(0, cur)
            for w in lst:
                ch_txt = str(w.get("spairport_network_channel", ""))
                m = re.match(r"(\d+)\s*\(([\d.]+)GHz", ch_txt)
                ch = int(m.group(1)) if m else None
                freq = channel_to_freq(ch, "5" if m and m.group(2).startswith("5") else None) if ch else None
                if m and m.group(2).startswith("6") and ch:
                    freq = 5950 + 5 * ch
                sn = re.match(r"(-?\d+)\s*dBm", str(w.get("spairport_signal_noise", "")))
                proto, akm, ciph = parse_sec_text(str(w.get("spairport_security_mode", "")).replace("spairport_security_mode_", "").replace("_", " "))
                if "none" in str(w.get("spairport_security_mode", "")):
                    proto, akm, ciph = set(), set(), set()
                nets.append({"ssid": w.get("_name", ""), "bssid": "", "channel": ch, "freq": freq,
                             "signal_dbm": int(sn.group(1)) if sn else None, "phy": w.get("spairport_network_phymode"),
                             "rate_mbps": w.get("spairport_network_rate"), "in_use": bool(w.get("_cur")),
                             "proto": proto, "akm": akm, "ciph": ciph})
    return nets


def scan_macos():
    txt = _run(["system_profiler", "SPAirPortDataType", "-json"], timeout=60)
    nets = parse_macos(txt)
    if not nets:
        raise ScanError("No se detectaron redes. Activa el WiFi (y los permisos de ubicación del terminal).")
    return nets


def parse_android_caps(caps):
    """Cadena 'capabilities' de Android, p. ej. [WPA2-PSK-CCMP][RSN-PSK+SAE-CCMP][ESS]."""
    c = caps.upper()
    proto, akm, ciph = set(), set(), set()
    for tok in re.findall(r"\[([^\]]+)\]", c):
        if tok.startswith("WEP"):
            proto.add("WEP"); ciph.add("WEP")
        elif tok.startswith("WPA2") or tok.startswith("RSN"):
            proto.add("WPA3" if ("SAE" in tok and "PSK" not in tok) else "WPA2")
            if "SAE" in tok and "PSK" in tok:
                proto.add("WPA3")
        elif tok.startswith("WPA"):
            proto.add("WPA")
        else:
            continue
        for k, a in (("PSK", "PSK"), ("SAE", "SAE"), ("EAP", "EAP"), ("OWE", "OWE")):
            if k in tok:
                akm.add(a)
        if "OWE" in tok:
            proto.add("OWE")
        for k in ("TKIP", "CCMP", "GCMP"):
            if k in tok:
                ciph.add(k)
    if "WEP" not in proto and not proto and "[ESS" in c and "OWE" in c:
        proto.add("OWE")
    return proto, akm, ciph


def parse_termux(text):
    data = json.loads(text)
    if isinstance(data, dict):
        raise ScanError(data.get("API_ERROR") or data.get("error") or "Termux:API no devolvió resultados.")
    nets = []
    for w in data:
        proto, akm, ciph = parse_android_caps(w.get("capabilities", ""))
        f = w.get("frequency_mhz")
        nets.append({"ssid": w.get("ssid", ""), "bssid": w.get("bssid", ""), "signal_dbm": w.get("rssi"),
                     "freq": f, "channel": freq_to_channel(f), "proto": proto, "akm": akm, "ciph": ciph})
    return nets


def scan_termux():
    try:
        _run(["termux-wifi-scanrequest"], timeout=15)  # Android limita la frecuencia de escaneos
    except ScanError:
        pass
    time.sleep(2)
    nets = parse_termux(_run(["termux-wifi-scaninfo"], timeout=20))
    if not nets:
        raise ScanError("Sin resultados. En Android: activa WiFi y Ubicación, y concede el permiso de ubicación a Termux:API. "
                        "Android limita los escaneos (≈4 cada 2 min): espera un poco y reintenta.")
    return nets


DEMO = [
    # ssid, bssid, dbm, channel, freq, proto, akm, ciph, phy, rate, in_use
    ("MiCasa_5G", "50:C7:BF:21:9A:10", -48, 44, 5220, {"WPA2", "WPA3"}, {"PSK", "SAE"}, {"CCMP"}, "802.11ax", 866, True),
    ("MiCasa", "50:C7:BF:21:9A:0F", -44, 6, 2437, {"WPA2", "WPA3"}, {"PSK", "SAE"}, {"CCMP"}, "802.11ax", 286, False),
    ("TP-LINK_7A3C", "98:DA:C4:7A:3C:10", -63, 1, 2412, {"WPA2"}, {"PSK"}, {"CCMP"}, "802.11n", 144, False),
    ("MOVISTAR_B2F0", "00:E0:FC:11:B2:F0", -71, 11, 2462, {"WPA", "WPA2"}, {"PSK"}, {"TKIP", "CCMP"}, "802.11n", 144, False),
    ("Cafe Central Free WiFi", "FA:8F:CA:33:10:02", -58, 3, 2422, set(), set(), set(), "802.11n", 72, False),
    ("CafeCentral", "24:A4:3C:AB:01:77", -60, 6, 2437, {"WPA2"}, {"PSK"}, {"CCMP"}, "802.11ac", 300, False),
    ("CafeCentral", "FA:8F:CA:33:10:03", -52, 6, 2437, set(), set(), set(), "802.11n", 72, False),
    ("Oficina-Corp", "00:1A:A1:5C:20:01", -67, 36, 5180, {"WPA2"}, {"EAP"}, {"CCMP"}, "802.11ac", 433, False),
    ("NETGEAR42", "00:24:B2:90:4E:11", -79, 6, 2437, {"WEP"}, set(), {"WEP"}, "802.11g", 54, False),
    ("", "08:60:6E:44:AA:09", -74, 9, 2452, {"WPA2"}, {"PSK"}, {"CCMP"}, "802.11n", 144, False),
    ("Vecino_WiFi6", "FC:EC:DA:09:77:31", -82, 149, 5745, {"WPA3"}, {"SAE"}, {"CCMP"}, "802.11ax", 1201, False),
    ("AndroidAP_Juan", "9E:3B:11:C2:5D:90", -69, 1, 2412, {"WPA2"}, {"PSK"}, {"CCMP"}, "802.11n", 72, False),
]


def scan_demo():
    return [{"ssid": s, "bssid": b, "signal_dbm": d, "channel": c, "freq": f, "proto": p, "akm": a, "ciph": ci,
             "phy": phy, "rate_mbps": r, "in_use": u, "mode": "Infra"} for s, b, d, c, f, p, a, ci, phy, r, u in DEMO]


def do_scan(demo=False):
    system = platform.system()
    if demo:
        raw, backend = scan_demo(), "demo"
    elif shutil.which("termux-wifi-scaninfo"):
        raw, backend = scan_termux(), "termux (Android)"
    elif system == "Linux":
        raw, backend = scan_linux(), "nmcli"
    elif system == "Windows":
        raw, backend = scan_windows(), "netsh"
    elif system == "Darwin":
        raw, backend = scan_macos(), "system_profiler"
    else:
        raise ScanError(f"Sistema no soportado: {system}")
    nets = analyze([build_network(r) for r in raw])
    nets.sort(key=lambda n: (n["signal_dbm"] is None, -(n["signal_dbm"] or -999)))
    for i, n in enumerate(nets):
        n["id"] = f"{i}-{n['bssid'] or n['ssid']}"
    return {"backend": backend, "scanned_at": int(time.time()), "networks": nets, "summary": summarize(nets)}


# --------------------------------------------------------------------------
# Servidor web (solo local) y CLI
# --------------------------------------------------------------------------

_scan_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in ("/", "/index.html"):
            self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/scan":
            demo = self.server.force_demo or "demo=1" in query
            if not _scan_lock.acquire(blocking=False):
                return self._send(429, b'{"error":"Ya hay un escaneo en curso"}', "application/json")
            try:
                body = json.dumps(do_scan(demo), ensure_ascii=False).encode()
                self._send(200, body, "application/json; charset=utf-8")
            except ScanError as e:
                self._send(200, json.dumps({"error": str(e), "networks": []}, ensure_ascii=False).encode(), "application/json; charset=utf-8")
            finally:
                _scan_lock.release()
        else:
            self._send(404, b"not found", "text/plain")


def print_table(res):
    print(f"{'SSID':<26} {'dBm':>5} {'CH':>4} {'BANDA':<8} {'SEGURIDAD':<24} {'SCORE':>5}  VEREDICTO")
    for n in res["networks"]:
        print(f"{(n['ssid'] or '<oculta>')[:25]:<26} {n['signal_dbm'] if n['signal_dbm'] is not None else '?':>5} "
              f"{n['channel'] or '?':>4} {n['band']:<8} {n['security']['label'][:23]:<24} {n['security']['score']:>5}  {n['verdict']['text']}")
        for f in n["findings"]:
            if f["sev"] in ("crit", "warn"):
                print(f"    [{f['sev'].upper()}] {f['text']}")


def main():
    ap = argparse.ArgumentParser(description="Escáner y analizador de seguridad de redes WiFi cercanas")
    ap.add_argument("--cli", action="store_true", help="mostrar tabla en terminal y salir")
    ap.add_argument("--json", action="store_true", help="imprimir JSON y salir")
    ap.add_argument("--demo", action="store_true", help="usar datos de ejemplo")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1", help="por defecto solo local")
    ap.add_argument("--no-open", action="store_true", help="no abrir el navegador")
    a = ap.parse_args()
    if a.cli or a.json:
        try:
            res = do_scan(a.demo)
        except ScanError as e:
            sys.exit(f"Error: {e}")
        print(json.dumps(res, ensure_ascii=False, indent=2) if a.json else "", end="")
        if a.cli:
            print_table(res)
        return
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.force_demo = a.demo
    url = f"http://{a.host}:{a.port}/"
    print(f"WiFi Scanner en {url}  (Ctrl+C para salir){'  [modo demo]' if a.demo else ''}")
    if not a.no_open:
        opener = (lambda: subprocess.run(["termux-open-url", url])) if shutil.which("termux-open-url") else (lambda: webbrowser.open(url))
        threading.Timer(0.6, opener).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
