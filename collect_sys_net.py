import sys
import os
import re
import json
import time
import socket
import struct
import platform
import subprocess
import argparse
from urllib.parse import urlparse
from typing import Any, Dict, Optional, Tuple

# ---- optional deps / graceful fallback ----
try:
    import psutil  # for RAM/if present
except Exception:
    psutil = None

try:
    from termcolor import colored
except Exception:
    def colored(s, *_a, **_k):  # no color fallback
        return s

# scapy is required ONLY when doing --target probe
try:
    from scapy.all import IP, TCP, sr1  # type: ignore
    _SCAPY_OK = True
except Exception:
    _SCAPY_OK = False


def _bitness() -> Optional[str]:
    try:
        return f"{struct.calcsize('P') * 8}"  # "64" or "32"
    except Exception:
        return None

def _cpu_model() -> Optional[str]:
    sysname = platform.system().lower()
    try:
        if sysname == "darwin":  # macOS
            out = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
            return out or None
        elif sysname == "linux":
            try:
                with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if "model name" in line:
                            return line.split(":", 1)[1].strip()
            except FileNotFoundError:
                pass
            return platform.processor() or None
        elif sysname == "windows":
            try:
                out = subprocess.check_output(["wmic", "cpu", "get", "Name"], text=True)
                lines = [l.strip() for l in out.splitlines() if l.strip() and l.strip() != "Name"]
                return lines[0] if lines else (platform.processor() or None)
            except Exception:
                return platform.processor() or None
        else:
            return platform.processor() or None
    except Exception:
        return None

def _linux_platform_version() -> Optional[str]:
    try:
        kv = {}
        with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    kv[k] = v.strip().strip('"')
        vid = kv.get("VERSION_ID")
        if vid:
            return vid
        return platform.release()
    except Exception:
        return platform.release() or None

def _detect_chromeos_version() -> Optional[str]:
    try:
        with open("/etc/lsb-release", "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        if "CHROMEOS_RELEASE_NAME" in content:
            m = re.search(r"CHROMEOS_RELEASE_VERSION=(.*)", content)
            return (m.group(1).strip().strip('"') if m else "unknown")
    except Exception:
        pass
    return None

def _os_family_platform_version() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    sysname = (platform.system() or "").lower()

    if sysname in ("windows",) or "cygwin" in sysname or "msys" in sysname:
        return "Windows", "Windows", (platform.release() or platform.version() or None)

    if sysname == "darwin":
        return "macOS", "macOS", (platform.mac_ver()[0] or None)

    chver = _detect_chromeos_version()
    if chver is not None:
        return "ChromeOS", "ChromeOS", chver

    if sysname == "linux":
        # 嘗試 Android（少見）
        try:
            with open("/proc/sys/kernel/osrelease", "r") as f:
                if "android" in f.read().lower():
                    return "Android", "Android", platform.release()
        except Exception:
            pass
        return "Linux", "Linux", _linux_platform_version()

    fam = platform.system() or "Unknown"
    return fam, fam, platform.release() or None

def _ram_gb() -> Optional[float]:
    if psutil is None:
        return None
    try:
        return round(psutil.virtual_memory().total / (1024 ** 3), 2)
    except Exception:
        return None

def _cores() -> Optional[int]:
    try:
        return os.cpu_count()
    except Exception:
        return None

def collect_os_hw_like_frontend() -> Dict[str, Any]:
    fam, plat, platver = _os_family_platform_version()
    data = {
        "os": {
            "family": fam,
            "platform": plat,
            "platformVersion": platver,
            "architecture": platform.machine() or None,
            "bitness": _bitness(),       # "64"/"32"
            "model": _cpu_model(),       # 以 CPU 型號近似 UA-CH 的 device model
            "ua": None,                  # 非瀏覽器
            "uaFullVersion": None,       # 非瀏覽器
        },
        "hw": {
            "ramGB": _ram_gb(),
            "cores": _cores(),
        }
    }
    return data


# =========================
# 你的 detect_os.py 功能
# =========================

def get_ip_from_input(user_input):
    """Resolve IP/domain/URL to an IPv4 address（保留你原本行為）"""
    try:
        if "://" in user_input:
            hostname = urlparse(user_input).hostname
        else:
            hostname = user_input
        socket.inet_aton(hostname)  # already IPv4
        return hostname
    except socket.error:
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror:
            return None

def init_ttl_bucket(observed):
    if observed is None:
        return None
    if observed <= 64:
        return 64
    if observed <= 128:
        return 128
    return 255

def classify_os(init_ttl):
    if init_ttl == 64:
        return "Unix-like (Linux/macOS/BSD/Android)"
    if init_ttl == 128:
        return "Windows-like"
    if init_ttl == 255:
        return "Network device/Cisco-like"
    return "Unknown"

def detect_os_result(target_ip, ports):
    
    if not _SCAPY_OK:
        return {
            "ok": False,
            "error": "scapy not available; install scapy or run in an environment with raw socket perms",
            "used_port": None,
            "reply_ttl": None,
            "reply_window": None,
            "df": None,
            "tos": None,
            "init_bucket": None,
            "label": "Unknown",
        }

    resp = None
    used_port = None
    for dport in ports:
        pkt = IP(dst=target_ip) / TCP(dport=dport, flags="S")
        resp = sr1(pkt, timeout=3, verbose=0)
        if resp is not None:
            used_port = dport
            break

    if resp is None:
        return {
            "ok": False,
            "error": "no response (host may be down or filtered)",
            "used_port": None,
            "reply_ttl": None,
            "reply_window": None,
            "df": None,
            "tos": None,
            "init_bucket": None,
            "label": "Unknown",
        }

    ttl = resp[IP].ttl if IP in resp else None
    window = resp[TCP].window if TCP in resp else None
    tos = resp[IP].tos if IP in resp else None

    df_flag = False
    if IP in resp:
        try:
            df_flag = bool(resp[IP].flags.DF)
        except Exception:
            df_flag = bool(int(resp[IP].flags) & 0x2)

    init_bucket = init_ttl_bucket(ttl)
    label = classify_os(init_bucket)

    return {
        "ok": True,
        "error": None,
        "used_port": used_port,
        "reply_ttl": int(ttl) if ttl is not None else None,
        "reply_window": int(window) if window is not None else None,
        "df": bool(df_flag),
        "tos": int(tos) if tos is not None else None,
        "init_bucket": init_bucket,
        "label": label,
    }

def detect_os_printing(target_ip, ports):
    
    print(colored(f"[+] Probing {target_ip}...\n", "cyan"))
    res = detect_os_result(target_ip, ports)

    if not res["ok"]:
        print(colored("[-] No response. Host may be down or filtered.", "red"))
        return res

    print(colored(
        f"[DEBUG] Port: {res['used_port']}, TTL: {res['reply_ttl']}, "
        f"Window Size: {res['reply_window']}, DF: {res['df']}, ToS: {res['tos']}\n",
        "yellow"
    ))

    label = res["label"]
    color = "green" if label != "Unknown" else "red"
    print(colored(f"Likely OS: {label}", color))

    return res


def _parse_ports(s: str):
    return tuple(int(p.strip()) for p in s.split(",") if p.strip())

def main():
    ap = argparse.ArgumentParser(
        description="Collect OS/RAM (os_ram.js equivalent) + TTL-based OS probe (your detect_os.py)."
    )
    ap.add_argument("--target", help="對此 IP/Domain/URL 進行 SYN 探測（可省略則只收集 OS/RAM）")
    ap.add_argument("--ports", default="443,80,22", help="要嘗試的 TCP 連接埠列表（預設 443,80,22）")
    ap.add_argument("--json-out", default=None, help="把完整結果寫入 JSON 檔案")
    ap.add_argument("--print-json", action="store_true", help="在結尾也把 JSON 印到 stdout")
    ap.add_argument("--pretty", action="store_true", help="JSON 縮排輸出")
    args = ap.parse_args()

    # 1) 先收集 os/hw（等價前端）
    payload = collect_os_hw_like_frontend()

    # 2) 若指定 target：保持你原本的輸出 + 合併到 JSON
    probe = None
    target_ip = None
    if args.target:
        tgt = args.target
        target_ip = get_ip_from_input(tgt)
        if not target_ip:
            print(colored("[-] Could not resolve target to IP.", "red"))
            # 仍然輸出 os/hw 的 JSON
            payload.update({
                "probe": {
                    "ok": False,
                    "error": "resolve failed",
                    "target_input": tgt,
                    "target_ip": None,
                }
            })
        else:
            print(colored(f"[+] Target resolved to IP: {target_ip}", "cyan"))
            ports = _parse_ports(args.ports)
            probe = detect_os_printing(target_ip, ports)
            payload.update({
                "probe": {
                    "target_input": tgt,
                    "target_ip": target_ip,
                    "ports_tried": ports,
                    **(probe if isinstance(probe, dict) else {})
                }
            })

    # 3) 共同的中繼資料
    payload.update({
        "meta": {
            "timestamp": int(time.time()),
            "script": "collect_sys_net.py",
            "scapy_available": _SCAPY_OK,
        }
    })

    # 4) JSON 寫檔 / 印出
    text = json.dumps(payload, ensure_ascii=False, indent=2 if args.pretty else None)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            f.write(text)
    if args.print_json:
        print(text)


if __name__ == "__main__":
    main()
