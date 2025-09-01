import sys
import socket
from urllib.parse import urlparse
from scapy.all import IP, TCP, sr1
from termcolor import colored

def get_ip_from_input(user_input):
    """Resolve IP/domain/URL to an IPv4 address (keeps your original behavior)"""
    try:
        # If it's a URL, extract hostname
        if "://" in user_input:
            parsed = urlparse(user_input)
            hostname = parsed.hostname
        else:
            hostname = user_input

        # If already an IPv4, return as is
        socket.inet_aton(hostname)
        return hostname
    except socket.error:
        # Not an IPv4, resolve domain
        try:
            ip = socket.gethostbyname(hostname)
            return ip
        except socket.gaierror:
            return None

def init_ttl_bucket(observed):
    """Map observed TTL to a likely initial TTL bucket (64 / 128 / 255)."""
    if observed is None:
        return None
    if observed <= 64:
        return 64
    if observed <= 128:
        return 128
    return 255

def classify_os(init_ttl):
    """Very coarse OS family classification by initial TTL bucket."""
    if init_ttl == 64:
        return "Unix-like (Linux/macOS/BSD/Android)"
    if init_ttl == 128:
        return "Windows-like"
    if init_ttl == 255:
        return "Network device/Cisco-like"
    return "Unknown"

def detect_os(target_ip, ports=(443, 80, 22)):
    print(colored(f"[+] Probing {target_ip}...\n", "cyan"))

    resp = None
    used_port = None
    for dport in ports:
        pkt = IP(dst=target_ip) / TCP(dport=dport, flags="S")
        resp = sr1(pkt, timeout=3, verbose=0)
        if resp is not None:
            used_port = dport
            break

    if resp is None:
        print(colored("[-] No response. Host may be down or filtered.", "red"))
        return

    # Extract fields safely
    ttl = resp[IP].ttl if IP in resp else None
    window = resp[TCP].window if TCP in resp else None
    tos = resp[IP].tos if IP in resp else None

    # DF flag must be read from IP layer
    df_flag = False
    if IP in resp:
        try:
            df_flag = bool(resp[IP].flags.DF)
        except Exception:
            # fallback by bit
            df_flag = bool(int(resp[IP].flags) & 0x2)

    # Debug
    print(colored(f"[DEBUG] Port: {used_port}, TTL: {ttl}, Window Size: {window}, DF: {df_flag}, ToS: {tos}\n", "yellow"))

    # TTL bucket → classify
    init_bucket = init_ttl_bucket(ttl)
    label = classify_os(init_bucket)

    # Output
    color = "green" if label != "Unknown" else "red"
    print(colored(f"Likely OS: {label}", color))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: sudo python3 detect_os.py <IP/Domain/URL>")
        sys.exit(1)

    target = sys.argv[1]
    target_ip = get_ip_from_input(target)

    if not target_ip:
        print(colored("[-] Could not resolve target to IP.", "red"))
        sys.exit(1)

    print(colored(f"[+] Target resolved to IP: {target_ip}", "cyan"))
    detect_os(target_ip)
