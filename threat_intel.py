import ipaddress
import os
import sys
import urllib.request

DEFAULT_FEED_URL = (
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
)

DEFAULT_BASE_PATH = "malicious_ips.txt"
DEFAULT_CACHE_PATH = "threat_feed_cache.txt"

def _parse_entries(lines):
    """Split text lines into exact ip strings and CIDR network objects."""
    exact_ips = set()
    networks = []
    for raw in lines:
        entry = raw.split('#', 1)[0].strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                continue
        else:
            exact_ips.add(entry)

    return exact_ips, networks

def load_malicious_ips(path=DEFAULT_BASE_PATH):
    """Load exact malicious IP strings from a local text file."""
    if not os.path.isfile(path):
        return set()
    with open(path, encoding="utf-8") as f:
        exact_ips, _ = _parse_entries(f)
    return exact_ips

def load_threat_intel(base_path=DEFAULT_BASE_PATH, cache_path=DEFAULT_CACHE_PATH):
    """Load exact IPS and CIDR networks from base file and optional feed cache"""
    exact_ips = set()
    networks = []
    for path in (base_path, cache_path):
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                ips, nets= _parse_entries(f)
            exact_ips.update(ips)
            networks.extend(nets)
    return exact_ips, networks

MALICIOUS_IPS, MALICIOUS_NETWORKS = load_threat_intel()

def reload_threat_intel(base_path=DEFAULT_BASE_PATH, cache_path=DEFAULT_CACHE_PATH):
    """Reload module-level threat-intel sets from disk."""
    global MALICIOUS_IPS, MALICIOUS_NETWORKS
    MALICIOUS_IPS, MALICIOUS_NETWORKS = load_threat_intel(base_path, cache_path)
    return len(MALICIOUS_IPS), len(MALICIOUS_NETWORKS)

def refresh_threat_feed(url=DEFAULT_FEED_URL, cache_path=DEFAULT_CACHE_PATH, base_path=DEFAULT_BASE_PATH, timeout=10,):
    """Download a remote IP/CIDR blocklist feed to cache_path and reload."""
    req = urllib.request.Request(url, headers={"User-Agent": "iam-threat-detector/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    with open(cache_path, "w", encoding="utf-8") as f:
        f.write(text)
    return reload_threat_intel(base_path=base_path, cache_path=cache_path)

def check_threat_intel(event):
    """Return 80 if event source_ip matches malicious IPs or CIDRs, else 0."""
    ip_str = event.get("source_ip")
    if not ip_str:
        return 0
    if ip_str in MALICIOUS_IPS:
        return 80
    if MALICIOUS_NETWORKS:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return 0
        if any(addr in net for net in MALICIOUS_NETWORKS):
            return 80
    return 0


if __name__ == "__main__":
    if "--refresh" in sys.argv:
        ips, cidrs = refresh_threat_feed()
        print(f"Threat feed refreshed: {ips} exact IPs, {cidrs} CIDRs")
    else:
        print(check_threat_intel({"source_ip": "203.0.113.50"}))   # expect 80
        print(check_threat_intel({"source_ip": "1.2.3.4"}))        # expect 0