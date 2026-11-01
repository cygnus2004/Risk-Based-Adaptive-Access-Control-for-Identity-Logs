def load_malicious_ips(path="malicious_ips.txt"):
    with open(path) as f:
        return {line.strip() for line in f if line.strip()}

MALICIOUS_IPS = load_malicious_ips()

def check_threat_intel(event):
    if event["source_ip"] in MALICIOUS_IPS:
        return 80
    return 0

if __name__ == "__main__":
    print(check_threat_intel({"source_ip": "203.0.113.50"}))   # expect 80
    print(check_threat_intel({"source_ip": "1.2.3.4"}))        # expect 0