import requests
import re
import socket
import os
import concurrent.futures

DNSDUMPSTER_API_KEY = os.getenv("DNSDUMPSTER_API_KEY")
# DNSDUMPSTER_API_KEY = ""

# Using crt.sh
def fetch_subdomains_crtsh(domain, retries=3):
    print(f"Requesting subdomains from crt.sh for {domain}...")
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    for attempt in range(retries):
        try:
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                data = response.json()
                subdomains = set()
                for entry in data:
                    names = re.split(r'[\n,]', entry['name_value'])
                    for name in names:
                        name = name.strip()
                        if name.endswith(f".{domain}") or name == domain:
                            subdomains.add(name)
                print(f"Extracted {len(subdomains)} subdomains from crt.sh")
                return subdomains
            elif response.status_code == 503:
                print(f"crt.sh is temporarily unavailable (Attempt {attempt + 1}/{retries}). Retrying...")
            else:
                print(f"Error: crt.sh request failed. HTTP {response.status_code}")
                return set()
        except Exception as e:
            print(f"Error: Exception while fetching crt.sh data. {str(e)}")
            return set()
    print("[FAIL] Could not retrieve subdomains from crt.sh after multiple retries.")
    return set()

# Using dnsdumpster
def fetch_subdomains_dnsdumpster(domain):
    print(f"Requesting subdomains from DNSDumpster API for {domain}...")
    if not DNSDUMPSTER_API_KEY:
        print("Error: DNSDumpster API key is missing. Set the environment variable DNSDUMPSTER_API_KEY.")
        return set()

    url = f"https://api.dnsdumpster.com/domain/{domain}"
    headers = {"X-API-Key": DNSDUMPSTER_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code != 200:
            print(f"Error: DNSDumpster API request failed: HTTP {response.status_code}")
            return set()
        data = response.json()
        subdomains = {record["host"] for record in data.get("a", [])}
        print(f"Extracted {len(subdomains)} subdomains from DNSDumpster")
        return subdomains
    except Exception as e:
        print(f"Error: Exception while fetching DNSDumpster data: {str(e)}")
        return set()

# resolve subdomain to IP address
def resolve_domain_ip(subdomain):
    try:
        ip = socket.gethostbyname(subdomain)
        octets = ip.split('.')
        first_octet, second_octet = int(octets[0]), int(octets[1])
        is_private = (first_octet == 10 or (first_octet == 172 and 16 <= second_octet <= 31) or (first_octet == 192 and second_octet == 168))
        return {"subdomain": subdomain, "ip": ip, "private": is_private}
    except socket.gaierror:
        return {"subdomain": subdomain, "ip": None, "private": False}

def main():
    domain = "iiitd.edu.in"

    # fetch subdomains
    subdomains_crtsh = fetch_subdomains_crtsh(domain)
    subdomains_dnsdumpster = fetch_subdomains_dnsdumpster(domain)

    # get all unique subdomains
    all_subdomains = subdomains_crtsh.union(subdomains_dnsdumpster)
    print(f"Total unique subdomains discovered: {len(all_subdomains)}\n")

    # resolve IP addresses
    print("Resolving subdomain IP addresses.\n")
    results = [resolve_domain_ip(subdomain) for subdomain in all_subdomains]

    private_ips = [entry for entry in results if entry["private"]]
    public_ips = [entry for entry in results if not entry["private"] and entry["ip"]]
    unresolved = [entry["subdomain"] for entry in results if not entry["ip"]]

    print("\n---------------------------------------------\n---------------------------------------------\n")

    print("Private IPs:\n")
    if private_ips:
        for item in private_ips:
            print(f"{item['subdomain']} -> [{item['ip']}]")
    else:
        print("No private IPs found.")

    print("Public IPs:\n")
    if public_ips:
        for item in public_ips:
            print(f"{item['subdomain']} -> {item['ip']}")
    else:
        print("No public IPs found.")

    print(f"\nUnresolved Subdomains: {len(unresolved)}")
    print("\nProcess completed successfully!")

if __name__ == "__main__":
    main()
