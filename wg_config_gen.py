import argparse
import base64
import ipaddress
import os
import subprocess
import sys
import qrcode
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

# ==========================================
# USER CONFIGURATION (DEFAULTS)
# These act as fallbacks. Any value present in a file passed via -c/--config
# will override the matching default below.
# ==========================================

# The DNS servers the client should use
DNS = "DNSIP"

# The IP ranges usually used for accessing internal resources only (VPN Split Tunnel)
# Example: Accessing only the home network 192.168.1.0/24
SPLIT_ALLOWED_IPS = "ALLOWEDIPS_FOR_SPLIT_CONFIG"

# The Public Key of your WireGuard SERVER
SERVER_PUB_KEY = "SERVERPUBKEY"

# The external IP:PORT or Domain:PORT of your WireGuard server
SERVER_ENDPOINT = "SERVERIP_HOSTNAME:51820"

# Keys that may be supplied through a config file
CONFIG_KEYS = ("DNS", "SPLIT_ALLOWED_IPS", "SERVER_PUB_KEY", "SERVER_ENDPOINT")

# ==========================================

def load_config_file(path):
    if not os.path.isfile(path):
        print(f"Error: config file not found: {path}")
        sys.exit(1)

    values = {}
    with open(path, "r") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                print(f"Warning: ignoring malformed line {lineno}: {raw.rstrip()}")
                continue

            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()

            # Strip a single matching pair of surrounding quotes, if present
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]

            if key not in CONFIG_KEYS:
                print(f"Warning: ignoring unknown key on line {lineno}: {key}")
                continue

            values[key] = val

    return values

def generate_wireguard_keys():
    # 1. Generate a private key
    private_key = x25519.X25519PrivateKey.generate()

    # 2. Derive the public key
    public_key = private_key.public_key()

    # 3. WireGuard expects keys in Base64 format
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    # Encode to Base64 strings
    wg_private = base64.b64encode(private_bytes).decode()
    wg_public = base64.b64encode(public_bytes).decode()

    return wg_private, wg_public

def create_config_content(private_key, client_ip, allowed_ips):
    return f"""[Interface]
PrivateKey = {private_key}
Address = {client_ip}
DNS = {DNS}

[Peer]
PublicKey = {SERVER_PUB_KEY}
AllowedIPs = {allowed_ips}
Endpoint = {SERVER_ENDPOINT}
PersistentKeepalive = 25
"""

def generate_qr(data, filename):
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(filename)

def print_qr_to_terminal(data, label):
    qr = qrcode.QRCode()
    qr.add_data(data)
    print(f"\n{'-'*20}")
    print(f" {label.upper()} CONFIGURATION ")
    print(f"{'-'*20}\n")
    qr.print_ascii(tty=True)

def main():
    # Allow overriding the module-level configuration globals
    global DNS, SPLIT_ALLOWED_IPS, SERVER_PUB_KEY, SERVER_ENDPOINT

    # Parse Arguments
    parser = argparse.ArgumentParser(description="Generate WireGuard Client Configurations")
    parser.add_argument("-d", "--device", required=True, help="The name of the device (plain text)")
    parser.add_argument("-ip", "--ip", dest="ip_cidr", required=True,
                        help="The full client IP with netmask, e.g. 172.16.20.2/24")
    parser.add_argument(
        "-c", "--config",
        help="Path to a config file with KEY=value lines overriding DNS, "
             "SPLIT_ALLOWED_IPS, SERVER_PUB_KEY, and/or SERVER_ENDPOINT",
    )

    args = parser.parse_args()

    # Apply config file overrides (only for keys present in the file)
    if args.config:
        cfg = load_config_file(args.config)
        DNS = cfg.get("DNS", DNS)
        SPLIT_ALLOWED_IPS = cfg.get("SPLIT_ALLOWED_IPS", SPLIT_ALLOWED_IPS)
        SERVER_PUB_KEY = cfg.get("SERVER_PUB_KEY", SERVER_PUB_KEY)
        SERVER_ENDPOINT = cfg.get("SERVER_ENDPOINT", SERVER_ENDPOINT)
        print(f"Loaded configuration from: {args.config}")
        if cfg:
            print(f"Overridden keys: {', '.join(sorted(cfg.keys()))}\n")

    # Validate the client IP / CIDR
    if "/" not in args.ip_cidr:
        print("Warning: no netmask given; assuming /32.")
    try:
        client_iface = ipaddress.ip_interface(args.ip_cidr)
    except ValueError as e:
        print(f"Error: invalid IP address/CIDR '{args.ip_cidr}': {e}")
        sys.exit(1)

    device_name = args.device

    # Canonical "address/prefix" form (e.g. 172.16.20.2/24)
    client_ip_cidr = client_iface.with_prefixlen

    # 4. Generate Keys
    print(f"Generating keys for {device_name}...")
    private_key, public_key = generate_wireguard_keys()
    print(f"{device_name} Public Key: {public_key}\n")

    # 5. Create Directory (./exports/<device_name>)
    cwd = os.getcwd()
    exports_dir = os.path.join(cwd, "exports")
    target_dir = os.path.join(exports_dir, device_name)

    os.makedirs(target_dir, exist_ok=True)
    print(f"Output directory: {target_dir}")

    # 6. Define File Paths
    path_priv_key = os.path.join(target_dir, f"{device_name}_privatekey")
    path_pub_key = os.path.join(target_dir, f"{device_name}_publickey")
    path_conf_split = os.path.join(target_dir, f"{device_name}_split.conf")
    path_conf_full = os.path.join(target_dir, f"{device_name}_full.conf")
    path_png_split = os.path.join(target_dir, f"{device_name}_split.png")
    path_png_full = os.path.join(target_dir, f"{device_name}_full.png")

    # 7. Write Keys to Files
    with open(path_priv_key, "w") as f:
        f.write(private_key)
    with open(path_pub_key, "w") as f:
        f.write(public_key)

    # 8. Generate Config Strings
    # Split Tunnel: Uses user defined SPLIT_ALLOWED_IPS
    config_split = create_config_content(private_key, client_ip_cidr, SPLIT_ALLOWED_IPS)

    # Full Tunnel: Uses 0.0.0.0/0, ::/0 to route everything
    config_full = create_config_content(private_key, client_ip_cidr, "0.0.0.0/0")

    # 9. Write Config Files
    with open(path_conf_split, "w") as f:
        f.write(config_split)

    with open(path_conf_full, "w") as f:
        f.write(config_full)

    # 10. Generate and Save QR Code Images (PNG)
    generate_qr(config_split, path_png_split)
    generate_qr(config_full, path_png_full)

    print(f"Files saved in: {target_dir}")

    # 11. Print QR Codes to Terminal
    # print_qr_to_terminal(config_split, "Split Tunnel")
    # print_qr_to_terminal(config_full, "Full Tunnel")

    print("\nDone.")

if __name__ == "__main__":
    main()