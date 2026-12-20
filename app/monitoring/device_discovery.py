
import re
import subprocess
import ipaddress

INTERFACE_PATTERN = re.compile(
    r"^\s*Interface:\s+(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE
)

ENTRY_PATTERN = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})"
    r"\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})"
    r"\s+(dynamic|static)\s*$",
    re.IGNORECASE
)


def parse_arp_output(output):
    """Parse Windows ARP output and keep unicast entries."""

    devices = []
    current_interface = None

    for line in output.splitlines():

        interface_match = INTERFACE_PATTERN.search(line)

        if interface_match:
            current_interface = interface_match.group(1)
            continue

        entry_match = ENTRY_PATTERN.match(line)

        if not entry_match:
            continue

        ip, mac, entry_type = entry_match.groups()

        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            continue

        normalized_mac = mac.upper().replace("-", ":")
        first_octet = int(normalized_mac[:2], 16)

        if ip_obj.is_multicast or (first_octet & 1):
            continue

        if ip_obj.is_unspecified or ip_obj.is_loopback:
            continue

        devices.append({
            "ip_address": ip,
            "mac_address": normalized_mac,
            "entry_type": entry_type.lower(),
            "interface_ip": current_interface
        })

    return devices


def discover_devices():
    """Read the local Windows ARP cache as structured discovery data."""

    result = subprocess.run(
        ["arp", "-a"],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        shell=False
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Could not read ARP table: {result.stderr}"
        )

    return parse_arp_output(result.stdout)


def run_discovery():
    """Print discovery results without writing to a disconnected database."""
    devices = discover_devices()

    print("\nNETWORK DEVICE INVENTORY")
    print("=" * 55)

    for number, device in enumerate(devices, start=1):
        print(f"\nDevice {number}")
        print(f"IP: {device['ip_address']}")
        print(f"MAC: {device['mac_address']}")
        print(f"Type: {device['entry_type']}")

    print("\n" + "=" * 55)
    print(f"Observed ARP cache entries: {len(devices)}")
    print("ARP cache results are not a complete LAN inventory.")


if __name__ == "__main__":
    run_discovery()
