import ipaddress
import os
import re
import subprocess
from datetime import datetime, timezone

from app.sources.base import BaseNetworkSource, NetworkObservation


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
DEFAULT_ROUTE_PATTERN = re.compile(
    r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s*$"
)


def parse_windows_default_routes(output):
    routes = set()
    for line in str(output or "").splitlines():
        match = DEFAULT_ROUTE_PATTERN.match(line)
        if not match:
            continue
        gateway, interface_address = match.groups()
        try:
            gateway_ip = ipaddress.IPv4Address(gateway)
            ipaddress.IPv4Address(interface_address)
        except ipaddress.AddressValueError:
            continue
        if not gateway_ip.is_unspecified and not gateway_ip.is_multicast:
            routes.add((str(gateway_ip), str(interface_address)))
    return routes


def parse_windows_default_gateways(output):
    return {
        gateway
        for gateway, _interface in parse_windows_default_routes(output)
    }


def parse_windows_arp_output(output):
    observations = []
    current_interface = ""

    for line in str(output or "").splitlines():
        interface_match = INTERFACE_PATTERN.search(line)
        if interface_match:
            current_interface = interface_match.group(1)
            continue

        entry_match = ENTRY_PATTERN.match(line)
        if not entry_match:
            continue

        ip_address, mac_address, entry_type = entry_match.groups()
        try:
            parsed_ip = ipaddress.ip_address(ip_address)
        except ValueError:
            continue
        if (
            parsed_ip.is_unspecified
            or parsed_ip.is_loopback
            or parsed_ip.is_multicast
            or parsed_ip.is_link_local
        ):
            continue

        normalized_mac = mac_address.upper().replace("-", ":")
        if int(normalized_mac[:2], 16) & 1:
            continue

        observations.append({
            "ip_address": ip_address,
            "mac_address": normalized_mac,
            "interface": current_interface,
            "entry_type": entry_type.lower()
        })

    return observations


def get_windows_default_routes(runner=None):
    run = runner or subprocess.run
    try:
        result = run(
            ["route", "print", "-4"],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            shell=False
        )
    except OSError:
        return set()
    if result.returncode != 0:
        return set()
    return parse_windows_default_routes(result.stdout)


class WindowsARPCacheSource(BaseNetworkSource):
    source_type = "windows_arp_cache"
    source_name = "Windows ARP cache"

    def __init__(
        self,
        runner=None,
        platform=None,
        gateway_provider=None,
        interface_provider=None
    ):
        self._runner = runner or subprocess.run
        self._platform = platform or os.name
        self._gateway_provider = gateway_provider or self._get_default_routes
        self._interface_provider = interface_provider or self._get_interfaces

    def is_available(self):
        return self._platform == "nt"

    @staticmethod
    def _get_interfaces():
        from scapy.arch.windows import get_windows_if_list

        return get_windows_if_list()

    def _interface_names_by_ipv4(self):
        try:
            adapters = self._interface_provider()
        except Exception:
            return {}

        interface_names = {}
        for adapter in adapters or []:
            if not isinstance(adapter, dict):
                continue
            name = str(
                adapter.get("name")
                or adapter.get("description")
                or adapter.get("guid")
                or ""
            ).strip()
            if not name:
                continue
            for address in adapter.get("ips", []):
                try:
                    parsed = ipaddress.ip_address(
                        str(address).split("%", 1)[0]
                    )
                except ValueError:
                    continue
                if isinstance(parsed, ipaddress.IPv4Address):
                    interface_names[str(parsed)] = name
        return interface_names

    def _get_default_routes(self):
        return get_windows_default_routes(self._runner)

    def collect(self, network_profile_id=None):
        if not self.is_available():
            raise RuntimeError(
                "Windows ARP cache discovery is unavailable on this platform"
            )

        try:
            result = self._runner(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
                shell=False
            )
        except FileNotFoundError as error:
            raise RuntimeError("The Windows arp command is unavailable") from error
        except PermissionError as error:
            raise RuntimeError("ARP cache access was denied") from error
        except OSError as error:
            raise RuntimeError("ARP cache discovery could not start") from error

        if result.returncode != 0:
            raise RuntimeError("The Windows arp command failed")

        timestamp = datetime.now(timezone.utc)
        gateway_routes = self._gateway_provider()
        interface_names = self._interface_names_by_ipv4()
        gateway_by_interface = {
            interface_address: gateway
            for gateway, interface_address in gateway_routes
        }
        return [
            NetworkObservation(
                ip_address=item["ip_address"],
                mac_address=item["mac_address"],
                interface=interface_names.get(
                    item["interface"],
                    item["interface"]
                ),
                hostname=None,
                source_type=self.source_type,
                observed_at=timestamp,
                network_profile_id=network_profile_id,
                source_name=self.source_name,
                visibility="arp_cache",
                confidence=0.75,
                classification=(
                    "likely_gateway"
                    if (item["ip_address"], item["interface"]) in gateway_routes
                    else "remote_observed"
                ),
                classification_reason=(
                    "Address matches the gateway in the configured default route."
                    if (item["ip_address"], item["interface"]) in gateway_routes
                    else "Address and MAC were read from the local Windows ARP cache."
                ),
                network_scope=gateway_by_interface.get(item["interface"])
            )
            for item in parse_windows_arp_output(result.stdout)
        ]
