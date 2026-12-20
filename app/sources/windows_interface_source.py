import ipaddress
import os

from datetime import datetime, timezone

from app.sources.base import BaseNetworkSource, NetworkObservation
from app.sources.windows_arp_cache_source import get_windows_default_routes


class WindowsInterfaceSource(BaseNetworkSource):
    source_type = "windows_interface"
    source_name = "Windows local interfaces"

    def __init__(
        self,
        interface_provider=None,
        platform=None,
        route_provider=None
    ):
        self._interface_provider = interface_provider or self._get_interfaces
        self._platform = platform or os.name
        self._route_provider = route_provider or get_windows_default_routes

    def is_available(self):
        return self._platform == "nt"

    @staticmethod
    def _get_interfaces():
        from scapy.arch.windows import get_windows_if_list

        return get_windows_if_list()

    def collect(self, network_profile_id=None):
        if not self.is_available():
            raise RuntimeError(
                "Windows interface discovery is unavailable on this platform"
            )

        try:
            adapters = self._interface_provider()
        except ImportError as error:
            raise RuntimeError("Windows interface data is unavailable") from error
        except OSError as error:
            raise RuntimeError("Windows interface enumeration failed") from error

        timestamp = datetime.now(timezone.utc)
        routes = self._route_provider()
        gateway_by_interface = {
            interface_address: gateway
            for gateway, interface_address in routes
        }
        observations = []
        for adapter in adapters or []:
            if not isinstance(adapter, dict):
                continue
            interface = str(
                adapter.get("name")
                or adapter.get("description")
                or adapter.get("guid")
                or ""
            ).strip()
            mac_address = adapter.get("mac") or adapter.get("mac_address")
            description = str(adapter.get("description") or "")
            lowered_description = f"{description} {interface}".casefold()
            virtual_markers = (
                "virtual", "hyper-v", "vmware", "virtualbox",
                "loopback", "tap-windows", "wireguard"
            )
            is_virtual = any(
                marker in lowered_description for marker in virtual_markers
            )
            classification = (
                "virtual_interface" if is_virtual else "this_computer"
            )
            classification_reason = (
                f"Adapter description indicates a virtual interface: {description}"
                if is_virtual
                else "Address was enumerated on a local Windows network interface."
            )
            for address in adapter.get("ips", []):
                try:
                    parsed = ipaddress.ip_address(
                        str(address).split("%", 1)[0]
                    )
                except ValueError:
                    continue
                if (
                    isinstance(parsed, ipaddress.IPv4Address)
                    and not parsed.is_unspecified
                    and not parsed.is_loopback
                    and not parsed.is_link_local
                ):
                    observations.append(NetworkObservation(
                        ip_address=str(parsed),
                        mac_address=(
                            str(mac_address).replace("-", ":").upper()
                            if mac_address
                            else None
                        ),
                        interface=interface,
                        hostname=None,
                        source_type=self.source_type,
                        observed_at=timestamp,
                        network_profile_id=network_profile_id,
                        source_name=self.source_name,
                        visibility="local_interface",
                        confidence=1.0,
                        classification=classification,
                        classification_reason=classification_reason,
                        network_scope=gateway_by_interface.get(str(parsed))
                    ))
        return observations
