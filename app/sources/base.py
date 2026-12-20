import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone


MAC_ADDRESS_PATTERN = re.compile(
    r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$"
)


@dataclass(frozen=True)
class NetworkObservation:
    ip_address: str
    mac_address: str | None
    interface: str
    hostname: str | None
    source_type: str
    observed_at: datetime
    network_profile_id: int | None
    visibility: str
    confidence: float
    source_name: str = ""
    classification: str = "unknown"
    classification_reason: str = "Insufficient evidence for a more specific classification."
    network_scope: str | None = None

    def normalized(self):
        try:
            parsed_ip = ipaddress.ip_address(str(self.ip_address).strip())
        except ValueError as error:
            raise ValueError("Observation requires a valid IP address") from error

        if parsed_ip.is_unspecified or parsed_ip.is_loopback:
            raise ValueError("Observation IP address must be usable LAN data")

        normalized_mac = None
        if self.mac_address:
            normalized_mac = str(self.mac_address).strip().replace("-", ":").upper()
            if not MAC_ADDRESS_PATTERN.fullmatch(normalized_mac):
                raise ValueError("Observation requires a valid MAC address")
            if int(normalized_mac[:2], 16) & 1:
                raise ValueError("Observation requires a unicast MAC address")

        normalized_interface = str(self.interface or "").strip()
        if len(normalized_interface) > 255:
            raise ValueError("Interface identifier must be 255 characters or fewer")

        hostname = str(self.hostname).strip() if self.hostname else None
        if hostname and len(hostname) > 255:
            hostname = hostname[:255]

        observed_at = self.observed_at
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=timezone.utc)
        observed_at = observed_at.astimezone(timezone.utc)

        confidence = max(0.0, min(1.0, float(self.confidence)))
        network_scope = None
        if self.network_scope:
            try:
                network_scope = str(
                    ipaddress.ip_address(str(self.network_scope).strip())
                )
            except ValueError as error:
                raise ValueError("Network scope must be a valid IP address") from error
        return NetworkObservation(
            ip_address=str(parsed_ip),
            mac_address=normalized_mac,
            interface=normalized_interface,
            hostname=hostname,
            source_type=str(self.source_type).strip(),
            observed_at=observed_at,
            network_profile_id=self.network_profile_id,
            visibility=str(self.visibility).strip(),
            confidence=confidence,
            source_name=str(self.source_name).strip(),
            classification=str(self.classification or "unknown").strip(),
            classification_reason=str(
                self.classification_reason or
                "Insufficient evidence for a more specific classification."
            ).strip()[:500],
            network_scope=network_scope
        )


class BaseNetworkSource:
    source_type = "unknown"
    source_name = "Unknown source"

    def is_available(self):
        return True

    def collect(self, network_profile_id=None):
        raise NotImplementedError

