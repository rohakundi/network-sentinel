import pytest

from app.sources.base import NetworkObservation
from app.sources.registry import SourceRegistry
from app.sources.windows_arp_cache_source import (
    WindowsARPCacheSource,
    parse_windows_arp_output
)
from app.sources.windows_interface_source import WindowsInterfaceSource


class FakeSource:
    source_type = "fake"
    source_name = "Fake source"


def test_source_registry_register_get_list_and_unregister():
    registry = SourceRegistry()
    source = FakeSource()

    assert registry.register(source) is source
    assert registry.get("fake") is source
    assert registry.list_sources() == [source]
    assert registry.unregister("fake") is source
    assert registry.get("fake") is None


def test_source_registry_rejects_missing_source_type():
    registry = SourceRegistry()

    with pytest.raises(ValueError):
        registry.register(object())


def test_windows_arp_parser_synthetic_output():
    output = """
Interface: 192.168.50.8 --- 0x6
  192.168.50.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.50.42          02:00:00:00:00:42     static
  239.255.255.250        01-00-5e-7f-ff-fa     static
"""

    observations = parse_windows_arp_output(output)

    assert observations == [
        {
            "ip_address": "192.168.50.1",
            "mac_address": "AA:BB:CC:DD:EE:01",
            "interface": "192.168.50.8",
            "entry_type": "dynamic"
        },
        {
            "ip_address": "192.168.50.42",
            "mac_address": "02:00:00:00:00:42",
            "interface": "192.168.50.8",
            "entry_type": "static"
        }
    ]


def test_windows_arp_source_handles_missing_command():
    def missing_runner(*args, **kwargs):
        raise FileNotFoundError("arp")

    source = WindowsARPCacheSource(
        runner=missing_runner,
        platform="nt"
    )

    with pytest.raises(RuntimeError, match="unavailable"):
        source.collect(network_profile_id=1)


def test_windows_arp_source_handles_permission_and_failed_command():
    def denied_runner(*args, **kwargs):
        raise PermissionError("denied")

    source = WindowsARPCacheSource(
        runner=denied_runner,
        platform="nt"
    )
    with pytest.raises(RuntimeError, match="denied"):
        source.collect(network_profile_id=1)

    class FailedResult:
        returncode = 1
        stdout = ""

    source = WindowsARPCacheSource(
        runner=lambda *args, **kwargs: FailedResult(),
        platform="nt"
    )
    with pytest.raises(RuntimeError, match="failed"):
        source.collect(network_profile_id=1)


def test_windows_arp_source_matches_local_interface_and_gateway_evidence():
    class Result:
        returncode = 0
        stdout = """
Interface: 192.0.2.10 --- 0x6
  192.0.2.1    02-00-00-00-00-01    dynamic
"""

    def runner(arguments, **kwargs):
        assert kwargs["shell"] is False
        if arguments == ["arp", "-a"]:
            return Result()
        return type("RouteResult", (), {
            "returncode": 0,
            "stdout": (
                "0.0.0.0 0.0.0.0 192.0.2.1 192.0.2.10 25"
            )
        })()

    source = WindowsARPCacheSource(
        runner=runner,
        platform="nt",
        interface_provider=lambda: [{
            "name": "Ethernet",
            "ips": ["192.0.2.10"]
        }]
    )

    observation = source.collect(network_profile_id=1)[0]

    assert observation.interface == "Ethernet"
    assert observation.classification == "likely_gateway"
    assert "default route" in observation.classification_reason


def test_windows_interface_source_explains_local_and_virtual_classification():
    source = WindowsInterfaceSource(
        interface_provider=lambda: [
            {
                "name": "Ethernet",
                "description": "Intel Ethernet",
                "mac": "02-00-00-00-00-10",
                "ips": ["192.0.2.10"]
            },
            {
                "name": "Virtual Adapter",
                "description": "Hyper-V Virtual Ethernet",
                "mac": "02-00-00-00-00-20",
                "ips": ["198.51.100.20"]
            }
        ],
        platform="nt"
    )

    observations = source.collect(network_profile_id=1)

    assert [item.classification for item in observations] == [
        "this_computer",
        "virtual_interface"
    ]
    assert all(item.classification_reason for item in observations)


def test_network_observation_normalizes_values():
    observation = NetworkObservation(
        ip_address="192.168.1.10",
        mac_address="aa-bb-cc-dd-ee-01",
        interface="Ethernet",
        hostname="host",
        source_type="windows_arp_cache",
        observed_at=__import__("datetime").datetime(
            2026, 1, 1
        ),
        network_profile_id=1,
        visibility="arp_cache",
        confidence=2.0
    ).normalized()

    assert observation.mac_address == "AA:BB:CC:DD:EE:01"
    assert observation.confidence == 1.0
    assert observation.observed_at.tzinfo is not None
