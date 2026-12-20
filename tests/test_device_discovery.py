
from app.monitoring.device_discovery import parse_arp_output


def test_normal_device():
    sample = """
Interface: 192.168.1.5 --- 0x10
  192.168.1.1    aa-bb-cc-dd-ee-ff    dynamic
"""
    devices = parse_arp_output(sample)

    assert len(devices) == 1
    assert devices[0]["ip_address"] == "192.168.1.1"


def test_multicast_excluded():
    sample = """
Interface: 172.25.144.1 --- 0x10
  239.255.255.250    01-00-5e-7f-ff-fa    static
"""
    devices = parse_arp_output(sample)

    assert len(devices) == 0


def test_empty_table():
    devices = parse_arp_output("No ARP entries found.")

    assert devices == []


def test_broadcast_mac_excluded():
    sample = """
Interface: 192.168.1.5 --- 0x10
  192.168.1.255    ff-ff-ff-ff-ff-ff    static
"""
    devices = parse_arp_output(sample)

    assert devices == []
