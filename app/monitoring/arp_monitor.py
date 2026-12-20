from app.database.models import ARPMapping, ARPMonitoringEvent
from app.detection.arp_mapping_detector import process_arp_observation
from app.extensions import db


def initialize_monitoring_storage(app):
    """Create missing monitoring tables in the app's configured database."""
    with app.app_context():
        db.create_all()


def handle_arp_packet(packet, app, interface=None):
    """Record the sender mapping from a Scapy ARP packet without responding."""
    from scapy.layers.l2 import ARP

    if not packet.haslayer(ARP):
        return None

    arp_packet = packet[ARP]
    with app.app_context():
        try:
            return process_arp_observation(
                arp_packet.psrc,
                arp_packet.hwsrc,
                interface=interface
            )
        except ValueError:
            return None


def start_passive_arp_monitoring(app, interface=None):
    """Passively capture ARP frames and persist valid sender observations."""
    from scapy.layers.l2 import ARP
    from scapy.sendrecv import sniff

    initialize_monitoring_storage(app)

    return sniff(
        iface=interface,
        prn=lambda packet: handle_arp_packet(packet, app, interface),
        store=False,
        lfilter=lambda packet: packet.haslayer(ARP)
    )