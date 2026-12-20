from threading import Event, Thread
from time import monotonic

import pytest
from scapy.layers.l2 import ARP

from app import create_app
from app.database.models import ARPMonitoringEvent
from app.extensions import db
from app.monitoring.monitoring_manager import (
    MonitoringAlreadyActiveError,
    MonitoringManager
)
from app.services.trusted_device_service import add_trusted_device


class FakeEmitter:
    def __init__(self):
        self.events = []

    def emit(self, event_name, payload):
        self.events.append((event_name, payload))


class FakeSniffer:
    def __init__(self, **options):
        self.options = options
        self.running = False
        self.stop_requested = Event()

    def start(self):
        self.running = True

    def stop(self, join=True):
        self.running = False
        self.stop_requested.set()

    def join(self, *args, **kwargs):
        return None

    def observe(self, packet):
        if self.options["lfilter"](packet):
            self.options["prn"](packet)


class FailingSniffer(FakeSniffer):
    def start(self):
        self.running = False

    def join(self, *args, **kwargs):
        raise PermissionError("synthetic capture permission failure")


class DelayedStartSniffer(FakeSniffer):
    def __init__(self, **options):
        super().__init__(**options)
        self.start_entered = Event()
        self.allow_start = Event()

    def start(self):
        self.start_entered.set()
        self.allow_start.wait(1)
        self.running = True


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


def make_manager(app, sniffer_factory=FakeSniffer, emitter=None):
    return MonitoringManager(
        app,
        emitter or FakeEmitter(),
        sniffer_factory=sniffer_factory,
        interface_provider=lambda: ["test0"],
        stop_timeout=1
    )


def wait_for(predicate, timeout=2):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if predicate():
            return True
        Event().wait(0.01)
    return predicate()


def synthetic_arp_packet(ip_address, mac_address):
    return ARP(
        op=2,
        psrc=ip_address,
        hwsrc=mac_address,
        pdst="192.168.1.1",
        hwdst="ff:ff:ff:ff:ff:ff"
    )


def test_manager_prevents_duplicate_workers_and_stops_cleanly(tmp_path):
    app = create_test_app(tmp_path)
    manager = make_manager(app)

    started = manager.start("test0")
    assert wait_for(lambda: manager.get_status()["state"] == "running")
    assert started["state"] == "starting"
    assert manager.get_status()["worker_alive"] is True
    with pytest.raises(MonitoringAlreadyActiveError):
        manager.start("test0")

    stopped = manager.stop()

    assert stopped["state"] == "stopped"
    assert stopped["worker_alive"] is False


def test_stop_during_sniffer_start_waits_for_capture_to_open(tmp_path):
    app = create_test_app(tmp_path)
    sniffers = []

    def delayed_sniffer_factory(**options):
        sniffer = DelayedStartSniffer(**options)
        sniffers.append(sniffer)
        return sniffer

    manager = make_manager(app, sniffer_factory=delayed_sniffer_factory)
    manager.start("test0")
    assert wait_for(lambda: bool(sniffers))
    assert sniffers[0].start_entered.wait(1)

    stop_result = []
    stop_thread = Thread(target=lambda: stop_result.append(manager.stop()))
    stop_thread.start()
    assert manager._stop_event.wait(1)
    sniffers[0].allow_start.set()
    stop_thread.join(2)

    assert not stop_thread.is_alive()
    assert stop_result[0]["state"] == "stopped"
    assert sniffers[0].stop_requested.is_set()


def test_manager_persists_synthetic_packet_and_emits_alert(tmp_path):
    app = create_test_app(tmp_path)
    emitter = FakeEmitter()
    manager = make_manager(app, emitter=emitter)
    with app.app_context():
        add_trusted_device(
            "192.168.1.90",
            "aa:bb:cc:dd:ee:90",
            interface="test0"
        )

    manager.start("test0")
    assert wait_for(lambda: manager.get_status()["state"] == "running")
    manager._sniffer.observe(
        synthetic_arp_packet("192.168.1.90", "aa:bb:cc:dd:ee:99")
    )
    assert wait_for(lambda: manager.get_status()["processed_packets"] == 1)

    event_names = [name for name, _payload in emitter.events]
    alert_payload = next(
        payload for name, payload in emitter.events
        if name == "monitoring_alert"
    )
    with app.app_context():
        event = db.session.execute(
            db.select(ARPMonitoringEvent)
        ).scalar_one()
        assert event.mac_address == "AA:BB:CC:DD:EE:99"
    assert "monitoring_update" in event_names
    assert "monitoring_alert" in event_names
    assert alert_payload["trusted_mac_address"] == "AA:BB:CC:DD:EE:90"
    assert alert_payload["observed_mac_address"] == "AA:BB:CC:DD:EE:99"

    manager.stop()


def test_manager_reports_capture_failure_and_cleans_up(tmp_path):
    app = create_test_app(tmp_path)
    manager = make_manager(app, sniffer_factory=FailingSniffer)

    manager.start("test0")
    assert wait_for(lambda: manager.get_status()["state"] == "failed")
    status = manager.get_status()

    assert "PermissionError" in status["last_error"]
    assert wait_for(lambda: not manager.get_status()["worker_alive"])


def test_monitoring_control_routes_use_fake_capture(tmp_path):
    app = create_test_app(tmp_path)
    manager = make_manager(app)
    app.extensions["monitoring_manager"] = manager
    client = app.test_client()

    assert client.get("/api/monitoring/interfaces").get_json() == {
        "interfaces": [{
            "id": "test0",
            "name": "test0",
            "label": "test0",
            "addresses": []
        }]
    }
    assert client.get("/api/monitoring/status").get_json()["state"] == "stopped"

    started = client.post(
        "/api/monitoring/start",
        json={"interface": "test0"}
    )
    assert started.status_code == 202
    assert wait_for(lambda: manager.get_status()["state"] == "running")
    assert client.post(
        "/api/monitoring/start",
        json={"interface": "test0"}
    ).status_code == 409
    assert client.post("/api/monitoring/stop").status_code == 200
    assert client.get("/api/monitoring/status").get_json()["state"] == "stopped"


def test_monitoring_controls_reject_non_loopback_requests(tmp_path):
    app = create_test_app(tmp_path)
    manager = make_manager(app)
    app.extensions["monitoring_manager"] = manager
    client = app.test_client()
    client.environ_base["REMOTE_ADDR"] = "192.0.2.10"

    response = client.post(
        "/api/monitoring/start",
        json={"interface": "test0"}
    )

    assert response.status_code == 403
    assert manager.get_status()["state"] == "stopped"