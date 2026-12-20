import csv
from datetime import datetime, timedelta, timezone
from io import StringIO
from urllib.parse import urlencode

from app import create_app
from app.monitoring.arp_monitor import handle_arp_packet
from app.services.trusted_device_service import add_trusted_device
from scapy.layers.l2 import ARP


def create_test_app(tmp_path):
    database_path = tmp_path / "dev_network.db"
    return create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}"
    })


def synthetic_arp_packet(ip_address, mac_address):
    return ARP(
        op=2,
        psrc=ip_address,
        hwsrc=mac_address,
        pdst="192.168.1.1",
        hwdst="ff:ff:ff:ff:ff:ff"
    )


def seed_report_data(app):
    with app.app_context():
        add_trusted_device(
            "192.168.1.120",
            "aa:bb:cc:dd:ee:20",
            interface="test0",
            label="synthetic-trusted"
        )
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.120", "aa:bb:cc:dd:ee:21"),
        app,
        interface="test0"
    )
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.120", "aa:bb:cc:dd:ee:22"),
        app,
        interface="test0"
    )
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.121", "aa:bb:cc:dd:ee:31"),
        app,
        interface="test0"
    )
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.121", "aa:bb:cc:dd:ee:32"),
        app,
        interface="test0"
    )


def test_alert_filters_match_severity_classification_and_time(tmp_path):
    app = create_test_app(tmp_path)
    seed_report_data(app)
    client = app.test_client()
    now = datetime.now(timezone.utc)
    query = urlencode({
        "severity": "HIGH",
        "event_type": "trusted_mismatch",
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(minutes=1)).isoformat()
    })

    response = client.get(f"/api/alerts?{query}")

    assert response.status_code == 200
    items = response.get_json()["items"]
    assert len(items) == 1
    assert items[0]["severity"] == "High"
    assert items[0]["event_type"] == "trusted_mismatch"
    assert items[0]["expected_mac_address"] == "AA:BB:CC:DD:EE:20"
    assert items[0]["previous_mac_address"] == "AA:BB:CC:DD:EE:21"


def test_alert_filter_rejects_unknown_severity_and_invalid_time(tmp_path):
    client = create_test_app(tmp_path).test_client()

    assert client.get("/api/alerts?severity=critical").status_code == 400
    assert client.get("/api/alerts?start=not-a-date").status_code == 400
    assert client.get("/api/alerts?start=2026-12-09&end=2026-12-08").status_code == 400


def test_report_contains_event_and_severity_totals_and_evidence(tmp_path):
    app = create_test_app(tmp_path)
    seed_report_data(app)
    client = app.test_client()
    now = datetime.now(timezone.utc)
    query = urlencode({
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(minutes=1)).isoformat()
    })

    response = client.get(f"/api/report?{query}")

    assert response.status_code == 200
    report = response.get_json()
    assert report["event_total"] == 4
    assert report["alert_total"] == 3
    assert report["severity_totals"] == {"High": 1, "Low": 1, "Medium": 1}
    assert report["event_totals"] == {
        "mapping_change": 1,
        "new_device": 1,
        "trusted_mismatch": 2
    }
    assert len(report["evidence"]) == 3
    assert report["time_range"]["start"].endswith("+00:00")


def test_csv_report_is_downloadable_and_escapes_formula_cells(tmp_path):
    app = create_test_app(tmp_path)
    formula_interface = '=HYPERLINK("https://example.invalid","click")'
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.130", "aa:bb:cc:dd:ee:40"),
        app,
        interface=formula_interface
    )
    handle_arp_packet(
        synthetic_arp_packet("192.168.1.130", "aa:bb:cc:dd:ee:41"),
        app,
        interface=formula_interface
    )
    client = app.test_client()
    now = datetime.now(timezone.utc)
    query = urlencode({
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(minutes=1)).isoformat()
    })

    response = client.get(f"/api/report.csv?{query}")

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "attachment; filename=arp-monitoring-report.csv" in response.headers[
        "Content-Disposition"
    ]
    rows = list(csv.reader(StringIO(response.get_data(as_text=True))))
    interface_index = rows[0].index("interface")
    assert rows[2][interface_index].startswith("'=HYPERLINK(")
    assert "password" not in response.get_data(as_text=True).lower()
