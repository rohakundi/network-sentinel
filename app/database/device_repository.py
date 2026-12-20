
import sqlite3
from pathlib import Path


DATABASE_PATH = Path(__file__).resolve().parents[2] / "data" / "network.db"


def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                mac_address TEXT NOT NULL,
                entry_type TEXT,
                interface_ip TEXT,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(ip_address, mac_address, interface_ip)
            )
        """)


def save_devices(devices):
    initialize_database()

    with get_connection() as connection:
        for device in devices:
            connection.execute("""
                INSERT INTO devices (
                    ip_address,
                    mac_address,
                    entry_type,
                    interface_ip
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip_address, mac_address, interface_ip)
                DO UPDATE SET
                    entry_type = excluded.entry_type,
                    last_seen = CURRENT_TIMESTAMP
            """, (
                device["ip_address"],
                device["mac_address"],
                device["entry_type"],
                device["interface_ip"]
            ))


def get_all_devices():
    initialize_database()

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM devices
            ORDER BY last_seen DESC
        """).fetchall()

        return [dict(row) for row in rows]
