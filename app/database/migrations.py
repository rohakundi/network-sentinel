from sqlalchemy import inspect

from app.extensions import db


def _columns_for(inspector, table_name):
    if table_name not in inspector.get_table_names():
        return set()
    return {column["name"] for column in inspector.get_columns(table_name)}


def upgrade_phase6_schema():
    """Add Phase 6 explanation fields without rebuilding existing tables."""
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    if not {"arp_monitoring_events", "arp_alerts"}.issubset(tables):
        return

    event_columns = _columns_for(inspector, "arp_monitoring_events")
    alert_columns = _columns_for(inspector, "arp_alerts")

    with db.engine.begin() as connection:
        if "classification" not in event_columns:
            connection.exec_driver_sql(
                "ALTER TABLE arp_monitoring_events "
                "ADD COLUMN classification VARCHAR(32) "
                "NOT NULL DEFAULT 'normal_observation'"
            )
            connection.exec_driver_sql(
                "UPDATE arp_monitoring_events "
                "SET classification = CASE "
                "WHEN event_type = 'mapping_change' THEN 'mapping_change' "
                "ELSE 'normal_observation' END"
            )
            connection.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS "
                "ix_arp_monitoring_events_classification "
                "ON arp_monitoring_events (classification)"
            )
        if "reason" not in event_columns:
            connection.exec_driver_sql(
                "ALTER TABLE arp_monitoring_events "
                "ADD COLUMN reason TEXT NOT NULL DEFAULT ''"
            )
            connection.exec_driver_sql(
                "UPDATE arp_monitoring_events "
                "SET reason = 'Historical event; no explanation was stored "
                "when it was recorded.' WHERE reason = ''"
            )
        if "reason" not in alert_columns:
            connection.exec_driver_sql(
                "ALTER TABLE arp_alerts "
                "ADD COLUMN reason TEXT NOT NULL DEFAULT ''"
            )
            connection.exec_driver_sql(
                "UPDATE arp_alerts SET reason = "
                "'Historical alert; expected ' || trusted_mac_address || "
                "' and observed ' || observed_mac_address || "
                "'. Original explanation was not stored.' WHERE reason = ''"
            )
        if "expected_mac_address" not in alert_columns:
            connection.exec_driver_sql(
                "ALTER TABLE arp_alerts "
                "ADD COLUMN expected_mac_address VARCHAR(17)"
            )
        if "previous_mac_address" not in alert_columns:
            connection.exec_driver_sql(
                "ALTER TABLE arp_alerts "
                "ADD COLUMN previous_mac_address VARCHAR(17)"
            )
            connection.exec_driver_sql(
                "UPDATE arp_alerts SET previous_mac_address = "
                "(SELECT previous_mac_address FROM arp_monitoring_events "
                "WHERE arp_monitoring_events.id = arp_alerts.event_id) "
                "WHERE previous_mac_address IS NULL"
            )
        if "expected_mac_address" not in alert_columns:
            connection.exec_driver_sql(
                "UPDATE arp_alerts SET expected_mac_address = "
                "NULLIF(trusted_mac_address, '') "
                "WHERE expected_mac_address IS NULL"
            )


def upgrade_demo_schema():
    """Add is_demo isolation flags without modifying existing records."""
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    target_tables = (
        "arp_mappings",
        "arp_monitoring_events",
        "trusted_devices",
        "arp_alerts"
    )
    with db.engine.begin() as connection:
        for table_name in target_tables:
            if table_name not in tables:
                continue
            columns = _columns_for(inspector, table_name)
            if "is_demo" not in columns:
                connection.exec_driver_sql(
                    f"ALTER TABLE {table_name} "
                    "ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT 0"
                )
                connection.exec_driver_sql(
                    f"CREATE INDEX IF NOT EXISTS ix_{table_name}_is_demo "
                    f"ON {table_name} (is_demo)"
                )


def upgrade_phase1_discovery_schema():
    """Ensure discovery metadata columns exist on arp_mappings additively."""
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    if "arp_mappings" not in tables:
        return

    mapping_columns = _columns_for(inspector, "arp_mappings")
    additions = (
        ("hostname", "VARCHAR(255)"),
        ("source_type", "VARCHAR(50) NOT NULL DEFAULT 'passive_capture'"),
        ("source_name", "VARCHAR(255) NOT NULL DEFAULT 'Passive network capture'"),
        ("network_profile_id", "INTEGER"),
        ("visibility", "VARCHAR(100) NOT NULL DEFAULT 'observed_passively'"),
        ("confidence", "FLOAT NOT NULL DEFAULT 0.5"),
        ("last_discovery_at", "DATETIME")
    )
    with db.engine.begin() as connection:
        for column_name, column_def in additions:
            if column_name not in mapping_columns:
                connection.exec_driver_sql(
                    f"ALTER TABLE arp_mappings ADD COLUMN {column_name} {column_def}"
                )


def upgrade_phase2_identity_schema():
    """Add Phase 2 identity & scope columns without rebuilding existing rows."""
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())

    with db.engine.begin() as connection:
        if "network_profiles" in tables:
            profile_columns = _columns_for(inspector, "network_profiles")
            if "network_scope" not in profile_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE network_profiles "
                    "ADD COLUMN network_scope VARCHAR(45)"
                )

        if "source_observations" in tables:
            obs_columns = _columns_for(inspector, "source_observations")
            if "network_device_id" not in obs_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE source_observations "
                    "ADD COLUMN network_device_id INTEGER"
                )
            if "first_seen" not in obs_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE source_observations "
                    "ADD COLUMN first_seen DATETIME"
                )
                connection.exec_driver_sql(
                    "UPDATE source_observations "
                    "SET first_seen = observed_at WHERE first_seen IS NULL"
                )
            if "last_seen" not in obs_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE source_observations "
                    "ADD COLUMN last_seen DATETIME"
                )
                connection.exec_driver_sql(
                    "UPDATE source_observations "
                    "SET last_seen = observed_at WHERE last_seen IS NULL"
                )
            if "observation_count" not in obs_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE source_observations "
                    "ADD COLUMN observation_count INTEGER NOT NULL DEFAULT 1"
                )
            if "is_demo" not in obs_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE source_observations "
                    "ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT 0"
                )

        if "discovered_devices" in tables:
            dd_columns = _columns_for(inspector, "discovered_devices")
            if "is_demo" not in dd_columns:
                connection.exec_driver_sql(
                    "ALTER TABLE discovered_devices "
                    "ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT 0"
                )
