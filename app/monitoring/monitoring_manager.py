import atexit
import ipaddress
import logging
from datetime import datetime, timezone
from queue import Empty, Full, Queue
from threading import Event, Lock, Thread, current_thread

from app.detection.arp_mapping_detector import process_arp_observation


logger = logging.getLogger(__name__)
_STOP_WRITER = object()


class MonitoringError(Exception):
    pass


class MonitoringAlreadyActiveError(MonitoringError):
    pass


class MonitoringInterfaceError(MonitoringError):
    pass


class MonitoringStopTimeout(MonitoringError):
    pass


class MonitoringManager:
    ACTIVE_STATES = {"starting", "running", "stopping"}

    def __init__(
        self,
        app,
        socketio,
        sniffer_factory=None,
        interface_provider=None,
        queue_size=1024,
        stop_timeout=5
    ):
        self._app = app
        self._socketio = socketio
        self._sniffer_factory = sniffer_factory or self._create_sniffer
        self._interface_provider = interface_provider or self._get_interfaces
        self._queue_size = max(1, int(queue_size))
        self._stop_timeout = max(0.1, float(stop_timeout))
        self._lock = Lock()
        self._state = "stopped"
        self._interface = None
        self._interface_name = None
        self._started_at = None
        self._last_observed_at = None
        self._last_error = None
        self._processed_packets = 0
        self._dropped_packets = 0
        self._stop_event = Event()
        self._packet_queue = Queue(maxsize=self._queue_size)
        self._sniffer = None
        self._capture_thread = None
        self._persistence_thread = None
        self._sniffer_stop_requested = False
        self._shutdown_registered = False

    @staticmethod
    def _create_sniffer(**options):
        from scapy.sendrecv import AsyncSniffer

        return AsyncSniffer(**options)

    @staticmethod
    def _get_interfaces():
        try:
            from scapy.arch.windows import get_windows_if_list

            adapters = get_windows_if_list()
            if adapters:
                interfaces = []
                for adapter in adapters:
                    if not adapter.get("guid") or not adapter.get("name"):
                        continue
                    addresses = []
                    for address in adapter.get("ips", []):
                        try:
                            parsed_address = ipaddress.ip_address(
                                str(address).split("%", 1)[0]
                            )
                        except ValueError:
                            continue
                        if (
                            isinstance(parsed_address, ipaddress.IPv4Address)
                            and not parsed_address.is_unspecified
                            and not parsed_address.is_loopback
                            and not parsed_address.is_link_local
                            and not parsed_address.is_multicast
                        ):
                            addresses.append(str(parsed_address))
                    if not addresses:
                        continue
                    interfaces.append({
                        "id": f"\\Device\\NPF_{adapter['guid']}",
                        "name": adapter["name"],
                        "description": adapter.get("description", ""),
                        "addresses": addresses
                    })
                return interfaces
        except ImportError:
            pass

        from scapy.interfaces import get_if_list

        return get_if_list()

    @staticmethod
    def _is_arp_packet(packet):
        from scapy.layers.l2 import ARP

        return packet.haslayer(ARP)

    def list_interfaces(self):
        try:
            interfaces = self._interface_provider()
        except Exception as error:
            logger.exception("Could not enumerate capture interfaces")
            raise MonitoringInterfaceError(
                "Could not enumerate capture interfaces"
            ) from error
        normalized = []
        seen_ids = set()
        for interface in interfaces:
            if isinstance(interface, dict):
                interface_id = str(interface.get("id", "")).strip()
                name = str(interface.get("name", "")).strip()
                description = str(interface.get("description", "")).strip()
                addresses = interface.get("addresses") or []
                if not interface_id or not name:
                    continue
                label = name
                if addresses:
                    label = f"{name} ({', '.join(map(str, addresses[:3]))})"
                elif description:
                    label = f"{name} ({description})"
                option = {
                    "id": interface_id,
                    "name": name,
                    "label": label,
                    "addresses": [str(address) for address in addresses]
                }
            else:
                interface_id = str(interface).strip()
                if not interface_id:
                    continue
                option = {
                    "id": interface_id,
                    "name": interface_id,
                    "label": interface_id,
                    "addresses": []
                }
            if interface_id not in seen_ids:
                seen_ids.add(interface_id)
                normalized.append(option)
        return sorted(normalized, key=lambda option: option["label"].casefold())

    def get_status(self):
        with self._lock:
            return {
                "state": self._state,
                "running": self._state == "running",
                "interface": self._interface_name,
                "interface_id": self._interface,
                "started_at": self._isoformat(self._started_at),
                "last_observed_at": self._isoformat(self._last_observed_at),
                "processed_packets": self._processed_packets,
                "dropped_packets": self._dropped_packets,
                "last_error": self._last_error,
                "worker_alive": bool(
                    self._capture_thread
                    and self._capture_thread.is_alive()
                )
            }

    @staticmethod
    def _isoformat(value):
        return value.isoformat() if value is not None else None

    def start(self, interface):
        if not isinstance(interface, str) or not interface.strip():
            raise MonitoringInterfaceError("Choose a capture interface")
        interface = interface.strip()
        selected_interface = next(
            (
                item for item in self.list_interfaces()
                if item["id"] == interface
            ),
            None
        )
        if selected_interface is None:
            raise MonitoringInterfaceError("The selected interface is unavailable")

        with self._lock:
            if (
                self._state in self.ACTIVE_STATES
                or (self._capture_thread and self._capture_thread.is_alive())
            ):
                raise MonitoringAlreadyActiveError(
                    "A monitoring worker is already active"
                )

            self._state = "starting"
            self._interface = interface
            self._interface_name = selected_interface["name"]
            self._started_at = datetime.now(timezone.utc)
            self._last_observed_at = None
            self._last_error = None
            self._processed_packets = 0
            self._dropped_packets = 0
            self._stop_event = Event()
            self._packet_queue = Queue(maxsize=self._queue_size)
            self._sniffer = None
            self._sniffer_stop_requested = False
            self._persistence_thread = Thread(
                target=self._persist_observations,
                name="arp-persistence-worker",
                daemon=True
            )
            self._capture_thread = Thread(
                target=self._capture_observations,
                name="arp-capture-supervisor",
                daemon=True
            )
            if not self._shutdown_registered:
                atexit.register(self.stop)
                self._shutdown_registered = True
            self._capture_thread.start()

        self._emit_status()
        return self.get_status()

    def stop(self):
        with self._lock:
            capture_thread = self._capture_thread
            sniffer = self._sniffer
            already_stopped = self._state == "stopped"
            if not already_stopped and self._state != "failed":
                self._state = "stopping"
            self._stop_event.set()

        if already_stopped:
            return self.get_status()

        self._emit_status()
        if sniffer is not None:
            self._request_sniffer_stop(sniffer)

        if capture_thread and capture_thread is not current_thread():
            capture_thread.join(self._stop_timeout)
            if capture_thread.is_alive():
                raise MonitoringStopTimeout(
                    "Monitoring worker did not stop before the timeout"
                )
        return self.get_status()

    def _capture_observations(self):
        sniffer = None
        try:
            self._persistence_thread.start()
            sniffer = self._sniffer_factory(
                iface=self._interface,
                store=False,
                lfilter=self._is_arp_packet,
                prn=self._enqueue_packet
            )
            with self._lock:
                self._sniffer = sniffer

            sniffer.start()
            if self._stop_event.is_set():
                self._request_sniffer_stop(sniffer)
            else:
                with self._lock:
                    if self._state == "starting":
                        self._state = "running"
                self._emit_status()

            while not self._stop_event.wait(0.1):
                if not sniffer.running:
                    sniffer.join()
                    raise MonitoringError(
                        "Packet capture stopped unexpectedly"
                    )

            if sniffer.running:
                self._request_sniffer_stop(sniffer)
            sniffer.join()
        except Exception as error:
            logger.exception("ARP capture worker failed")
            self._mark_failed(error)
            if sniffer is not None:
                self._request_sniffer_stop(sniffer)
                try:
                    sniffer.join()
                except Exception:
                    logger.exception("Error while joining failed ARP sniffer")
        finally:
            self._finish_persistence()
            with self._lock:
                self._sniffer = None
                if self._state != "failed":
                    self._state = "stopped"
            self._emit_status()

    def _enqueue_packet(self, packet):
        if not self._is_arp_packet(packet):
            return
        arp_packet = packet["ARP"]
        packet_interface = (
            self._interface_name
            or str(getattr(packet, "sniffed_on", "") or "")
        )
        observation = (
            arp_packet.psrc,
            arp_packet.hwsrc,
            packet_interface
        )
        try:
            self._packet_queue.put_nowait(observation)
        except Full:
            with self._lock:
                self._dropped_packets += 1
            logger.warning("ARP observation queue is full; packet dropped")

    def _persist_observations(self):
        with self._app.app_context():
            while True:
                try:
                    observation = self._packet_queue.get(timeout=0.1)
                except Empty:
                    if self._stop_event.is_set():
                        return
                    continue

                try:
                    if observation is _STOP_WRITER:
                        return
                    try:
                        result = process_arp_observation(*observation)
                    except ValueError:
                        logger.debug("Ignored invalid ARP sender mapping")
                        continue
                    except Exception as error:
                        logger.exception("Could not persist ARP observation")
                        self._mark_failed(error)
                        return

                    with self._lock:
                        self._processed_packets += 1
                        self._last_observed_at = result.observed_at
                    self._emit_observation(result)
                finally:
                    self._packet_queue.task_done()

    def _finish_persistence(self):
        worker = self._persistence_thread
        if worker is None:
            return

        if worker.is_alive():
            try:
                self._packet_queue.put(_STOP_WRITER, timeout=self._stop_timeout)
            except Full:
                self._mark_failed(
                    MonitoringStopTimeout(
                        "Could not flush the ARP persistence queue"
                    )
                )
                self._discard_pending_observations()
                self._packet_queue.put_nowait(_STOP_WRITER)
            worker.join(self._stop_timeout)
            if worker.is_alive():
                self._mark_failed(
                    MonitoringStopTimeout(
                        "Persistence worker did not stop before the timeout"
                    )
                )
        else:
            self._discard_pending_observations()

    def _discard_pending_observations(self):
        discarded = 0
        while True:
            try:
                self._packet_queue.get_nowait()
            except Empty:
                break
            else:
                self._packet_queue.task_done()
                discarded += 1
        if discarded:
            with self._lock:
                self._dropped_packets += discarded

    def _request_sniffer_stop(self, sniffer):
        if not getattr(sniffer, "running", False):
            return

        with self._lock:
            if self._sniffer_stop_requested:
                return
            self._sniffer_stop_requested = True

        try:
            sniffer.stop(join=False)
        except Exception as error:
            if getattr(sniffer, "running", False):
                self._mark_failed(error)

    def _mark_failed(self, error):
        with self._lock:
            self._state = "failed"
            self._last_error = f"{type(error).__name__}: {error}"[:500]
            self._stop_event.set()
        self._emit_status()

    def _emit_observation(self, result):
        payload = {
            "id": result.event_id,
            "event_type": result.event_type,
            "classification": result.classification,
            "reason": result.reason,
            "ip_address": result.ip_address,
            "interface": result.interface,
            "mac_address": result.mac_address,
            "previous_mac_address": result.previous_mac_address,
            "observed_at": result.observed_at.isoformat(),
            "alert_created": result.alert_created,
            "alert_severity": result.alert_severity,
            "alert_reason": result.alert_reason,
            "alert_id": result.alert_id,
            "trusted_mac_address": result.trusted_mac_address,
            "observed_mac_address": result.mac_address,
            "is_demo": bool(getattr(result, "is_demo", False))
        }
        self._emit("monitoring_update", {
            "status": self.get_status(),
            "event": payload
        })
        if result.alert_created:
            self._emit("monitoring_alert", payload)

    def _emit_status(self):
        self._emit("monitoring_status", self.get_status())

    def _emit(self, event_name, payload):
        try:
            self._socketio.emit(event_name, payload)
        except Exception:
            logger.exception("Could not publish monitoring update")