import queue
import threading
import time
import logging
import sys
import platform

from scapy.all import sniff, conf, get_if_list

logger = logging.getLogger(__name__)

# Module-level counters for health reporting
_packets_captured = 0
_packets_dropped_queue = 0
_sniffer_errors = 0
_sniffer_started = False
_sniffer_thread_running = False
_last_sniff_check_time = 0.0
_capture_mode = "live"  # "live" or "simulation"


def _is_windows():
    return platform.system() == "Windows"


def _reset_counters():
    global _packets_captured, _packets_dropped_queue, _sniffer_errors
    global _sniffer_started, _sniffer_thread_running, _capture_mode
    _packets_captured = 0
    _packets_dropped_queue = 0
    _sniffer_errors = 0
    _sniffer_started = False
    _sniffer_thread_running = False
    _capture_mode = "live"


def get_health_status():
    """Return a dict for health reporting."""
    return {
        "sniffer_started": _sniffer_started,
        "sniffer_thread_running": _sniffer_thread_running,
        "packets_captured": _packets_captured,
        "packets_dropped_queue": _packets_dropped_queue,
        "sniffer_errors": _sniffer_errors,
        "capture_mode": _capture_mode,
        "platform": platform.system(),
        "is_windows": _is_windows(),
    }


class PacketSniffer:
    def __init__(self, interface=None, packet_filter="ip", queue_size=512):
        self.interface = interface
        self.packet_filter = packet_filter
        self.packet_queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._iface: str | None = None  # resolved interface
        self._packets_since_check = 0  # packets captured since last health check

    def _log_iface_candidates(self, candidates):
        """Log all available interfaces with platform-appropriate details."""
        logger.info("=== Available network interfaces (%d) ===", len(candidates))
        for iface in candidates:
            logger.info("  Interface: %s", iface)
        logger.info("=== End interface list ===")

    def _resolve_interface(self):
        """
        Resolve the interface to use for packet capture.
        On Windows: prefer explicit interface names (Npcap format).
        On Linux: use standard interface names.
        """
        if self.interface:
            logger.info("Using explicitly configured interface: %s", self.interface)
            return self.interface

        # Try scapy's default iface first
        default = getattr(conf, "iface", None)
        if default:
            logger.info("Auto-selected interface from scapy conf.iface: %s", default)
            return str(default)

        # Get all available interfaces
        all_ifaces = get_if_list()

        if not all_ifaces:
            logger.error("No network interfaces found by Scapy!")
            _sniffer_errors += 1
            return None

        self._log_iface_candidates(all_ifaces)

        if _is_windows():
            # On Windows, Npcap interfaces look like: "\Device\NPF_{GUID}"
            # Filter out non-Npcap interfaces (loopback etc.)
            candidates = [
                iface for iface in all_ifaces
                if "NPF" in iface or "eth" in iface.lower() or "wi" in iface.lower() or "lan" in iface.lower()
            ]
        else:
            # Linux/macOS: exclude virtual and loopback
            candidates = [
                iface for iface in all_ifaces
                if iface != "lo"
                and not iface.startswith("docker")
                and not iface.startswith("br-")
                and not iface.startswith("veth")
                and not iface.startswith("wl")
                and not iface.startswith("ap")
            ]

        # If no candidates after filtering, use all non-loopback
        if not candidates:
            candidates = [iface for iface in all_ifaces if iface != "lo"]
            logger.warning(
                "No preferred interfaces found after filtering. "
                "Falling back to all non-loopback interfaces: %s",
                candidates,
            )

        # Prefer interfaces with common names
        for candidate in candidates:
            lower = candidate.lower()
            if any(prefix in lower for prefix in ["eth", "ens", "enp", "ethernet", "realtek", "npf"]):
                logger.info("Auto-selected preferred interface: %s", candidate)
                return candidate

        iface = candidates[0]
        logger.info("Auto-selected interface: %s", iface)
        return iface

    def _validate_interface(self, iface):
        """
        Validate that the interface can be used for capture.
        Returns (is_valid, reason).
        """
        all_ifaces = get_if_list()

        if iface is None:
            # Check if "any" or None is even viable (it's not reliably on Windows)
            if _is_windows():
                return False, (
                    "iface=None (all interfaces) is not reliable on Windows with Scapy/Npcap. "
                    "Set SNIFF_INTERFACE to a specific interface name (e.g., '\\Device\\NPF_{...}')"
                )
            return True, "None (all interfaces) - valid on non-Windows platforms"

        if iface not in all_ifaces:
            logger.warning(
                "Interface '%s' not found in Scapy's interface list. "
                "Known interfaces: %s",
                iface,
                all_ifaces,
            )
            # Don't fail — let Scapy handle it; it will error if truly invalid
            return True, f"Interface '{iface}' not in list, but attempting anyway"

        # Check for Npcap on Windows
        if _is_windows():
            if "NPF" not in iface and "eth" not in iface.lower():
                logger.warning(
                    "Interface '%s' may not be a Npcap interface. "
                    "Ensure Npcap is installed from https://npcap.com/",
                    iface,
                )
            else:
                logger.info("Windows Npcap interface confirmed: %s", iface)

        return True, "Valid"

    def _packet_handler(self, pkt):
        """Called by Scapy for each captured packet."""
        global _packets_captured, _packets_dropped_queue, _last_sniff_check_time

        _packets_captured += 1
        self._packets_since_check += 1
        _last_sniff_check_time = time.time()

        try:
            self.packet_queue.put_nowait(pkt)
        except queue.Full:
            _packets_dropped_queue += 1
            logger.warning(
                "Packet dropped (queue full). "
                "Captured: %d  Dropped: %d  Queue size: %d",
                _packets_captured,
                _packets_dropped_queue,
                self.packet_queue.maxsize,
            )

        # Log first few packets as confirmation
        if _packets_captured <= 5:
            logger.info(
                "[DEBUG] Packet #%d captured -> queued. "
                "Queue size: %d/%d",
                _packets_captured,
                self.packet_queue.qsize(),
                self.packet_queue.maxsize,
            )

    def _sniff_loop(self, iface):
        global _sniffer_thread_running, _sniffer_errors, _sniffer_started, _capture_mode

        _sniffer_thread_running = True
        iface_desc = iface if iface else "all interfaces"

        # Validate interface before attempting sniff
        is_valid, reason = self._validate_interface(iface)
        logger.info("Interface validation for '%s': %s", iface_desc, reason)
        if not is_valid:
            logger.error("Invalid interface '%s' — cannot start capture. Fix: %s", iface_desc, reason)
            _sniffer_errors += 1
            _capture_mode = "failed"
            _sniffer_thread_running = False
            return

        attempts = 0
        max_attempts = 3

        while attempts < max_attempts and not self._stop_event.is_set():
            attempts += 1
            _sniffer_started = True
            logger.info(
                "Starting sniff on %s  filter: '%s'  (attempt %d/%d)",
                iface_desc, self.packet_filter, attempts, max_attempts
            )

            try:
                sniff(
                    iface=iface,
                    filter=self.packet_filter,
                    prn=self._packet_handler,
                    store=False,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
                # sniff() returned — check if it was a normal stop
                if self._stop_event.is_set():
                    logger.info("Sniff stopped by stop event")
                else:
                    logger.warning(
                        "Sniff returned unexpectedly on %s (no stop event set). "
                        "This may indicate the interface closed or Npcap issue. "
                        "Attempting reconnect (attempt %d/%d)",
                        iface_desc, attempts, max_attempts,
                    )
                    _sniffer_errors += 1
                    if attempts < max_attempts:
                        time.sleep(1)
                        continue

            except PermissionError as exc:
                logger.error(
                    "Permission denied on %s — raw socket requires administrator/root. "
                    "Error: %s  (attempt %d/%d)",
                    iface_desc, exc, attempts, max_attempts
                )
                _sniffer_errors += 1
                if attempts < max_attempts:
                    time.sleep(1)
            except OSError as exc:
                logger.error(
                    "OS error during sniff on %s: %s  (attempt %d/%d). "
                    "Ensure Npcap is installed on Windows: https://npcap.com/",
                    iface_desc, exc, attempts, max_attempts
                )
                _sniffer_errors += 1
                if _is_windows() and "npcap" in str(exc).lower():
                    logger.error(
                        "NPcap-related error detected. "
                        "Ensure Npcap is installed with 'WinPcap API-compatible Mode' enabled."
                    )
                if attempts < max_attempts:
                    time.sleep(1)
            except Exception as exc:
                logger.error(
                    "Unexpected sniff error on %s: %s  (attempt %d/%d)",
                    iface_desc, exc, attempts, max_attempts,
                    exc_info=True,
                )
                _sniffer_errors += 1
                break

        if attempts >= max_attempts and not self._stop_event.is_set():
            logger.error(
                "Sniffer failed after %d attempts. "
                "Ensure: (1) Npcap installed on Windows, "
                "(2) running as administrator/root, "
                "(3) correct interface selected.",
                max_attempts
            )
            _sniffer_errors += 1
            _capture_mode = "failed"

        _sniffer_thread_running = False
        logger.info("Sniff loop exited. Total captured: %d  Dropped: %d", _packets_captured, _packets_dropped_queue)

    def start(self):
        global _capture_mode
        if self._thread and self._thread.is_alive():
            logger.warning("Sniffer thread already running — ignoring duplicate start()")
            return
        self._stop_event.clear()
        self._iface = self._resolve_interface()
        _capture_mode = "live"

        # Log Windows-specific pre-flight check
        if _is_windows():
            logger.info("=== Windows detected: running Npcap pre-flight check ===")
            try:
                from scapy.arch import get_if_list as scapy_get_if
                ifs = scapy_get_if()
                npcap_ifaces = [i for i in ifs if "NPF" in i]
                if not npcap_ifaces:
                    logger.warning(
                        "No Npcap interfaces found! "
                        "Install Npcap from https://npcap.com/#download with "
                        "'WinPcap API-compatible Mode' enabled."
                    )
                else:
                    logger.info("Npcap interfaces found: %s", npcap_ifaces)
            except Exception as exc:
                logger.warning("Could not enumerate Npcap interfaces: %s", exc)
            logger.info("=== End Npcap pre-flight check ===")

        self._thread = threading.Thread(
            target=self._sniff_loop,
            args=(self._iface,),
            daemon=True,
            name="PacketSnifferThread",
        )
        self._thread.start()
        logger.info("Sniffer thread started on interface: %s", self._iface or "None (all)")

    def stop(self):
        logger.info("Stopping sniffer...")
        self._stop_event.set()

    def get_packet(self, timeout=0.05):
        """Get a packet from the queue, returns None if empty/timeout."""
        try:
            return self.packet_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    @property
    def is_running(self):
        return self._thread is not None and self._thread.is_alive()

    @property
    def resolved_interface(self):
        return self._iface

    def get_health_status(self):
        """Return a dict for health reporting (delegates to module-level function)."""
        return get_health_status()

    @property
    def packets_since_check(self):
        """Packets captured since last call to this property (for health checks)."""
        count = self._packets_since_check
        self._packets_since_check = 0
        return count
