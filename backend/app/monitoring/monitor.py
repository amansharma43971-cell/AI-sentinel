"""REAL authorized network packet metadata monitoring using Scapy.

STRICT NO-DEMO POLICY:
- Zero simulated traffic or fallback data generation.
- Never stores packet payloads (header metadata only).
- Honestly reports status: active | inactive | error | permission_denied.
"""

from __future__ import annotations

import logging
import platform
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from app.core.config import settings
from app.core.ws_manager import ws_manager
from app.database.session import SessionLocal
from app.ml.pipeline import ml_pipeline
from app.models.models import MonitoringSession, NetworkEvent
from app.services.notification_service import create_notification
from app.services.persistence_service import persist_raw_flows, persist_scored_flows

logger = logging.getLogger(__name__)


_iface_cache_lock = threading.Lock()
_iface_cache: Optional[Dict[str, Any]] = None
_iface_cache_ts: float = 0.0
_IFACE_CACHE_TTL_S = 30.0


def discover_network_interfaces(force_refresh: bool = False) -> Dict[str, Any]:
    """Detect real OS network interfaces via Scapy or system interface listing (cached 30s)."""
    global _iface_cache, _iface_cache_ts
    now = time.monotonic()
    with _iface_cache_lock:
        if not force_refresh and _iface_cache is not None and (now - _iface_cache_ts) < _IFACE_CACHE_TTL_S:
            return dict(_iface_cache)

    scapy_available = False
    interfaces: List[str] = []

    try:
        from scapy.all import get_if_list  # type: ignore

        scapy_available = True
        interfaces = [str(i) for i in get_if_list() if i]
    except Exception as exc:
        logger.debug("Scapy get_if_list unavailable: %s", exc)

    if not interfaces:
        sys_name = platform.system().lower()
        if sys_name == "darwin":
            try:
                out = subprocess.check_output(["ifconfig", "-l"], text=True, timeout=3).strip()
                interfaces = [i for i in out.split() if i]
            except Exception:
                pass
        elif sys_name == "linux":
            net_dir = Path("/sys/class/net")
            if net_dir.exists():
                interfaces = sorted([p.name for p in net_dir.iterdir() if p.is_dir()])

    # Prioritize common active physical interfaces first
    def _rank(name: str) -> tuple:
        if name.startswith("en0") or name.startswith("eth0") or name.startswith("wlan0"):
            return (0, name)
        if name == "lo" or name == "lo0":
            return (2, name)
        return (1, name)

    interfaces = sorted(set(interfaces), key=_rank)
    result = {
        "scapy_available": scapy_available,
        "os": platform.system(),
        "interfaces": interfaces,
    }
    with _iface_cache_lock:
        _iface_cache = result
        _iface_cache_ts = time.monotonic()
    return dict(result)


def _permission_help_message(interface: str, exc: Exception) -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        hint = (
            "On macOS, Scapy requires read access to /dev/bpf*. Run the backend with authorized "
            "privileges (e.g., sudo) or adjust BPF device permissions for your user."
        )
    elif sys_name == "linux":
        hint = (
            "On Linux, Scapy requires CAP_NET_RAW/CAP_NET_ADMIN capabilities "
            "(e.g., sudo setcap cap_net_raw,cap_net_admin=eip <python>) or root privileges."
        )
    else:
        hint = "Ensure Npcap/packet capture drivers are installed and run with authorized privileges."
    return f"Permission denied on interface '{interface}': {exc}. {hint}"


class RealNetworkMonitor:
    """Thread-safe controller for real Scapy packet metadata capture and flow aggregation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self.status: str = "inactive"  # active | inactive | error | permission_denied
        self.session_id: Optional[int] = None
        self.session_code: Optional[str] = None
        self.interface: Optional[str] = None
        self.status_message: str = "Monitoring inactive."
        self.error_detail: Optional[str] = None
        self.packets_captured: int = 0
        self.flows_generated: int = 0
        self.threats_detected: int = 0
        self.started_at: Optional[datetime] = None

    def _emit_status(self) -> None:
        ws_manager.broadcast_sync("monitoring_status", self.get_status_dict())

    def get_status_dict(self) -> Dict[str, Any]:
        info = discover_network_interfaces()
        return {
            "status": self.status,
            "is_active": self.status == "active",
            "session_id": self.session_id,
            "session_code": self.session_code,
            "interface": self.interface,
            "scapy_available": info["scapy_available"],
            "status_message": self.status_message,
            "error_detail": self.error_detail,
            "packets_captured": self.packets_captured,
            "flows_generated": self.flows_generated,
            "threats_detected": self.threats_detected,
            "started_at": self.started_at,
            "model_trained": ml_pipeline.is_trained,
        }

    def _update_session_row(self, status: Optional[str] = None, error: Optional[str] = None) -> None:
        if not self.session_id:
            return
        db = SessionLocal()
        try:
            sess = db.query(MonitoringSession).filter(MonitoringSession.id == self.session_id).first()
            if sess:
                sess.packets_captured = self.packets_captured
                sess.flows_generated = self.flows_generated
                sess.threats_detected = self.threats_detected
                if status:
                    sess.status = status
                    if status != "active":
                        sess.stopped_at = datetime.now(timezone.utc)
                if error is not None:
                    sess.error_message = error
                db.commit()
        finally:
            db.close()

    def _extract_metadata(
        self,
        packets: List[Any],
        active_flows: Dict[tuple, Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Extract IPv4/IPv6 header metadata ONLY (never payloads) into a sliding flow table."""
        events: List[Dict[str, Any]] = []

        for pkt in packets:
            try:
                if pkt.haslayer("IP"):
                    ip = pkt["IP"]
                    src_ip, dst_ip = str(ip.src), str(ip.dst)
                elif pkt.haslayer("IPv6"):
                    ip6 = pkt["IPv6"]
                    src_ip, dst_ip = str(ip6.src), str(ip6.dst)
                else:
                    continue

                ts_epoch = float(getattr(pkt, "time", time.time()))
                ts_dt = datetime.fromtimestamp(ts_epoch, tz=timezone.utc)
                pkt_len = int(len(pkt))

                src_port = 0
                dst_port = 0
                proto = "OTHER"
                flags_str: Optional[str] = None
                syn = rst = psh = ack = win = 0

                if pkt.haslayer("TCP"):
                    tcp = pkt["TCP"]
                    proto = "TCP"
                    src_port = int(tcp.sport)
                    dst_port = int(tcp.dport)
                    flags_str = str(tcp.flags)
                    syn = 1 if "S" in flags_str else 0
                    rst = 1 if "R" in flags_str else 0
                    psh = 1 if "P" in flags_str else 0
                    ack = 1 if "A" in flags_str else 0
                    win = int(getattr(tcp, "window", 0))
                elif pkt.haslayer("UDP"):
                    udp = pkt["UDP"]
                    proto = "UDP"
                    src_port = int(udp.sport)
                    dst_port = int(udp.dport)
                elif pkt.haslayer("ICMP") or pkt.haslayer("ICMPv6EchoRequest") or pkt.haslayer("ICMPv6EchoReply"):
                    proto = "ICMP"

                events.append(
                    {
                        "timestamp": ts_dt,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol": proto,
                        "packet_size": pkt_len,
                        "tcp_flags": flags_str,
                    }
                )

                key = (src_ip, dst_ip, src_port, dst_port, proto)
                rev = (dst_ip, src_ip, dst_port, src_port, proto)
                if key in active_flows:
                    f = active_flows[key]
                    f["fwd_pkts"] += 1
                    f["fwd_bytes"] += pkt_len
                    f["fwd_lens"].append(pkt_len)
                    f["fwd_times"].append(ts_epoch)
                    f["times"].append(ts_epoch)
                    f["all_lens"].append(pkt_len)
                    f["last_seen"] = ts_epoch
                    f["syn"] += syn
                    f["rst"] += rst
                    f["psh"] += psh
                    f["ack"] += ack
                elif rev in active_flows:
                    f = active_flows[rev]
                    f["bwd_pkts"] += 1
                    f["bwd_bytes"] += pkt_len
                    f["bwd_lens"].append(pkt_len)
                    f["times"].append(ts_epoch)
                    f["all_lens"].append(pkt_len)
                    f["last_seen"] = ts_epoch
                    f["syn"] += syn
                    f["rst"] += rst
                    f["psh"] += psh
                    f["ack"] += ack
                else:
                    active_flows[key] = {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol": proto,
                        "fwd_pkts": 1,
                        "bwd_pkts": 0,
                        "fwd_bytes": pkt_len,
                        "bwd_bytes": 0,
                        "fwd_lens": [pkt_len],
                        "bwd_lens": [],
                        "all_lens": [pkt_len],
                        "times": [ts_epoch],
                        "fwd_times": [ts_epoch],
                        "last_seen": ts_epoch,
                        "syn": syn,
                        "rst": rst,
                        "psh": psh,
                        "ack": ack,
                        "init_win": win,
                    }
            except Exception:
                continue
        return events

    def _finalize_flows(
        self,
        active_flows: Dict[tuple, Dict[str, Any]],
        idle_cutoff: float,
        flush_all: bool = False,
    ) -> List[Dict[str, Any]]:
        """Emit CICFlowMeter-compatible feature rows for expired/idle flows."""
        keys_to_flush = [
            k for k, f in active_flows.items() if flush_all or f["last_seen"] <= idle_cutoff
        ]
        flow_rows: List[Dict[str, Any]] = []
        for k in keys_to_flush:
            f = active_flows.pop(k)
            times = sorted(f["times"])
            duration_us = max((times[-1] - times[0]) * 1_000_000.0, 0.0) if len(times) > 1 else 0.0
            duration_s = max(duration_us / 1_000_000.0, 1e-4)
            total_pkts = f["fwd_pkts"] + f["bwd_pkts"]
            total_bytes = f["fwd_bytes"] + f["bwd_bytes"]
            iats = [(times[i] - times[i - 1]) * 1_000_000.0 for i in range(1, len(times))]
            fwd_t = sorted(f["fwd_times"])
            fwd_iats = [(fwd_t[i] - fwd_t[i - 1]) * 1_000_000.0 for i in range(1, len(fwd_t))]

            fwd_mean = sum(f["fwd_lens"]) / max(1, len(f["fwd_lens"]))
            bwd_mean = sum(f["bwd_lens"]) / len(f["bwd_lens"]) if f["bwd_lens"] else 0.0
            pkt_mean = sum(f["all_lens"]) / max(1, len(f["all_lens"]))
            pkt_var = sum((x - pkt_mean) ** 2 for x in f["all_lens"]) / max(1, len(f["all_lens"]))
            iat_mean = sum(iats) / len(iats) if iats else 0.0
            iat_var = sum((x - iat_mean) ** 2 for x in iats) / len(iats) if iats else 0.0
            fwd_iat_mean = sum(fwd_iats) / len(fwd_iats) if fwd_iats else 0.0

            flow_rows.append(
                {
                    "src_ip": f["src_ip"],
                    "dst_ip": f["dst_ip"],
                    "src_port": f["src_port"],
                    "dst_port": f["dst_port"],
                    "protocol": f["protocol"],
                    "flow_duration": round(duration_us, 2),
                    "total_fwd_packets": f["fwd_pkts"],
                    "total_bwd_packets": f["bwd_pkts"],
                    "total_length_fwd_packets": f["fwd_bytes"],
                    "total_length_bwd_packets": f["bwd_bytes"],
                    "fwd_packet_length_mean": round(fwd_mean, 2),
                    "bwd_packet_length_mean": round(bwd_mean, 2),
                    "flow_bytes_per_s": round(total_bytes / duration_s, 2),
                    "flow_packets_per_s": round(total_pkts / duration_s, 2),
                    "flow_iat_mean": round(iat_mean, 2),
                    "flow_iat_std": round(iat_var ** 0.5, 2),
                    "fwd_iat_mean": round(fwd_iat_mean, 2),
                    "syn_flag_count": f["syn"],
                    "rst_flag_count": f["rst"],
                    "psh_flag_count": f["psh"],
                    "ack_flag_count": f["ack"],
                    "packet_length_mean": round(pkt_mean, 2),
                    "packet_length_std": round(pkt_var ** 0.5, 2),
                    "init_win_bytes_forward": f["init_win"],
                }
            )
        return flow_rows

    def _persist_batch(self, raw_events: List[Dict[str, Any]], flow_rows: List[Dict[str, Any]]) -> int:
        if not raw_events and not flow_rows:
            return 0
        db = SessionLocal()
        threats_count = 0
        try:
            for ev in raw_events[-100:]:
                db.add(
                    NetworkEvent(
                        session_id=self.session_id,
                        timestamp=ev["timestamp"],
                        src_ip=ev["src_ip"],
                        dst_ip=ev["dst_ip"],
                        src_port=ev["src_port"],
                        dst_port=ev["dst_port"],
                        protocol=ev["protocol"],
                        packet_size=ev["packet_size"],
                        tcp_flags=ev["tcp_flags"],
                    )
                )
            db.commit()

            if flow_rows:
                if ml_pipeline.is_trained:
                    preds = ml_pipeline.predict_dataframe(pd.DataFrame(flow_rows))
                    _f, th = persist_scored_flows(
                        db=db,
                        predictions=preds,
                        source="live_capture",
                        session_id=self.session_id,
                    )
                    threats_count = len(th)
                else:
                    persist_raw_flows(
                        db=db,
                        raw_flows=flow_rows,
                        source="live_capture",
                        session_id=self.session_id,
                    )
        finally:
            db.close()
        return threats_count

    def _capture_loop(self, interface: str, timeout_s: float) -> None:
        logger.info("Starting real Scapy capture worker on '%s' (session=%s)", interface, self.session_code)
        active_flows: Dict[tuple, Dict[str, Any]] = {}
        try:
            from scapy.all import sniff  # type: ignore

            while not self._stop_event.is_set():
                packets = sniff(iface=interface, timeout=min(timeout_s, 3.0), store=True, count=250)
                raw_events = self._extract_metadata(list(packets), active_flows) if packets else []
                idle_cutoff = time.time() - timeout_s
                flow_rows = self._finalize_flows(active_flows, idle_cutoff=idle_cutoff, flush_all=False)
                if raw_events or flow_rows:
                    threats_count = self._persist_batch(raw_events, flow_rows)
                    with self._lock:
                        self.packets_captured += len(raw_events)
                        self.flows_generated += len(flow_rows)
                        self.threats_detected += threats_count
                    self._update_session_row()
                    self._emit_status()

            # Flush remaining sliding-window flows cleanly on stop
            remaining = self._finalize_flows(active_flows, idle_cutoff=time.time(), flush_all=True)
            if remaining:
                threats_count = self._persist_batch([], remaining)
                with self._lock:
                    self.flows_generated += len(remaining)
                    self.threats_detected += threats_count

            with self._lock:
                self.status = "inactive"
                self.status_message = "Monitoring inactive."
            self._update_session_row(status="inactive")
            self._emit_status()
        except Exception as exc:
            msg_lower = str(exc).lower()
            if (
                isinstance(exc, PermissionError)
                or isinstance(getattr(exc, "__cause__", None), PermissionError)
                or "permission" in msg_lower
                or "operation not permitted" in msg_lower
                or "bpf" in msg_lower
                or "sudo" in msg_lower
            ):
                msg = _permission_help_message(interface, exc)
                self._fail_session("permission_denied", msg)
            else:
                self._fail_session("error", f"Capture error on '{interface}': {exc}")

    def _fail_session(self, new_status: str, message: str) -> None:
        with self._lock:
            self.status = new_status
            self.status_message = message
            self.error_detail = message
        self._update_session_row(status=new_status, error=message)
        db = SessionLocal()
        try:
            create_notification(
                db=db,
                title=f"Monitoring {new_status.replace('_', ' ').title()}",
                message=message,
                severity="High" if new_status == "permission_denied" else "Critical",
                event_type="monitoring",
            )
        finally:
            db.close()
        self._emit_status()

    def start(self, interface: str, flow_timeout_seconds: float, started_by: str) -> Dict[str, Any]:
        with self._lock:
            if self.status == "active":
                return self.get_status_dict()

            iface_info = discover_network_interfaces()
            if not iface_info["scapy_available"]:
                msg = "Scapy is not available in the backend environment."
                self.status = "error"
                self.status_message = msg
                self.error_detail = msg
                raise RuntimeError(msg)

            if interface not in iface_info["interfaces"]:
                msg = f"Interface '{interface}' was not detected. Available: {', '.join(iface_info['interfaces']) or 'none'}."
                self.status = "error"
                self.status_message = msg
                self.error_detail = msg
                raise RuntimeError(msg)

            # Verify authorized capture permissions synchronously before claiming Active
            try:
                from scapy.all import sniff  # type: ignore

                sniff(iface=interface, timeout=0.25, count=1, store=False)
            except Exception as exc:
                low = str(exc).lower()
                if (
                    isinstance(exc, PermissionError)
                    or isinstance(getattr(exc, "__cause__", None), PermissionError)
                    or "permission" in low
                    or "not permitted" in low
                    or "bpf" in low
                    or "sudo" in low
                ):
                    msg = _permission_help_message(interface, exc)
                    self.status = "permission_denied"
                    self.status_message = msg
                    self.error_detail = msg
                    self.interface = interface
                    self._record_failed_session(interface, started_by, "permission_denied", msg)
                    self._emit_status()
                    raise PermissionError(msg) from exc
                msg = f"Unable to open interface '{interface}': {exc}"
                self.status = "error"
                self.status_message = msg
                self.error_detail = msg
                self.interface = interface
                self._record_failed_session(interface, started_by, "error", msg)
                self._emit_status()
                raise RuntimeError(msg) from exc

            self._stop_event.clear()
            self.session_code = f"MON-{uuid.uuid4().hex[:8].upper()}"
            self.interface = interface
            self.status = "active"
            self.error_detail = None
            self.packets_captured = 0
            self.flows_generated = 0
            self.threats_detected = 0
            self.started_at = datetime.now(timezone.utc)
            self.status_message = (
                f"Active packet metadata capture on '{interface}'"
                + ("" if ml_pipeline.is_trained else " (Model not trained: collecting unlabelled flows only).")
            )

            db = SessionLocal()
            try:
                sess = MonitoringSession(
                    session_code=self.session_code,
                    interface=interface,
                    status="active",
                    started_by=started_by,
                )
                db.add(sess)
                db.commit()
                db.refresh(sess)
                self.session_id = sess.id
                create_notification(
                    db=db,
                    title="Live Monitoring Started",
                    message=f"Authorized capture started on '{interface}' by {started_by}.",
                    severity="Info",
                    event_type="monitoring",
                )
            finally:
                db.close()

            self._thread = threading.Thread(
                target=self._capture_loop,
                args=(interface, flow_timeout_seconds),
                daemon=True,
            )
            self._thread.start()
            self._emit_status()
            return self.get_status_dict()

    def _record_failed_session(self, interface: str, started_by: str, status: str, err: str) -> None:
        db = SessionLocal()
        try:
            sess = MonitoringSession(
                session_code=f"MON-{uuid.uuid4().hex[:8].upper()}",
                interface=interface,
                status=status,
                started_by=started_by,
                error_message=err,
                stopped_at=datetime.now(timezone.utc),
            )
            db.add(sess)
            db.commit()
        finally:
            db.close()

    def stop(self, join_timeout: float = 5.0) -> Dict[str, Any]:
        with self._lock:
            if self.status not in {"active", "stopping"}:
                return self.get_status_dict()
            self._stop_event.set()
            thread = self._thread
            self.status = "stopping"
            self.status_message = "Stopping monitoring capture thread..."
        self._update_session_row(status="stopping")
        self._emit_status()

        if thread and thread.is_alive():
            thread.join(timeout=join_timeout)

        still_alive = bool(thread and thread.is_alive())
        with self._lock:
            if still_alive:
                # Thread has not exited yet; honestly remain in "stopping" until _capture_loop finishes
                self.status = "stopping"
                self.status_message = "Capture thread is still shutting down..."
            else:
                self.status = "inactive"
                self.status_message = "Monitoring inactive."
                self._thread = None

        self._update_session_row(status="stopping" if still_alive else "inactive")
        self._emit_status()
        return self.get_status_dict()


monitor_service = RealNetworkMonitor()
