import gzip
import ipaddress
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator, Any, Dict, Tuple, IO

from ..classes.BaseParser import BaseParser


class UacLogParser(BaseParser):
    """
    Parser for Linux forensic logs in /var/log collected by UAC:
    - auth.log / secure
    - syslog / messages
    - kern.log
    - dpkg.log / unattended-upgrades-dpkg.log
    - apt/history.log
    - unattended-upgrades.log
    - alternatives.log
    - apport.log
    - cups/access_log
    - cloud-init.log
    - wtmp / btmp / utmp (binary 384-byte utmpx records)
    """

    _ISO_SYSLOG_RE = re.compile(
        r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?\s+(\S+)\s+([^:]+):\s*(.*)$"
    )
    _BSD_SYSLOG_RE = re.compile(
        r"^([A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$"
    )
    _PROC_PID_RE = re.compile(r"^([^\[\]]+?)(?:\[(\d+)\])?$")
    _DPKG_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$")
    _UNATTENDED_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}),\d+\s+(\S+)\s+(.*)$")
    _ALTERNATIVES_RE = re.compile(r"^update-alternatives\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}):\s*(.*)$")
    _APPORT_RE = re.compile(
        r"^(\S+):\s+apport\s+\(pid\s+(\d+)\)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}),\d+:\s*(.*)$"
    )
    _CUPS_RE = re.compile(
        r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+)\s*(.*)$'
    )
    _CLOUD_INIT_RE = re.compile(
        r"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}),\d+\s+-\s+([^\[]+)\[(\w+)\]:\s*(.*)$"
    )
    _AUDIT_RE = re.compile(
        r"^type=(\S+)\s+msg=audit\((\d+)(?:\.\d+)?:(\d+)\):\s*(.*)$"
    )
    _AUDIT_KV_RE = re.compile(r'\b([a-zA-Z0-9_]+)=("[^"]*"|\S+)')

    _UTMP_STRUCT = struct.Struct("<h2xi32s4s32s256shhiii4i20s")
    _UTMP_TYPES = {
        0: "EMPTY",
        1: "RUN_LVL",
        2: "BOOT_TIME",
        3: "NEW_TIME",
        4: "OLD_TIME",
        5: "INIT_PROCESS",
        6: "LOGIN_PROCESS",
        7: "USER_PROCESS",
        8: "DEAD_PROCESS",
        9: "ACCOUNTING",
    }

    @staticmethod
    def _open_text(input_path: Path) -> IO[str]:
        if input_path.suffix.lower() == ".gz":
            return gzip.open(input_path, "rt", encoding="utf-8", errors="ignore")
        return open(input_path, "r", encoding="utf-8", errors="ignore")

    @staticmethod
    def _classify_auth_event(service: str, msg: str) -> str:
        svc = service.lower()
        m = msg.lower()
        if "sshd" in svc:
            return "ssh"
        if "sudo" in svc:
            return "sudo"
        if svc == "su" or svc.startswith("su("):
            return "su"
        if any(k in svc for k in ("useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd")):
            return "user_mgmt"
        if "polkit" in svc:
            return "polkit"
        if "session opened" in m or "session closed" in m or "new session" in m:
            return "session"
        if "authentication failure" in m or "failed password" in m or "invalid user" in m:
            return "auth_failure"
        return "other"

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()
        posix = input_path.as_posix().lower()

        if name.startswith(("auth.log", "secure")):
            yield from self._parse_syslog_stream(input_path, "uac_auth_logs", classify_auth=True)
        elif name.startswith(("syslog", "messages")):
            yield from self._parse_syslog_stream(input_path, "uac_syslog")
        elif name.startswith("kern.log"):
            yield from self._parse_syslog_stream(input_path, "uac_kern_logs")
        elif name.startswith(("dpkg.log", "unattended-upgrades-dpkg.log")):
            yield from self._parse_dpkg_log(input_path)
        elif "/apt/history.log" in posix:
            yield from self._parse_apt_history(input_path)
        elif name.startswith("unattended-upgrades.log"):
            yield from self._parse_unattended_upgrades(input_path)
        elif name.startswith("alternatives.log"):
            yield from self._parse_alternatives(input_path)
        elif name.startswith("apport.log"):
            yield from self._parse_apport(input_path)
        elif "/cups/access_log" in posix:
            yield from self._parse_cups_access(input_path)
        elif name.startswith("cloud-init.log"):
            yield from self._parse_cloud_init(input_path)
        elif "/audit/audit.log" in posix or name.startswith("audit.log"):
            yield from self._parse_audit_log(input_path)
        elif name in ("wtmp", "btmp", "utmp") or name.startswith(("wtmp.", "btmp.")):
            yield from self._parse_utmp_binary(input_path)

    def _parse_syslog_stream(
        self, input_path: Path, artifact_name: str, classify_auth: bool = False
    ) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                m_iso = self._ISO_SYSLOG_RE.match(line)
                if m_iso:
                    date_str, time_str, host, proc_raw, msg = m_iso.groups()
                else:
                    m_bsd = self._BSD_SYSLOG_RE.match(line)
                    if not m_bsd:
                        continue
                    dt_raw, host, proc_raw, msg = m_bsd.groups()
                    date_str, time_str = dt_raw, ""

                m_proc = self._PROC_PID_RE.match(proc_raw.strip())
                service = m_proc.group(1).strip() if m_proc else proc_raw.strip()
                pid = (m_proc.group(2) or "") if m_proc else ""

                record = {
                    "DATE": date_str,
                    "TIME": time_str,
                    "Host": host,
                    "Service": service,
                    "PID": pid,
                }
                if classify_auth:
                    record["EventCategory"] = self._classify_auth_event(service, msg)
                record["Message"] = msg
                record["Source"] = input_path.name
                yield artifact_name, record

    def _parse_dpkg_log(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                m = self._DPKG_RE.match(line)
                if not m:
                    continue
                date_str, time_str, action, rest = m.groups()
                if action in ("install", "upgrade", "remove", "purge"):
                    parts = rest.split()
                    yield "uac_dpkg_logs", {
                        "DATE": date_str,
                        "TIME": time_str,
                        "Action": action,
                        "Package": parts[0] if len(parts) > 0 else "",
                        "OldVersion": parts[1] if len(parts) > 1 else "",
                        "NewVersion": parts[2] if len(parts) > 2 else "",
                        "Source": input_path.name,
                    }

    def _parse_apt_history(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        block: Dict[str, str] = {}
        with self._open_text(input_path) as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    if block:
                        yield from self._emit_apt_block(block, input_path.name)
                        block = {}
                    continue
                if ":" in line:
                    k, v = line.split(":", 1)
                    block[k.strip()] = v.strip()
            if block:
                yield from self._emit_apt_block(block, input_path.name)

    @staticmethod
    def _emit_apt_block(block: Dict[str, str], source: str) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        start_dt = block.get("Start-Date", "").split()
        date_str = start_dt[0] if len(start_dt) >= 1 else ""
        time_str = start_dt[1] if len(start_dt) >= 2 else ""

        actions = [k for k in ("Install", "Upgrade", "Downgrade", "Remove", "Purge") if k in block]
        action_str = ", ".join(actions) if actions else "Command"
        packages_str = " | ".join(f"{k}: {block[k]}" for k in actions)

        yield "uac_apt_history", {
            "DATE": date_str,
            "TIME": time_str,
            "EndDate": block.get("End-Date", ""),
            "RequestedBy": block.get("Requested-By", ""),
            "Action": action_str,
            "Commandline": block.get("Commandline", ""),
            "Packages": packages_str,
            "Source": source,
        }

    def _parse_unattended_upgrades(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                m = self._UNATTENDED_RE.match(line)
                if m:
                    date_str, time_str, level, msg = m.groups()
                    yield "uac_unattended_upgrades", {
                        "DATE": date_str,
                        "TIME": time_str,
                        "Level": level,
                        "Message": msg,
                        "Source": input_path.name,
                    }

    def _parse_alternatives(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                m = self._ALTERNATIVES_RE.match(line)
                if m:
                    date_str, time_str, details = m.groups()
                    yield "uac_alternatives", {
                        "DATE": date_str,
                        "TIME": time_str,
                        "Details": details,
                        "Source": input_path.name,
                    }

    def _parse_apport(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                m = self._APPORT_RE.match(line)
                if m:
                    level, pid, date_str, time_str, msg = m.groups()
                    yield "uac_apport_crashes", {
                        "DATE": date_str,
                        "TIME": time_str,
                        "Level": level,
                        "PID": pid,
                        "Message": msg,
                        "Source": input_path.name,
                    }

    def _parse_cups_access(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                m = self._CUPS_RE.match(line)
                if not m:
                    continue
                client_ip, user, ts_raw, req, status, size, extra = m.groups()
                date_str, time_str = "", ""
                try:
                    dt = datetime.strptime(ts_raw.split()[0], "%d/%b/%Y:%H:%M:%S")
                    date_str = dt.strftime("%Y-%m-%d")
                    time_str = dt.strftime("%H:%M:%S")
                except ValueError:
                    pass
                req_parts = req.split()
                yield "uac_cups_access", {
                    "DATE": date_str,
                    "TIME": time_str,
                    "ClientIP": client_ip,
                    "User": user,
                    "Method": req_parts[0] if len(req_parts) > 0 else "",
                    "URI": req_parts[1] if len(req_parts) > 1 else "",
                    "Status": status,
                    "Bytes": size,
                    "Operation": extra.strip(),
                    "Source": input_path.name,
                }

    def _parse_cloud_init(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                m = self._CLOUD_INIT_RE.match(line)
                if m:
                    date_str, time_str, mod, level, msg = m.groups()
                    yield "uac_cloud_init", {
                        "DATE": date_str,
                        "TIME": time_str,
                        "Module": mod.strip(),
                        "Level": level,
                        "Message": msg,
                        "Source": input_path.name,
                    }

    def _parse_utmp_binary(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        rec_size = self._UTMP_STRUCT.size
        with open(input_path, "rb") as f:
            while True:
                chunk = f.read(rec_size)
                if len(chunk) < rec_size:
                    break
                fields = self._UTMP_STRUCT.unpack(chunk)
                ut_type, ut_pid = fields[0], fields[1]
                ut_line = fields[2].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                ut_id = fields[3].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                ut_user = fields[4].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                ut_host = fields[5].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                exit_status = fields[7]
                ut_session = fields[8]
                tv_sec = fields[9]
                addr_v6 = fields[11:15]

                if ut_type == 0 and not ut_user and not ut_line:
                    continue

                date_str, time_str = "", ""
                if tv_sec > 0:
                    dt = datetime.fromtimestamp(tv_sec, tz=timezone.utc)
                    date_str = dt.strftime("%Y-%m-%d")
                    time_str = dt.strftime("%H:%M:%S")

                ip_str = ""
                if addr_v6[0] != 0 and addr_v6[1:] == (0, 0, 0):
                    ip_str = str(ipaddress.IPv4Address(struct.pack("<I", addr_v6[0] & 0xFFFFFFFF)))
                elif any(addr_v6):
                    raw_v6 = struct.pack("<4i", *addr_v6)
                    ip_str = str(ipaddress.IPv6Address(raw_v6))

                yield "uac_utmp_wtmp", {
                    "DATE": date_str,
                    "TIME": time_str,
                    "RecordType": self._UTMP_TYPES.get(ut_type, str(ut_type)),
                    "PID": str(ut_pid),
                    "Line": ut_line,
                    "ID": ut_id,
                    "User": ut_user,
                    "Host": ut_host,
                    "IP": ip_str,
                    "ExitStatus": str(exit_status),
                    "Session": str(ut_session),
                    "Source": input_path.name,
                }

    @staticmethod
    def _decode_audit_field(val: str) -> str:
        val = val.strip('"')
        # auditd often hex-encodes fields like proctitle / cmd with spaces
        if len(val) >= 4 and len(val) % 2 == 0 and all(c in "0123456789ABCDEFabcdef" for c in val):
            try:
                raw = bytes.fromhex(val)
                decoded = raw.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                if decoded and all(32 <= ord(ch) < 127 or ch.isspace() for ch in decoded):
                    return decoded
            except ValueError:
                pass
        return val

    def _parse_audit_log(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with self._open_text(input_path) as f:
            for line in f:
                line = line.strip()
                m = self._AUDIT_RE.match(line)
                if not m:
                    continue
                rec_type, epoch_str, serial, rest = m.groups()
                dt = datetime.fromtimestamp(int(epoch_str), tz=timezone.utc)
                kv: Dict[str, str] = {}
                for k, v in self._AUDIT_KV_RE.findall(rest):
                    if k not in kv:
                        kv[k] = self._decode_audit_field(v)
                yield "uac_audit_logs", {
                    "DATE": dt.strftime("%Y-%m-%d"),
                    "TIME": dt.strftime("%H:%M:%S"),
                    "AuditID": serial,
                    "Type": rec_type,
                    "AUID": kv.get("AUID") or kv.get("auid", ""),
                    "UID": kv.get("UID") or kv.get("uid", ""),
                    "EUID": kv.get("EUID") or kv.get("euid", ""),
                    "PID": kv.get("pid", ""),
                    "Comm": kv.get("comm", ""),
                    "Exe": kv.get("exe", ""),
                    "Key": kv.get("key", ""),
                    "Result": kv.get("res") or kv.get("success", ""),
                    "Details": rest[:400],
                    "Source": input_path.name,
                }
