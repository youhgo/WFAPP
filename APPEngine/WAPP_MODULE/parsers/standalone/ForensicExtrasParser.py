import csv
import re
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, Tuple

from ...classes.BaseParser import BaseParser

_FILETIME_EPOCH_DIFF = 116444736000000000

_USN_REASONS = {
    0x00000001: "DATA_OVERWRITE",
    0x00000002: "DATA_EXTEND",
    0x00000004: "DATA_TRUNCATION",
    0x00000010: "NAMED_DATA_OVERWRITE",
    0x00000020: "NAMED_DATA_EXTEND",
    0x00000040: "NAMED_DATA_TRUNCATION",
    0x00000100: "FILE_CREATE",
    0x00000200: "FILE_DELETE",
    0x00000400: "EA_CHANGE",
    0x00000800: "SECURITY_CHANGE",
    0x00001000: "RENAME_OLD_NAME",
    0x00002000: "RENAME_NEW_NAME",
    0x00004000: "INDEXABLE_CHANGE",
    0x00008000: "BASIC_INFO_CHANGE",
    0x00010000: "HARD_LINK_CHANGE",
    0x00020000: "COMPRESSION_CHANGE",
    0x00040000: "ENCRYPTION_CHANGE",
    0x00080000: "OBJECT_ID_CHANGE",
    0x00100000: "REPARSE_POINT_CHANGE",
    0x00200000: "STREAM_CHANGE",
    0x80000000: "CLOSE",
}


class ForensicExtrasParser(BaseParser):
    """
    Parses high-value Windows forensic artifacts from KAPE and DFIR-ORC collections:
    - NTFS $Extend/$J binary USN Journal (USN_RECORD_V2 / V3)
    - PowerShell PSReadLine ConsoleHost_history.txt
    - Windows Defender MPLog / MPDetection / MpCmdRun logs
    - Scheduled Tasks raw XML files (C/Windows/System32/Tasks)
    - ORC EventConsumer.txt (WMI persistence) & AD_computers.csv
    """

    _DEFENDER_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2}(?:\.\d+)?)Z?\s+(.*)$")
    _DEFENDER_US_RE = re.compile(r"^(\d{2})-(\d{2})-(\d{4})\s+(\d{2}:\d{2}:\d{2})\s+(.*)$")
    _ISO_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)")

    @staticmethod
    def _read_text_auto(file_path: Path) -> str:
        raw = file_path.read_bytes()
        if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
            return raw.decode("utf-16", errors="ignore")
        if b"\x00" in raw[:200]:
            return raw.decode("utf-16-le", errors="ignore")
        return raw.decode("utf-8-sig", errors="ignore")

    @staticmethod
    def _filetime_to_date_time(ft: int) -> Tuple[str, str]:
        if ft <= _FILETIME_EPOCH_DIFF:
            return "", ""
        try:
            ts = (ft - _FILETIME_EPOCH_DIFF) / 10_000_000.0
            if 0 < ts < 253402300799:
                dt = datetime.fromtimestamp(ts, tz=timezone.utc)
                return dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M:%S.%f")
        except (OverflowError, OSError, ValueError):
            pass
        return "", ""

    @staticmethod
    def _decode_reasons(mask: int) -> str:
        flags = [name for bit, name in _USN_REASONS.items() if mask & bit]
        return "+".join(flags) if flags else f"0x{mask:x}"

    def parse(self, input_path: Path, category: str = "") -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        if category == "usn_j":
            yield from self._parse_usn_j(input_path)
        elif category == "psreadline":
            yield from self._parse_psreadline(input_path)
        elif category == "defender_log":
            yield from self._parse_defender_log(input_path)
        elif category == "task_xml":
            yield from self._parse_task_xml(input_path)
        elif category == "wmi_consumer":
            yield from self._parse_event_consumer(input_path)
        elif category == "ad_computers":
            yield from self._parse_ad_computers(input_path)

    def _parse_usn_j(self, file_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        """Streams NTFS USN_RECORD_V2 / V3 entries from a sparse $Extend/$J binary file."""
        chunk_size = 1024 * 1024
        with open(file_path, "rb") as f:
            buf = b""
            while True:
                chunk = f.read(chunk_size)
                if not chunk and not buf:
                    break
                buf += chunk
                # Fast-skip leading zero-filled sparse pages
                if buf and buf[0] == 0:
                    nz = next((i for i, b in enumerate(buf) if b != 0), None)
                    if nz is None:
                        buf = b""
                        continue
                    buf = buf[nz & ~7 :]

                pos = 0
                buf_len = len(buf)
                while pos + 8 <= buf_len:
                    rec_len, major, minor = struct.unpack_from("<IHH", buf, pos)
                    if rec_len == 0:
                        pos += 8
                        # Skip runs of zeros quickly
                        while pos + 8 <= buf_len and buf[pos : pos + 8] == b"\x00" * 8:
                            pos += 8
                        continue
                    if rec_len < 60 or rec_len > 65536 or major not in (2, 3):
                        pos += 8
                        continue
                    if pos + rec_len > buf_len:
                        break

                    if major == 2 and rec_len >= 60:
                        frn, pfrn, usn, ts_ft, reason, _src, _sec, attrs, fn_len, fn_off = struct.unpack_from(
                            "<QQQqIIIIHH", buf, pos + 8
                        )
                        rec_id = frn & 0x0000FFFFFFFFFFFF
                        parent_id = pfrn & 0x0000FFFFFFFFFFFF
                    elif major == 3 and rec_len >= 76:
                        frn_lo, _frn_hi, pfrn_lo, _pfrn_hi, usn, ts_ft, reason, _src, _sec, attrs, fn_len, fn_off = struct.unpack_from(
                            "<QQQQqIIIIHH", buf, pos + 8
                        )
                        rec_id = frn_lo & 0x0000FFFFFFFFFFFF
                        parent_id = pfrn_lo & 0x0000FFFFFFFFFFFF
                    else:
                        pos += rec_len
                        continue

                    if fn_off + fn_len <= rec_len and fn_len > 0:
                        filename = buf[pos + fn_off : pos + fn_off + fn_len].decode("utf-16-le", errors="ignore")
                    else:
                        filename = ""

                    date_s, time_s = self._filetime_to_date_time(ts_ft)
                    if date_s:
                        yield "usnjrnl_kape", {
                            "DATE": date_s,
                            "TIME": time_s,
                            "Reason": self._decode_reasons(reason),
                            "FileName": filename,
                            "RecordNumber": rec_id,
                            "ParentRecordNumber": parent_id,
                            "USN": usn,
                            "FileAttributes": f"0x{attrs:08x}",
                        }
                    pos += rec_len

                buf = buf[pos:]
                if not chunk:
                    break

    def _parse_psreadline(self, file_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        parts = file_path.parts
        user = "unknown"
        for idx, p in enumerate(parts):
            if p.lower() == "users" and idx + 1 < len(parts):
                user = parts[idx + 1]
                break

        content = self._read_text_auto(file_path)
        for idx, line in enumerate(content.splitlines(), 1):
            cmd = line.strip()
            if cmd:
                yield "powershell_console_history", {
                    "User": user,
                    "LineNumber": idx,
                    "Command": cmd,
                    "SourceFile": str(file_path),
                }

    def _parse_defender_log(self, file_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        content = self._read_text_auto(file_path)
        log_name = file_path.name
        for line in content.splitlines():
            s = line.strip()
            if not s or s.startswith("- - -"):
                continue
            m_iso = self._DEFENDER_ISO_RE.match(s)
            if m_iso:
                yield "windefender_logs", {
                    "DATE": m_iso.group(1),
                    "TIME": m_iso.group(2),
                    "SourceLog": log_name,
                    "Message": m_iso.group(3),
                }
                continue
            m_us = self._DEFENDER_US_RE.match(s)
            if m_us:
                mm, dd, yyyy, hhmmss, msg = m_us.groups()
                yield "windefender_logs", {
                    "DATE": f"{yyyy}-{mm}-{dd}",
                    "TIME": hhmmss,
                    "SourceLog": log_name,
                    "Message": msg,
                }
                continue
            if any(k in s.lower() for k in ("threat", "detection", "quarantine", "exclusion", "malware", "started on")):
                yield "windefender_logs", {
                    "DATE": "",
                    "TIME": "",
                    "SourceLog": log_name,
                    "Message": s,
                }

    def _parse_task_xml(self, file_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        content = self._read_text_auto(file_path).strip()
        if "<Task" not in content:
            return
        try:
            # Strip default XML namespace for clean tag lookups
            clean_xml = re.sub(r'\sxmlns="[^"]+"', "", content, count=1)
            root = ET.fromstring(clean_xml)
        except ET.ParseError:
            return

        reg_date = (root.findtext("./RegistrationInfo/Date") or "").strip()
        author = (root.findtext("./RegistrationInfo/Author") or "").strip()
        user_id = (root.findtext("./Principals/Principal/UserId") or "").strip()
        run_level = (root.findtext("./Principals/Principal/RunLevel") or "").strip()

        date_s, time_s = "", ""
        m = self._ISO_DATE_RE.match(reg_date)
        if m:
            date_s, time_s = m.group(1), m.group(2)

        triggers = []
        trig_el = root.find("./Triggers")
        if trig_el is not None:
            for child in trig_el:
                start_b = (child.findtext("StartBoundary") or "").strip()
                triggers.append(f"{child.tag}({start_b})" if start_b else child.tag)

        actions = root.findall("./Actions/Exec")
        if not actions:
            yield "scheduled_tasks_xml", {
                "DATE": date_s,
                "TIME": time_s,
                "TaskName": file_path.name,
                "Author": author,
                "UserId": user_id,
                "RunLevel": run_level,
                "Command": "",
                "Arguments": "",
                "Triggers": ", ".join(triggers),
                "SourceFile": str(file_path),
            }
            return

        for exec_el in actions:
            cmd = (exec_el.findtext("Command") or "").strip()
            args = (exec_el.findtext("Arguments") or "").strip()
            yield "scheduled_tasks_xml", {
                "DATE": date_s,
                "TIME": time_s,
                "TaskName": file_path.name,
                "Author": author,
                "UserId": user_id,
                "RunLevel": run_level,
                "Command": cmd,
                "Arguments": args,
                "Triggers": ", ".join(triggers),
                "SourceFile": str(file_path),
            }

    def _parse_event_consumer(self, file_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        content = self._read_text_auto(file_path)
        current: Dict[str, str] = {}
        for line in content.splitlines():
            s = line.strip()
            if not s:
                if current:
                    yield "wmi_eventconsumer_parsed", {
                        "Class": current.get("__CLASS", ""),
                        "Name": current.get("Name", current.get("__RELPATH", "")),
                        "Namespace": current.get("__NAMESPACE", ""),
                        "CommandOrTarget": current.get("CommandLineTemplate") or current.get("ScriptText") or current.get("Destination") or "",
                        "Details": " | ".join(f"{k}={v}" for k, v in current.items() if k not in ("__CLASS", "__NAMESPACE", "Name")),
                    }
                    current = {}
                continue
            if ":" in s:
                k, v = s.split(":", 1)
                current[k.strip()] = v.strip()
        if current:
            yield "wmi_eventconsumer_parsed", {
                "Class": current.get("__CLASS", ""),
                "Name": current.get("Name", current.get("__RELPATH", "")),
                "Namespace": current.get("__NAMESPACE", ""),
                "CommandOrTarget": current.get("CommandLineTemplate") or current.get("ScriptText") or current.get("Destination") or "",
                "Details": " | ".join(f"{k}={v}" for k, v in current.items() if k not in ("__CLASS", "__NAMESPACE", "Name")),
            }

    def _parse_ad_computers(self, file_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = [ln for ln in f if not ln.startswith("#TYPE")]
        if not lines:
            return
        for row in csv.DictReader(lines):
            yield "ad_computers", row
