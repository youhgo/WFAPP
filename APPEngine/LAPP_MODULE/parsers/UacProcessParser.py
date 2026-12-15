import re
from datetime import datetime
from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class UacProcessParser(BaseParser):
    """
    Parser for UAC process listings (ps -axo pid,user,lstart,args; ps -ef) and executable hashes.
    """

    _PS_LSTART_RE = re.compile(
        r"^\s*(\d+)\s+(\S+)\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.*)$"
    )
    _PS_EF_RE = re.compile(
        r"^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$"
    )
    _HASH_RE = re.compile(r"^([0-9a-fA-F]{32,128})\s+\*?(.+)$")

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()

        if "lstart" in name:
            yield from self._parse_ps_lstart(input_path)
        elif name == "ps_-ef.txt":
            yield from self._parse_ps_ef(input_path)
        elif name.endswith((".md5", ".sha1", ".sha256")):
            algo = input_path.suffix.lstrip(".").upper()
            yield from self._parse_hashes(input_path, algo)

    def _parse_ps_lstart(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.rstrip("\r\n")
                if not line.strip() or (idx == 0 and "PID" in line and "COMMAND" in line):
                    continue
                m = self._PS_LSTART_RE.match(line)
                if not m:
                    continue
                pid, user, lstart_str, cmd = m.groups()
                date_str, time_str = "", ""
                try:
                    dt = datetime.strptime(" ".join(lstart_str.split()), "%a %b %d %H:%M:%S %Y")
                    date_str = dt.strftime("%Y-%m-%d")
                    time_str = dt.strftime("%H:%M:%S")
                except ValueError:
                    pass

                yield "uac_processes", {
                    "DATE": date_str,
                    "TIME": time_str,
                    "PID": pid,
                    "USER": user,
                    "COMMAND": cmd.strip(),
                    "Source": input_path.name,
                }

    def _parse_ps_ef(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.rstrip("\r\n")
                if not line.strip() or (idx == 0 and "UID" in line and "PPID" in line):
                    continue
                m = self._PS_EF_RE.match(line)
                if not m:
                    continue
                uid, pid, ppid, c_val, stime, tty, cpu_time, cmd = m.groups()
                yield "uac_processes_tree", {
                    "UID": uid,
                    "PID": pid,
                    "PPID": ppid,
                    "C": c_val,
                    "STIME": stime,
                    "TTY": tty,
                    "CPU_TIME": cpu_time,
                    "COMMAND": cmd.strip(),
                }

    def _parse_hashes(self, input_path: Path, algo: str) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                m = self._HASH_RE.match(line)
                if not m:
                    continue
                digest, path = m.groups()
                yield "uac_executable_hashes", {
                    "Algorithm": algo,
                    "Hash": digest.lower(),
                    "Path": path.strip(),
                    "Source": input_path.name,
                }
