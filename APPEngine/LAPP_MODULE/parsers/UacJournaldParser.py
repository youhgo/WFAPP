import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, Tuple

from ..classes.BaseParser import BaseParser


class UacJournaldParser(BaseParser):
    """
    Streaming parser for binary systemd journal files ([root]/var/log/journal/*/*.journal).
    Requires `journalctl` CLI in PATH and filters for forensic-relevant events (warnings/errors
    and auth, sudo, SSH, user management, cron, container, firewall, and audit services).
    """

    _DFIR_SERVICE_RE = re.compile(
        r"(ssh|sshd|sudo|su\b|pam|polkit|login|logind|useradd|usermod|userdel|"
        r"groupadd|passwd|chpasswd|cron|anacron|docker|containerd|audit|ufw|"
        r"iptables|nftables|systemd-user-sessions|exec)",
        re.IGNORECASE,
    )

    def __init__(self, logger=None, separator: str = "|", dfir_filter: bool = True):
        super().__init__(logger, separator)
        self.dfir_filter = dfir_filter
        self._warned_missing = False

    def _is_relevant(self, entry: Dict[str, Any]) -> bool:
        if not self.dfir_filter:
            return True
        try:
            if int(entry.get("PRIORITY", 6)) <= 4:
                return True
        except (TypeError, ValueError):
            pass
        service_blob = " ".join(
            str(entry.get(k, ""))
            for k in ("_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER", "_COMM")
            if entry.get(k)
        )
        return bool(self._DFIR_SERVICE_RE.search(service_blob))

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        journalctl_bin = shutil.which("journalctl")
        if not journalctl_bin:
            if not self._warned_missing and self.logger:
                self.logger.warning(
                    "[JOURNALD] `journalctl` introuvable dans le PATH — fichiers .journal ignorés.",
                    header="WARNING",
                )
                self._warned_missing = True
            return

        proc = subprocess.Popen(
            [journalctl_bin, "-q", "--no-pager", f"--file={input_path}", "-o", "json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="ignore",
        )
        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    entry = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue

                if not self._is_relevant(entry):
                    continue

                ts_raw = entry.get("__REALTIME_TIMESTAMP", "")
                date_str, time_str = "", ""
                if ts_raw:
                    try:
                        dt = datetime.fromtimestamp(int(ts_raw) / 1_000_000.0, tz=timezone.utc)
                        date_str = dt.strftime("%Y-%m-%d")
                        time_str = dt.strftime("%H:%M:%S")
                    except (OSError, OverflowError, ValueError):
                        pass

                msg = entry.get("MESSAGE", "")
                if isinstance(msg, list):
                    msg = bytes(msg).decode("utf-8", errors="ignore")

                yield "uac_journald", {
                    "DATE": date_str,
                    "TIME": time_str,
                    "Priority": str(entry.get("PRIORITY", "")),
                    "Host": str(entry.get("_HOSTNAME", "")),
                    "Unit": str(entry.get("_SYSTEMD_UNIT", "")),
                    "Identifier": str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM", "")),
                    "PID": str(entry.get("_PID", "")),
                    "UID": str(entry.get("_UID", "")),
                    "Exe": str(entry.get("_EXE", "")),
                    "Message": str(msg).replace("\r", " ").replace("\n", " "),
                    "Source": input_path.name,
                }
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            proc.wait()
