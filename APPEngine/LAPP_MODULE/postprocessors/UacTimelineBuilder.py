import csv
import heapq
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from ..classes.LappContext import LappContext

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class UacTimelineBuilder:
    """
    Merges all timestamped UAC CSV artifacts in parsed_for_human/ into a single
    chronologically sorted unified timeline: parsed/timeline/<machine_name>.timeline.csv.
    """

    HEADER = [
        "DATE",
        "TIME",
        "timestamp_meaning",
        "data_type",
        "related_user",
        "description",
        "additional_description",
    ]

    def __init__(self, context: LappContext):
        self.context = context
        self.logger = context.logger
        self.sep = context.separator

    def build(self) -> Optional[Path]:
        source_dir = self.context.result_parsed_dir
        send_to_siem = bool(
            self.context.main_config.get("siem_timeline", False)
            or self.context.main_config.get("wazuh", False)
        )
        filename = f"{self.context.machine_name}.timeline.csv" if send_to_siem else f"{self.context.machine_name}.csv"
        out_path = self.context.timeline_dir / filename
        out_path.parent.mkdir(parents=True, exist_ok=True)

        mappers: Dict[str, Callable[[Dict[str, str]], Optional[Tuple[str, str, str, str, str, str, str]]]] = {
            "uac_bodyfile.csv": self._map_bodyfile,
            "uac_processes.csv": self._map_process,
            "uac_shell_history.csv": self._map_shell_history,
            "uac_auth_logs.csv": self._map_auth_log,
            "uac_syslog.csv": self._map_syslog,
            "uac_kern_logs.csv": self._map_kern_log,
            "uac_dpkg_logs.csv": self._map_dpkg_log,
            "uac_apt_history.csv": self._map_apt_history,
            "uac_unattended_upgrades.csv": self._map_unattended,
            "uac_alternatives.csv": self._map_alternatives,
            "uac_apport_crashes.csv": self._map_apport,
            "uac_cups_access.csv": self._map_cups,
            "uac_cloud_init.csv": self._map_cloud_init,
            "uac_utmp_wtmp.csv": self._map_utmp,
            "uac_audit_logs.csv": self._map_audit_log,
            "uac_journald.csv": self._map_journald,
            "uac_user_artifacts.csv": self._map_user_artifact,
        }

        total_rows = 0
        tmp_unsorted = out_path.with_suffix(".tmp.csv")

        try:
            with open(tmp_unsorted, "w", newline="", encoding="utf-8") as tmp_f:
                writer = csv.writer(tmp_f, delimiter=self.sep)

                for filename, mapper in mappers.items():
                    csv_file = source_dir / filename
                    if not csv_file.exists():
                        continue

                    file_rows = 0
                    with open(csv_file, "r", encoding="utf-8", errors="ignore") as f:
                        reader = csv.DictReader(f, delimiter=self.sep)
                        for row in reader:
                            mapped = mapper(row)
                            if mapped:
                                writer.writerow(mapped)
                                file_rows += 1
                    total_rows += file_rows
                    self.logger.info(
                        f"[TIMELINE] {filename}: {file_rows} événements ajoutés",
                        header="INFO",
                        indentation=2,
                    )

            if total_rows == 0:
                if tmp_unsorted.exists():
                    tmp_unsorted.unlink()
                self.logger.warning("[TIMELINE] Aucun événement horodaté trouvé.", header="WARNING", indentation=1)
                return None

            self._sort_timeline(tmp_unsorted, out_path)
            self.logger.info(
                f"[TIMELINE] Timeline unifiée générée : {out_path} ({total_rows} événements)",
                header="FINISHED",
                indentation=1,
            )
            return out_path
        finally:
            if tmp_unsorted.exists():
                tmp_unsorted.unlink()

    def _sort_timeline(self, unsorted_path: Path, out_path: Path) -> None:
        """Sort the timeline file chronologically on DATE (col 1) and TIME (col 2)."""
        tmp_sorted = out_path.with_suffix(".sorted.tmp")
        try:
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            subprocess.run(
                ["sort", "-t", self.sep, "-k1,1", "-k2,2", "-o", str(tmp_sorted), str(unsorted_path)],
                env=env,
                check=True,
            )
            with open(out_path, "w", newline="", encoding="utf-8") as out_f:
                csv.writer(out_f, delimiter=self.sep).writerow(self.HEADER)
                with open(tmp_sorted, "r", encoding="utf-8", errors="ignore") as in_f:
                    for line in in_f:
                        out_f.write(line)
        except Exception:
            self._python_external_sort(unsorted_path, out_path)
        finally:
            if tmp_sorted.exists():
                tmp_sorted.unlink()

    def _python_external_sort(self, unsorted_path: Path, out_path: Path, chunk_size: int = 200_000) -> None:
        """Pure-Python external merge sort fallback for low memory usage."""
        def key_fn(line: str):
            parts = line.split(self.sep, 2)
            return (parts[0], parts[1] if len(parts) > 1 else "")

        chunk_files: List[Path] = []
        try:
            with open(unsorted_path, "r", encoding="utf-8", errors="ignore") as f:
                while True:
                    lines = list(self._take(f, chunk_size))
                    if not lines:
                        break
                    lines.sort(key=key_fn)
                    fd, tmp_name = tempfile.mkstemp(prefix="uac_tl_", suffix=".chunk", dir=str(out_path.parent))
                    os.close(fd)
                    p = Path(tmp_name)
                    p.write_text("".join(lines), encoding="utf-8")
                    chunk_files.append(p)

            handles = [open(p, "r", encoding="utf-8", errors="ignore") for p in chunk_files]
            try:
                with open(out_path, "w", newline="", encoding="utf-8") as out_f:
                    csv.writer(out_f, delimiter=self.sep).writerow(self.HEADER)
                    merged = heapq.merge(*handles, key=key_fn)
                    for line in merged:
                        out_f.write(line)
            finally:
                for h in handles:
                    h.close()
        finally:
            for p in chunk_files:
                if p.exists():
                    p.unlink()

    @staticmethod
    def _take(it: Iterable[str], n: int) -> Iterable[str]:
        for _ in range(n):
            try:
                yield next(it)
            except StopIteration:
                return

    @staticmethod
    def _format_ts(date_str: str, time_str: str) -> Optional[Tuple[str, str]]:
        d = (date_str or "").strip()
        if not _ISO_DATE_RE.match(d):
            return None
        t = (time_str or "").strip() or "00:00:00"
        return d, t

    def _map_bodyfile(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            r.get("DateType", "MACB"),
            "uac_bodyfile",
            f"uid:{r.get('UID', '')}",
            r.get("Filename", ""),
            f"inode={r.get('Inode', '')} mode={r.get('Mode', '')} size={r.get('Size', '')}",
        )

    def _map_process(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "Process Start",
            "uac_process",
            r.get("USER", ""),
            r.get("COMMAND", ""),
            f"pid={r.get('PID', '')} source={r.get('Source', '')}",
        )

    def _map_shell_history(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "Command Executed",
            f"uac_shell_{r.get('Shell', 'sh')}",
            r.get("User", ""),
            r.get("Command", ""),
            f"duration={r.get('Duration', '')}s",
        )

    def _map_auth_log(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"Auth ({r.get('EventCategory', 'other')})",
            "uac_auth_log",
            "",
            f"[{r.get('Service', '')}] {r.get('Message', '')}",
            f"host={r.get('Host', '')} pid={r.get('PID', '')} source={r.get('Source', '')}",
        )

    def _map_syslog(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "Syslog Event",
            "uac_syslog",
            "",
            f"[{r.get('Service', '')}] {r.get('Message', '')}",
            f"host={r.get('Host', '')} pid={r.get('PID', '')} source={r.get('Source', '')}",
        )

    def _map_kern_log(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "Kernel Event",
            "uac_kern_log",
            "",
            r.get("Message", ""),
            f"host={r.get('Host', '')} source={r.get('Source', '')}",
        )

    def _map_dpkg_log(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"Package {r.get('Action', '')}",
            "uac_dpkg_log",
            "",
            f"{r.get('Package', '')} ({r.get('OldVersion', '')} -> {r.get('NewVersion', '')})",
            f"source={r.get('Source', '')}",
        )

    def _map_apt_history(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"APT {r.get('Action', '')}",
            "uac_apt_history",
            r.get("RequestedBy", ""),
            r.get("Commandline", "") or r.get("Packages", ""),
            r.get("Packages", ""),
        )

    def _map_unattended(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"Unattended Upgrade ({r.get('Level', '')})",
            "uac_unattended_upgrades",
            "",
            r.get("Message", ""),
            f"source={r.get('Source', '')}",
        )

    def _map_alternatives(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "Alternatives Change",
            "uac_alternatives",
            "",
            r.get("Details", ""),
            f"source={r.get('Source', '')}",
        )

    def _map_apport(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "Application Crash",
            "uac_apport",
            "",
            r.get("Message", ""),
            f"pid={r.get('PID', '')} source={r.get('Source', '')}",
        )

    def _map_cups(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            "CUPS Request",
            "uac_cups_access",
            r.get("User", ""),
            f"{r.get('Method', '')} {r.get('URI', '')} -> {r.get('Status', '')}",
            f"client={r.get('ClientIP', '')} op={r.get('Operation', '')}",
        )

    def _map_cloud_init(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"Cloud-Init ({r.get('Module', '')})",
            "uac_cloud_init",
            "",
            r.get("Message", ""),
            f"level={r.get('Level', '')}",
        )

    def _map_utmp(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            r.get("RecordType", "UTMP"),
            f"uac_{r.get('Source', 'wtmp')}",
            r.get("User", ""),
            f"line={r.get('Line', '')} host={r.get('Host', '')}",
            f"ip={r.get('IP', '')} pid={r.get('PID', '')}",
        )

    def _map_audit_log(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        user = r.get("AUID") or r.get("UID") or ""
        return (
            ts[0],
            ts[1],
            f"Auditd ({r.get('Type', '')})",
            "uac_audit_log",
            user,
            f"exe={r.get('Exe', '')} comm={r.get('Comm', '')} res={r.get('Result', '')}",
            f"key={r.get('Key', '')} {r.get('Details', '')}".strip(),
        )

    def _map_journald(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"Journald (prio={r.get('Priority', '')})",
            "uac_journald",
            r.get("UID", ""),
            f"[{r.get('Unit') or r.get('Identifier', '')}] {r.get('Message', '')}",
            f"host={r.get('Host', '')} pid={r.get('PID', '')}",
        )

    def _map_user_artifact(self, r: Dict[str, str]):
        ts = self._format_ts(r.get("DATE", ""), r.get("TIME", ""))
        if not ts:
            return None
        return (
            ts[0],
            ts[1],
            f"User Artifact ({r.get('ArtifactType', '')})",
            "uac_user_artifacts",
            r.get("User", ""),
            r.get("Entry", ""),
            r.get("Details", ""),
        )
