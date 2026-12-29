"""
Builds `parsed/parsed_for_ia/` from `parsed/parsed_for_human/` and `parsed/timeline/`
for both Windows (DFIR-ORC / KAPE) and Linux (UAC) runs.

Outputs inside `<machine_dir>/parsed/parsed_for_ia/`:
  - `host_summary.json`          : Pre-extracted OS, users, network & high-signal security highlights
  - `schema_catalog.json`        : Artifact inventory (row counts, columns, real min/max dates, tiers)
  - `timeline_buckets.json`      : Daily/source event distribution (dates >= 2000-01-01)
  - `high_signal_timeline.jsonl` : Chronological, low-noise JSONL timeline for Stage 2 correlation
  - `artifacts/*.jsonl`          : Clean, single-line normalized JSONL for DuckDB / LLM Stage 1 triage
  Note: Heavy bulk CSVs (> 20 MB: MFT, Hive, USN, Syslog, Journald, Bodyfile) are indexed in
  `schema_catalog.json` pointing to `../parsed_for_human/*.csv` so DuckDB queries them directly
  without duplicating multi-gigabyte files.
"""

import argparse
import csv
import heapq
import json
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    csv.field_size_limit(10 * 1024 * 1024)
except OverflowError:
    csv.field_size_limit(1024 * 1024)

_BULK_THRESHOLD_BYTES = 20 * 1024 * 1024
_BULK_STEMS = {
    "ogre_mft",
    "ogre_hive",
    "ogre_usninfo",
    "usnjrnl_kape",
    "iis_access",
    "uac_bodyfile",
    "uac_syslog",
    "uac_journald",
    "handles_parsed",
}
_SKIP_ARTIFACTS = {"small_timeline"}

_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?))?")
_DOCKER_WORK_PREFIX_RE = re.compile(r"^/python-docker/shared_files/work/[^/]+/[^/]+/(?:extracted/(?:extracted_raw/|[^/]+__[^/]+/)?|parsed/)")
_NOISE_PATH_RE = re.compile(
    r"(\\windows\\winsxs\\|\\windows\\servicing\\|\\windows\\installer\\|\\windows\\assembly\\|"
    r"/var/lib/docker/overlay2/|/usr/share/|/usr/lib/firmware|/snap/|/proc/)",
    re.IGNORECASE,
)
_HIGH_SIGNAL_PATH_RE = re.compile(
    r"(\\users\\|\\programdata\\|\\temp\\|\\downloads\\|\\appdata\\|\\tasks\\|\\inetpub\\|"
    r"/tmp/|/dev/shm/|/home/|/root/|/etc/|/var/spool/cron|\.ps1|\.exe|\.dll|\.bat|\.vbs|\.sh)",
    re.IGNORECASE,
)
_SUSPICIOUS_CMD_RE = re.compile(
    r"(curl|wget|nc\b|ncat|netcat|socat|base64|python[23]?\s+-c|perl\s+-e|bash\s+-i|/dev/tcp|"
    r"chmod\s+\+x|powershell|iex\b|invoke-expression|encodedcommand|-enc\b|certutil|bitsadmin|"
    r"mshta|rundll32|regsvr32|whoami|mimikatz|procdump|lsass|/tmp/|/dev/shm/)",
    re.IGNORECASE,
)


def _clean_text(val: Any, max_len: int = 1600) -> str:
    if val is None:
        return ""
    s = str(val).replace("\ufeff", "").replace("\x00", "")
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").strip()
    if s.startswith('"""') and s.endswith('"""') and len(s) >= 6:
        s = s[3:-3].strip()
    elif len(s) >= 2 and s[0] == '"' and s[-1] == '"' and '"' not in s[1:-1]:
        s = s[1:-1].strip()
    if _DOCKER_WORK_PREFIX_RE.match(s):
        s = _DOCKER_WORK_PREFIX_RE.sub("", s)
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def _normalize_header(fieldnames: List[str], stem: str) -> List[str]:
    cleaned: List[str] = []
    seen: Dict[str, int] = {}
    for idx, col in enumerate(fieldnames):
        c = _clean_text(col, max_len=120)
        low = c.lower()
        if low == "date":
            c = "DATE"
        elif low == "time":
            c = "TIME"
        elif low in ("timestamp", "datetime") and idx == 0:
            c = "TIMESTAMP"
        if not c:
            c = f"col_{idx}"
        if c in seen:
            seen[c] += 1
            c = f"{c}_{seen[c]}"
        else:
            seen[c] = 1
        cleaned.append(c)
    return cleaned


def _extract_date_time(rec: Dict[str, str]) -> Tuple[str, str]:
    d_raw = rec.get("DATE", "")
    t_raw = rec.get("TIME", "")
    if d_raw:
        m = _DATE_PREFIX_RE.match(d_raw)
        if m:
            date_part = m.group(1)
            time_part = t_raw or m.group(2) or "00:00:00"
            m_t = re.match(r"^(\d{2}:\d{2}:\d{2})", time_part)
            return date_part, (m_t.group(1) if m_t else "00:00:00")
    ts_raw = rec.get("TIMESTAMP", "") or rec.get("timestamp", "")
    if ts_raw:
        m = _DATE_PREFIX_RE.match(ts_raw)
        if m:
            return m.group(1), (m.group(2) or "00:00:00")[:8]
    return "", ""


def _build_summary_line(rec: Dict[str, str], source: str) -> str:
    skip = {"DATE", "TIME", "TIMESTAMP", "Source", "SourceFile", "SourceLog"}
    parts: List[str] = []
    for k, v in rec.items():
        if k in skip or not v or v == "-":
            continue
        parts.append(f"{k}={v}")
        if len(parts) >= 6:
            break
    summary = " | ".join(parts)
    if len(summary) > 420:
        summary = summary[:417] + "..."
    return summary or source


def _infer_user(rec: Dict[str, str]) -> str:
    for k in (
        "User", "Username", "related_user", "target_user_name", "subject_user_name",
        "TargetUserName", "user_name", "UserId", "AUID", "UID", "RequestedBy",
    ):
        v = rec.get(k, "")
        if v and v != "-":
            return v
    return ""


def _should_include_in_high_signal(stem: str, date_s: str, rec: Dict[str, str], summary: str) -> bool:
    if not date_s or date_s < "2000-01-01" or date_s > "2100-01-01":
        return False

    if stem in {"ogre_mft", "ogre_usninfo", "usnjrnl_kape", "uac_bodyfile"}:
        path_val = rec.get("FilePath") or rec.get("file_path") or rec.get("Filename") or rec.get("FileName") or ""
        if not path_val or _NOISE_PATH_RE.search(path_val):
            return False
        if stem == "ogre_mft":
            if rec.get("DateType") not in ("Created", "Modified"):
                return False
        return bool(_HIGH_SIGNAL_PATH_RE.search(path_val))

    if stem == "ogre_hive":
        return False  # Too noisy row-by-row; specialized registry CSVs cover persistence/user activity

    if stem in {"uac_syslog", "uac_journald"}:
        if stem == "uac_journald":
            prio = rec.get("Priority", "")
            svc = f"{rec.get('Unit', '')} {rec.get('Identifier', '')}"
            if prio in ("0", "1", "2", "3") or re.search(r"ssh|sudo|pam|cron|docker|audit|user", svc, re.I):
                return True
            return False
        return bool(_SUSPICIOUS_CMD_RE.search(summary) or re.search(r"error|fail|sudo|ssh|cron|session", summary, re.I))

    if stem in {"ogre_clsid", "ogre_x509_cert", "ogre_subject_interface_package", "ogre_backup_exclude"}:
        return False

    return True


def _external_sort_ts_jsonl(unsorted_tsv: Path, final_jsonl: Path) -> None:
    sorted_tsv = final_jsonl.with_suffix(".sorted.tmp")
    try:
        try:
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            subprocess.run(["sort", "-t", "\t", "-k1,1", "-o", str(sorted_tsv), str(unsorted_tsv)], env=env, check=True)
        except Exception:
            chunk_files: List[Path] = []
            try:
                with open(unsorted_tsv, "r", encoding="utf-8", errors="ignore") as f:
                    while True:
                        lines = [ln for _, ln in zip(range(150_000), f)]
                        if not lines:
                            break
                        lines.sort(key=lambda ln: ln.split("\t", 1)[0])
                        fd, tmp_name = tempfile.mkstemp(prefix="ia_tl_", suffix=".chunk", dir=str(final_jsonl.parent))
                        os.close(fd)
                        p = Path(tmp_name)
                        p.write_text("".join(lines), encoding="utf-8")
                        chunk_files.append(p)
                handles = [open(p, "r", encoding="utf-8", errors="ignore") for p in chunk_files]
                try:
                    with open(sorted_tsv, "w", encoding="utf-8") as out_f:
                        for ln in heapq.merge(*handles, key=lambda ln: ln.split("\t", 1)[0]):
                            out_f.write(ln)
                finally:
                    for h in handles:
                        h.close()
            finally:
                for p in chunk_files:
                    if p.exists():
                        p.unlink()

        with open(sorted_tsv, "r", encoding="utf-8", errors="ignore") as src, \
                open(final_jsonl, "w", encoding="utf-8") as dst:
            for line in src:
                if "\t" in line:
                    dst.write(line.split("\t", 1)[1])
    finally:
        for p in (unsorted_tsv, sorted_tsv):
            if p.exists():
                p.unlink()


class _SummaryAccumulator:
    """Builds a compact deterministic `host_summary.json` while streaming CSV rows."""

    def __init__(self, machine_dir: Path):
        self.platform = "unknown"
        self.host: Dict[str, Any] = {"machine_dir": machine_dir.name}
        self.users: List[Dict[str, Any]] = []
        self.groups: List[Dict[str, Any]] = []
        self.network: Dict[str, Any] = {"listening_or_active": [], "interfaces": [], "arp_neighbors": [], "firewall": []}
        self.highlights: Dict[str, Any] = defaultdict(list)
        self.counters: Dict[str, Counter] = defaultdict(Counter)

    def observe(self, stem: str, rec: Dict[str, str]) -> None:
        if stem.startswith("uac_"):
            self.platform = "linux"
        elif stem in ("4624", "4688", "ogre_mft", "ogre_reg_systeminfo", "systeminfo"):
            if self.platform == "unknown":
                self.platform = "windows"

        # Windows context & highlights
        if stem == "systeminfo" and not self.host.get("os_name"):
            for k in ("Host Name", "OS Name", "OS Version", "Domain", "System Boot Time"):
                if rec.get(k):
                    self.host[k.lower().replace(" ", "_")] = rec[k]
        elif stem == "ogre_reg_systeminfo" and not self.host.get("product_name"):
            self.host["reg_systeminfo"] = rec.get("description") or rec.get("additional_description", "")
        elif stem == "ad_computers" and len(self.highlights["ad_computers"]) < 25:
            self.highlights["ad_computers"].append(rec)
        elif stem == "user_modification" and len(self.highlights["user_modifications"]) < 30:
            self.highlights["user_modifications"].append(rec)
        elif stem == "windefender_1117" and len(self.highlights["defender_alerts"]) < 30:
            self.highlights["defender_alerts"].append(rec)
        elif stem == "windefender_logs":
            msg = rec.get("Message", "")
            if any(w in msg.lower() for w in ("threat", "detect", "quarantine", "exclusion", "block", "malware")) and len(self.highlights["defender_log_hits"]) < 25:
                self.highlights["defender_log_hits"].append(rec)
        elif stem == "7045" and len(self.highlights["new_services_7045"]) < 40:
            self.highlights["new_services_7045"].append(rec)
        elif stem == "4625":
            self.counters["4625_users"][rec.get("target_user_name") or "-"] += 1
            self.counters["4625_ips"][rec.get("ip_address") or "-"] += 1
        elif stem == "4624":
            ip = rec.get("ip_address", "")
            if ip and ip not in ("-", "127.0.0.1", "::1"):
                self.counters["4624_remote_ips"][f"{rec.get('target_user_name', '')}@{ip} (type={rec.get('logon_type', '')})"] += 1
        elif stem == "remote_rdp" and len(self.highlights["remote_rdp"]) < 30:
            self.highlights["remote_rdp"].append(rec)
        elif stem == "wmi_eventconsumer_parsed" and len(self.highlights["wmi_consumers"]) < 25:
            self.highlights["wmi_consumers"].append(rec)
        elif stem == "powershell_console_history" and len(self.highlights["powershell_history"]) < 50:
            self.highlights["powershell_history"].append(rec)
        elif stem == "ogre_browser_download_history" and len(self.highlights["browser_downloads"]) < 30:
            self.highlights["browser_downloads"].append(rec)
        elif stem == "scheduled_tasks_xml":
            author = (rec.get("Author") or "").lower()
            cmd = rec.get("Command") or ""
            if cmd and "microsoft" not in author and len(self.highlights["custom_scheduled_tasks"]) < 30:
                self.highlights["custom_scheduled_tasks"].append(rec)
        elif stem == "autoruns":
            img = (rec.get("Image Path") or "").lower()
            if img and "microsoft" not in img and "windows\\system32" not in img and len(self.highlights["notable_autoruns"]) < 30:
                self.highlights["notable_autoruns"].append(rec)
        elif stem == "iis_suspicious" and len(self.highlights["iis_suspicious"]) < 40:
            self.highlights["iis_suspicious"].append(rec)
        elif stem == "textlogs_hosts" and len(self.highlights["hosts_entries"]) < 30:
            self.highlights["hosts_entries"].append(rec)
        elif stem in ("tcpvcon_parsed", "netstat_parsed"):
            state = (rec.get("State") or "").upper()
            if state in ("LISTENING", "ESTABLISHED", "LISTEN") and len(self.network["listening_or_active"]) < 40:
                self.network["listening_or_active"].append(rec)

        # Linux context & highlights
        elif stem == "uac_system_info":
            if rec.get("Key"):
                self.host[rec["Key"]] = rec.get("Value", "")
        elif stem == "uac_users":
            shell = rec.get("Shell", "")
            uid = rec.get("UID", "")
            if uid == "0" or (uid.isdigit() and int(uid) >= 1000) or not shell.endswith(("nologin", "false")):
                if len(self.users) < 40:
                    self.users.append(rec)
        elif stem == "uac_groups" and len(self.groups) < 40:
            if rec.get("Members") or rec.get("GroupName") in ("root", "sudo", "wheel", "adm", "docker"):
                self.groups.append(rec)
        elif stem == "uac_network_interfaces" and len(self.network["interfaces"]) < 25:
            self.network["interfaces"].append(rec)
        elif stem == "uac_network_connections":
            if rec.get("State") in ("LISTEN", "ESTAB") and len(self.network["listening_or_active"]) < 40:
                self.network["listening_or_active"].append(rec)
        elif stem == "uac_arp_neighbors" and len(self.network["arp_neighbors"]) < 25:
            self.network["arp_neighbors"].append(rec)
        elif stem == "uac_firewall_rules" and rec.get("Chain") == "STATUS" and len(self.network["firewall"]) < 10:
            self.network["firewall"].append(rec)
        elif stem == "uac_persistence":
            mech = (rec.get("Mechanism") or "").lower()
            tgt = (rec.get("TargetOrCommand") or "").lower()
            is_high = (
                "hidden pid" in mech or "taint" in mech or "preload" in mech
                or "sudoers" in mech or "pam" in mech or "ssh" in mech
                or "cron" in mech or "docker" in mech or "core_pattern" in mech
                or "/tmp" in tgt or "/dev/shm" in tgt
            )
            if is_high and len(self.highlights["linux_persistence_high"]) < 50:
                self.highlights["linux_persistence_high"].append(rec)
        elif stem == "uac_ssh_authorized_keys" and len(self.highlights["ssh_authorized_keys"]) < 30:
            self.highlights["ssh_authorized_keys"].append(rec)
        elif stem == "uac_ssh_known_hosts" and len(self.highlights["ssh_known_hosts"]) < 30:
            self.highlights["ssh_known_hosts"].append(rec)
        elif stem == "uac_shell_history":
            cmd = rec.get("Command", "")
            if _SUSPICIOUS_CMD_RE.search(cmd) and len(self.highlights["suspicious_shell_history"]) < 40:
                self.highlights["suspicious_shell_history"].append(rec)
        elif stem == "uac_auth_logs":
            cat = rec.get("EventCategory", "")
            if cat in ("auth_failure", "ssh", "sudo", "user_mgmt"):
                self.counters["uac_auth_categories"][cat] += 1
                if cat in ("auth_failure", "user_mgmt") and len(self.highlights["uac_auth_critical"]) < 30:
                    self.highlights["uac_auth_critical"].append(rec)
        elif stem == "uac_logins" and len(self.highlights["uac_logins"]) < 30:
            self.highlights["uac_logins"].append(rec)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "platform": self.platform,
            "host": self.host,
            "notable_users": self.users,
            "notable_groups": self.groups,
            "network": self.network,
            "security_highlights": dict(self.highlights),
            "activity_counters": {k: dict(v.most_common(15)) for k, v in self.counters.items()},
        }


def _iter_clean_csv_rows(csv_path: Path, separator: str, stem: str) -> Tuple[List[str], Iterable[Dict[str, str]]]:
    with open(csv_path, "r", encoding="utf-8-sig", errors="ignore") as f:
        reader = csv.reader(f, delimiter=separator)
        raw_header = next(reader, None)
        if not raw_header:
            return [], []

    header = _normalize_header(raw_header, stem)
    is_netstat = stem == "netstat_parsed" and all(c.startswith("Col_") or c.startswith("col_") for c in header)
    if is_netstat:
        header = ["Protocol", "LocalAddress", "ForeignAddress", "State", "PID"]

    expect_date_col0 = len(header) > 0 and header[0] == "DATE"

    def _gen() -> Iterable[Dict[str, str]]:
        with open(csv_path, "r", encoding="utf-8-sig", errors="ignore") as f:
            reader = csv.reader(f, delimiter=separator)
            next(reader, None)  # skip header
            for row in reader:
                if not row:
                    continue
                if is_netstat:
                    proto = _clean_text(row[0] if len(row) > 0 else "", 24).upper()
                    if proto not in ("TCP", "UDP"):
                        continue
                    yield {
                        "Protocol": proto,
                        "LocalAddress": _clean_text(row[1] if len(row) > 1 else "", 120),
                        "ForeignAddress": _clean_text(row[2] if len(row) > 2 else "", 120),
                        "State": _clean_text(row[3] if len(row) > 3 else "", 32) if proto == "TCP" else "",
                        "PID": _clean_text(row[4] if len(row) > 4 else (row[3] if proto == "UDP" and len(row) > 3 else ""), 24),
                    }
                    continue

                # Skip corrupted multiline fragment rows that lack expected leading columns
                if len(row) < max(1, len(header) // 2):
                    if expect_date_col0 and not _DATE_PREFIX_RE.match(_clean_text(row[0], 32)):
                        continue

                rec: Dict[str, str] = {}
                for i, col_name in enumerate(header):
                    val = _clean_text(row[i], max_len=600 if stem == "ogre_hive" else 1600) if i < len(row) else ""
                    if val:
                        rec[col_name] = val
                if rec:
                    yield rec

    return header, _gen()


def build_parsed_for_ia(machine_dir: Path, separator: str = "|", logger=None) -> Dict[str, Any]:
    """
    Generate `parsed/parsed_for_ia/` from a completed WAPP or LAPP parsed directory.
    """
    machine_dir = Path(machine_dir)
    parsed_dir = machine_dir / "parsed"
    human_dir = parsed_dir / "parsed_for_human"
    timeline_dir = parsed_dir / "timeline"
    ia_dir = parsed_dir / "parsed_for_ia"
    artifacts_dir = ia_dir / "artifacts"

    ia_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # Clear previous AI JSONLs (including any old bulk/ folder) to avoid stale files
    for old_f in artifacts_dir.glob("*.jsonl"):
        old_f.unlink()
    old_bulk = ia_dir / "bulk"
    if old_bulk.exists():
        for old_f in old_bulk.glob("*.jsonl"):
            old_f.unlink()
        try:
            old_bulk.rmdir()
        except OSError:
            pass

    if logger:
        logger.info(f"[AI_EXPORT] Building parsed_for_ia in {ia_dir}", header="START")

    summary_acc = _SummaryAccumulator(machine_dir)
    catalog: List[Dict[str, Any]] = []
    buckets: Dict[str, Counter] = defaultdict(Counter)

    unsorted_tl_tsv = ia_dir / "_high_signal_unsorted.tsv"
    tl_count = 0

    with open(unsorted_tl_tsv, "w", encoding="utf-8") as tl_tmp:
        if human_dir.exists():
            for csv_path in sorted(human_dir.glob("*.csv")):
                stem = csv_path.stem
                if stem in _SKIP_ARTIFACTS:
                    continue

                header, rows_iter = _iter_clean_csv_rows(csv_path, separator, stem)
                if not header:
                    continue

                file_size = csv_path.stat().st_size
                is_bulk = (stem in _BULK_STEMS) or (file_size > _BULK_THRESHOLD_BYTES)
                tier = "bulk" if is_bulk else "artifacts"
                out_jsonl = None if is_bulk else (artifacts_dir / f"{stem}.jsonl")

                row_count = 0
                min_date = ""
                max_date = ""

                out_f = open(out_jsonl, "w", encoding="utf-8") if out_jsonl else None
                try:
                    for rec in rows_iter:
                        row_count += 1
                        if out_f is not None:
                            out_f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        summary_acc.observe(stem, rec)

                        d_str, t_str = _extract_date_time(rec)
                        if d_str and "2000-01-01" <= d_str <= "2100-01-01":
                            if not min_date or d_str < min_date:
                                min_date = d_str
                            if not max_date or d_str > max_date:
                                max_date = d_str

                            summary_line = _build_summary_line(rec, stem)
                            if _should_include_in_high_signal(stem, d_str, rec, summary_line):
                                ts_iso = f"{d_str}T{t_str or '00:00:00'}"
                                tl_obj: Dict[str, Any] = {
                                    "ts": ts_iso,
                                    "date": d_str,
                                    "time": t_str or "00:00:00",
                                    "source": stem,
                                }
                                usr = _infer_user(rec)
                                if usr:
                                    tl_obj["user"] = usr
                                tl_obj["summary"] = summary_line
                                tl_tmp.write(f"{ts_iso}\t{json.dumps(tl_obj, ensure_ascii=False)}\n")
                                buckets[d_str][stem] += 1
                                tl_count += 1
                finally:
                    if out_f is not None:
                        out_f.close()

                if row_count == 0:
                    if out_jsonl:
                        out_jsonl.unlink(missing_ok=True)
                    continue

                catalog.append({
                    "name": stem,
                    "file": f"../parsed_for_human/{csv_path.name}" if is_bulk else f"artifacts/{out_jsonl.name}",
                    "tier": tier,
                    "row_count": row_count,
                    "size_bytes": file_size if is_bulk else out_jsonl.stat().st_size,
                    "columns": header,
                    "min_date": min_date,
                    "max_date": max_date,
                })

    high_signal_tl = ia_dir / "high_signal_timeline.jsonl"
    _external_sort_ts_jsonl(unsorted_tl_tsv, high_signal_tl)

    timeline_files_meta = []
    if timeline_dir.exists():
        for tl_f in sorted(timeline_dir.glob("*.csv")):
            timeline_files_meta.append({"name": tl_f.name, "size_bytes": tl_f.stat().st_size})

    schema_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "machine_dir": machine_dir.name,
        "high_signal_timeline": {
            "file": "high_signal_timeline.jsonl",
            "row_count": tl_count,
            "size_bytes": high_signal_tl.stat().st_size if high_signal_tl.exists() else 0,
        },
        "raw_timelines": timeline_files_meta,
        "artifacts": catalog,
    }
    buckets_payload = {
        day: {"total": sum(cnt.values()), "top_sources": dict(cnt.most_common(10))}
        for day, cnt in sorted(buckets.items())
    }

    (ia_dir / "host_summary.json").write_text(
        json.dumps(summary_acc.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (ia_dir / "schema_catalog.json").write_text(
        json.dumps(schema_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (ia_dir / "timeline_buckets.json").write_text(
        json.dumps(buckets_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    if logger:
        logger.info(
            f"[AI_EXPORT] Completed: {len(catalog)} artifacts exported, {tl_count} high-signal timeline events.",
            header="FINISHED",
        )

    return {
        "ia_dir": str(ia_dir),
        "artifacts_count": len(catalog),
        "high_signal_events": tl_count,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Build parsed/parsed_for_ia/ from an existing WFAPP/LAPP machine directory.")
    ap.add_argument("machine_dir", help="Path to <case>/<machine_timestamp> directory")
    ap.add_argument("-s", "--separator", default="|", help="Source CSV delimiter (default: |)")
    args = ap.parse_args()
    res = build_parsed_for_ia(Path(args.machine_dir), separator=args.separator)
    print(json.dumps(res, indent=2))
