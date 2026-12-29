import csv
import heapq
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ...classes.BasePostProcessor import BasePostProcessor
from ...classes.Registry import register_postprocessor

_ISO_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

try:
    csv.field_size_limit(10 * 1024 * 1024)
except OverflowError:
    csv.field_size_limit(1024 * 1024)


@register_postprocessor('create_timeline')
class CreateTimelinePostProcessor(BasePostProcessor):
    """
    Merges all timestamped CSV files in parsed_for_human/ into a unified,
    chronologically sorted small_timeline.csv with an ArtifactType column.
    """
    recommended = True
    importance = "Highly recommended"
    speed = "Fast"

    priority = 2
    requires = ['clean_duplicates']
    default_enabled = True

    HEADER = ["DATE", "TIME", "ArtifactType", "Details"]

    @staticmethod
    def _extract_date_time(row: Dict[str, str], date_col: Optional[str], time_col: Optional[str], ts_col: Optional[str]) -> Tuple[str, str]:
        if date_col:
            d_raw = (row.get(date_col) or "").strip()
            if not d_raw or d_raw == "-":
                return "", ""
            m = _ISO_DATE_PREFIX_RE.match(d_raw)
            if m:
                return m.group(1), m.group(2)
            if _DATE_ONLY_RE.match(d_raw):
                t_raw = (row.get(time_col) or "").strip() if time_col else ""
                if t_raw == "-":
                    t_raw = ""
                return d_raw, t_raw or "00:00:00"
            return "", ""

        if ts_col:
            ts_raw = (row.get(ts_col) or "").strip()
            if not ts_raw or ts_raw == "-":
                return "", ""
            m = _ISO_DATE_PREFIX_RE.match(ts_raw)
            if m:
                return m.group(1), m.group(2)
            if _DATE_ONLY_RE.match(ts_raw):
                return ts_raw, "00:00:00"
            return "", ""

        return "", ""

    @staticmethod
    def _find_time_columns(fieldnames: List[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        upper_map = {f.upper(): f for f in fieldnames if f}
        date_col = upper_map.get("DATE")
        time_col = upper_map.get("TIME")
        ts_col = None

        if not date_col:
            for key in ("TIMESTAMP", "DATETIME", "LASTWRITTEN", "LAST_WRITTEN", "CREATION_DATE"):
                if key in upper_map:
                    ts_col = upper_map[key]
                    break
            if not ts_col:
                for f in fieldnames:
                    fl = (f or "").lower()
                    if any(tok in fl for tok in ("date", "time", "timestamp", "lastwritten")):
                        ts_col = f
                        break

        return date_col, time_col, ts_col

    def run(self) -> None:
        self.logger.info("[CREATING][TIMELINE] Building small_timeline.csv...", header="START")
        sep = self.context.separator
        timeline_path = self.context.result_parsed_dir / "small_timeline.csv"
        tmp_unsorted = self.context.result_parsed_dir / "small_timeline.tmp.csv"
        total_rows = 0

        try:
            with open(tmp_unsorted, "w", newline="", encoding="utf-8") as tmp_f:
                writer = csv.writer(tmp_f, delimiter=sep)

                for file_path in sorted(self.context.result_parsed_dir.rglob("*.csv")):
                    if file_path.name in ("small_timeline.csv", "small_timeline.tmp.csv", "small_timeline.sorted.tmp", "iis_access.csv"):
                        continue

                    artifact_type = file_path.stem
                    try:
                        with file_path.open("r", newline="", encoding="utf-8", errors="ignore") as f:
                            reader = csv.DictReader(f, delimiter=sep)
                            fieldnames = reader.fieldnames or []
                            if not fieldnames:
                                continue

                            date_col, time_col, ts_col = self._find_time_columns(fieldnames)
                            if not date_col and not ts_col:
                                self.logger.info(f"[TIMELINE][EXCLUDED] Skipping CSV without timestamp column: {file_path.name}")
                                continue

                            skip_cols = {c for c in (date_col, time_col, ts_col) if c}
                            keep_cols = [c for c in fieldnames if c and c not in skip_cols]

                            file_rows = 0
                            for row in reader:
                                d_str, t_str = self._extract_date_time(row, date_col, time_col, ts_col)
                                if not d_str:
                                    continue

                                values = [
                                    (row.get(c) or "").replace("\r", " ").replace("\n", " ").replace(sep, " ").strip()
                                    for c in keep_cols
                                ]
                                writer.writerow([d_str, t_str, artifact_type, *values])
                                file_rows += 1

                            total_rows += file_rows
                            self.logger.info(f"[TIMELINE] {file_path.name}: {file_rows} rows added", header="INFO", indentation=1)
                    except Exception as e:
                        self.logger.warning(f"[TIMELINE] Error reading {file_path.name}: {e}", header="WARNING")

            if total_rows == 0:
                self.logger.info("[CREATING][TIMELINE] No timestamped rows found.", header="INFO")
                return

            self._sort_timeline(tmp_unsorted, timeline_path, sep)
            self.logger.info(f"[CREATING][TIMELINE] small_timeline.csv generated ({total_rows} rows)", header="FINISHED")
        finally:
            if tmp_unsorted.exists():
                tmp_unsorted.unlink()

    def _sort_timeline(self, unsorted_path: Path, out_path: Path, sep: str) -> None:
        sorted_tmp = out_path.with_suffix(".sorted.tmp")
        try:
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            subprocess.run(
                ["sort", "-t", sep, "-k1,1", "-k2,2", "-o", str(sorted_tmp), str(unsorted_path)],
                env=env,
                check=True,
            )
            with open(out_path, "w", newline="", encoding="utf-8") as out_f, \
                    open(sorted_tmp, "r", encoding="utf-8", errors="ignore") as in_f:
                csv.writer(out_f, delimiter=sep).writerow(self.HEADER)
                for line in in_f:
                    out_f.write(line)
        except Exception:
            self._python_external_sort(unsorted_path, out_path, sep)
        finally:
            if sorted_tmp.exists():
                sorted_tmp.unlink()

    def _python_external_sort(self, unsorted_path: Path, out_path: Path, sep: str, chunk_size: int = 200_000) -> None:
        def key_fn(line: str):
            parts = line.split(sep, 2)
            return (parts[0], parts[1] if len(parts) > 1 else "")

        chunk_files: List[Path] = []
        try:
            with open(unsorted_path, "r", encoding="utf-8", errors="ignore") as f:
                while True:
                    lines = [ln for _, ln in zip(range(chunk_size), f)]
                    if not lines:
                        break
                    lines.sort(key=key_fn)
                    fd, tmp_name = tempfile.mkstemp(prefix="small_tl_", suffix=".chunk", dir=str(out_path.parent))
                    os.close(fd)
                    p = Path(tmp_name)
                    p.write_text("".join(lines), encoding="utf-8")
                    chunk_files.append(p)

            handles = [open(p, "r", encoding="utf-8", errors="ignore") for p in chunk_files]
            try:
                with open(out_path, "w", newline="", encoding="utf-8") as out_f:
                    csv.writer(out_f, delimiter=sep).writerow(self.HEADER)
                    for line in heapq.merge(*handles, key=key_fn):
                        out_f.write(line)
            finally:
                for h in handles:
                    h.close()
        finally:
            for p in chunk_files:
                if p.exists():
                    p.unlink()
