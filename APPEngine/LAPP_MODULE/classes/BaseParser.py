import csv
import heapq
import json
import os
import subprocess
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Generator, Any, Dict, Tuple, List


class BaseParser(ABC):
    """
    Base class for all LAPP parsers.
    Parsers read raw UAC/Linux artifact data, normalize it, and yield (artifact_type, record) tuples.
    """

    def __init__(self, logger=None, separator="|"):
        self.logger = logger
        self.separator = separator

    @abstractmethod
    def parse(self, input_path: Path) -> Generator[Tuple[str, Any], None, None]:
        """
        Read the input file and yield tuples (artifact_type, dict_or_str).
        """
        pass


class CsvOutputSink:
    """
    Manages standardized writing to a pipe-separated CSV file and optional chronological sorting.
    """

    def __init__(self, output_path: Path, separator="|"):
        self.output_path = output_path
        self.separator = separator
        self.file = None
        self.writer = None
        self.fieldnames = None
        self.headers_written = False

    def write_record(self, record: Dict[str, Any]):
        if not self.file:
            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            self.file = open(self.output_path, "a", newline="", encoding="utf-8")

        if not self.headers_written and self.file.tell() == 0:
            self.fieldnames = list(record.keys())
            self.writer = csv.DictWriter(
                self.file, fieldnames=self.fieldnames, delimiter=self.separator, extrasaction="ignore"
            )
            self.writer.writeheader()
            self.headers_written = True
        elif not self.writer:
            self.fieldnames = list(record.keys())
            self.writer = csv.DictWriter(
                self.file, fieldnames=self.fieldnames, delimiter=self.separator, extrasaction="ignore"
            )

        self.writer.writerow(record)

    def close(self):
        if self.file:
            self.file.close()
            self.file = None
            self._sort_csv()

    def _sort_csv(self):
        """Sort generated CSV chronologically when DATE/TIME/TIMESTAMP columns are present."""
        if not self.output_path.exists():
            return

        try:
            with open(self.output_path, "r", encoding="utf-8", errors="ignore") as f:
                header_line = f.readline()
                if not header_line:
                    return
                fieldnames = next(csv.reader([header_line], delimiter=self.separator))

            upper_fields = {f.upper(): idx for idx, f in enumerate(fieldnames) if f}
            sort_indices: List[int] = []
            if "DATE" in upper_fields:
                sort_indices.append(upper_fields["DATE"])
            if "TIME" in upper_fields:
                sort_indices.append(upper_fields["TIME"])
            if not sort_indices and "TIMESTAMP" in upper_fields:
                sort_indices.append(upper_fields["TIMESTAMP"])

            if not sort_indices:
                return

            # Use external sort for large files (>50MB) to avoid loading millions of rows into RAM
            if self.output_path.stat().st_size > 50 * 1024 * 1024:
                self._external_sort_csv(header_line, sort_indices)
                return

            with open(self.output_path, "r", encoding="utf-8", errors="ignore") as f:
                reader = csv.DictReader(f, delimiter=self.separator)
                rows = list(reader)

            sort_cols = [fieldnames[i] for i in sort_indices]
            rows.sort(key=lambda row: tuple(row.get(c, "") for c in sort_cols))
            with open(self.output_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(
                    f, fieldnames=fieldnames, delimiter=self.separator, extrasaction="ignore"
                )
                writer.writeheader()
                writer.writerows(rows)
        except Exception:
            pass

    def _external_sort_csv(self, header_line: str, sort_indices: List[int]):
        """External chronological sort for large CSV files (>50MB)."""
        body_tmp = self.output_path.with_suffix(".body.tmp")
        sorted_tmp = self.output_path.with_suffix(".sorted.tmp")
        try:
            with open(self.output_path, "r", encoding="utf-8", errors="ignore") as src, \
                    open(body_tmp, "w", encoding="utf-8") as dst:
                src.readline()  # skip header
                for line in src:
                    dst.write(line)

            try:
                env = os.environ.copy()
                env["LC_ALL"] = "C"
                cmd = ["sort", "-t", self.separator]
                for idx in sort_indices:
                    col = idx + 1
                    cmd.extend(["-k", f"{col},{col}"])
                cmd.extend(["-o", str(sorted_tmp), str(body_tmp)])
                subprocess.run(cmd, env=env, check=True)
            except Exception:
                self._python_external_sort(body_tmp, sorted_tmp, sort_indices)

            with open(self.output_path, "w", encoding="utf-8") as out_f, \
                    open(sorted_tmp, "r", encoding="utf-8", errors="ignore") as in_f:
                out_f.write(header_line if header_line.endswith("\n") else header_line + "\n")
                for line in in_f:
                    out_f.write(line)
        finally:
            for p in (body_tmp, sorted_tmp):
                if p.exists():
                    p.unlink()

    def _python_external_sort(self, body_tmp: Path, sorted_tmp: Path, sort_indices: List[int], chunk_size: int = 200_000):
        """Pure-Python external merge sort fallback."""
        def key_fn(line: str):
            parts = line.split(self.separator)
            return tuple(parts[i] if i < len(parts) else "" for i in sort_indices)

        chunk_files: List[Path] = []
        try:
            with open(body_tmp, "r", encoding="utf-8", errors="ignore") as f:
                while True:
                    lines = []
                    for _ in range(chunk_size):
                        ln = f.readline()
                        if not ln:
                            break
                        lines.append(ln)
                    if not lines:
                        break
                    lines.sort(key=key_fn)
                    fd, tmp_name = tempfile.mkstemp(prefix="csv_sort_", suffix=".chunk", dir=str(self.output_path.parent))
                    os.close(fd)
                    p = Path(tmp_name)
                    p.write_text("".join(lines), encoding="utf-8")
                    chunk_files.append(p)

            handles = [open(p, "r", encoding="utf-8", errors="ignore") for p in chunk_files]
            try:
                with open(sorted_tmp, "w", encoding="utf-8") as out_f:
                    for line in heapq.merge(*handles, key=key_fn):
                        out_f.write(line)
            finally:
                for h in handles:
                    h.close()
        finally:
            for p in chunk_files:
                if p.exists():
                    p.unlink()


class JsonlOutputSink:
    """
    Manages standardized writing to a JSONL (JSON Lines) file.
    """

    def __init__(self, output_path: Path):
        self.output_path = output_path
        self.file = None

    def write_record(self, record: Dict[str, Any]):
        if not self.file:
            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            self.file = open(self.output_path, "a", encoding="utf-8")

        self.file.write(json.dumps(record, ensure_ascii=False) + "\n")

    def close(self):
        if self.file:
            self.file.close()
            self.file = None


class TextOutputSink:
    """
    Manages writing raw text lines.
    """

    def __init__(self, output_path: Path):
        self.output_path = output_path
        self.file = None

    def write_record(self, record: str):
        if not self.file:
            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            self.file = open(self.output_path, "a", encoding="utf-8")

        self.file.write(record + "\n")

    def close(self):
        if self.file:
            self.file.close()
            self.file = None
