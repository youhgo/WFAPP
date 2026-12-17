import csv
import heapq
import json
import os
import subprocess
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Generator, Any, Dict, Tuple, List


def _external_sort_csv_file(output_path: Path, separator: str, header_line: str, sort_indices: List[int]) -> None:
    """External chronological sort for large CSV files (>50MB) to prevent OOM."""
    body_tmp = output_path.with_suffix(".body.tmp")
    sorted_tmp = output_path.with_suffix(".sorted.tmp")
    try:
        with open(output_path, "r", encoding="utf-8", errors="ignore") as src, \
                open(body_tmp, "w", encoding="utf-8") as dst:
            src.readline()
            for line in src:
                dst.write(line)

        try:
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            cmd = ["sort", "-t", separator]
            for idx in sort_indices:
                col = idx + 1
                cmd.extend(["-k", f"{col},{col}"])
            cmd.extend(["-o", str(sorted_tmp), str(body_tmp)])
            subprocess.run(cmd, env=env, check=True)
        except Exception:
            def key_fn(line: str):
                parts = line.split(separator)
                return tuple(parts[i] if i < len(parts) else "" for i in sort_indices)

            chunk_files: List[Path] = []
            try:
                with open(body_tmp, "r", encoding="utf-8", errors="ignore") as f:
                    while True:
                        lines = [ln for _, ln in zip(range(200_000), f)]
                        if not lines:
                            break
                        lines.sort(key=key_fn)
                        fd, tmp_name = tempfile.mkstemp(prefix="wapp_sort_", suffix=".chunk", dir=str(output_path.parent))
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

        with open(output_path, "w", encoding="utf-8") as out_f, \
                open(sorted_tmp, "r", encoding="utf-8", errors="ignore") as in_f:
            out_f.write(header_line if header_line.endswith("\n") else header_line + "\n")
            for line in in_f:
                out_f.write(line)
    finally:
        for p in (body_tmp, sorted_tmp):
            if p.exists():
                p.unlink()


def _sort_csv_file(output_path: Path, separator: str) -> None:
    """Sort generated CSV chronologically by DATE/TIME/TIMESTAMP, using external sort for >50MB files."""
    if not output_path.exists():
        return
    try:
        with open(output_path, "r", encoding="utf-8", errors="ignore") as f:
            header_line = f.readline()
            if not header_line:
                return
            fieldnames = next(csv.reader([header_line], delimiter=separator))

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

        if output_path.stat().st_size > 50 * 1024 * 1024:
            _external_sort_csv_file(output_path, separator, header_line, sort_indices)
            return

        with open(output_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f, delimiter=separator)
            rows = list(reader)

        sort_cols = [fieldnames[i] for i in sort_indices]
        rows.sort(key=lambda row: tuple(row.get(c, "") for c in sort_cols))
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=separator)
            writer.writeheader()
            writer.writerows(rows)
    except Exception:
        pass


class BaseParser(ABC):
    """
    Base class for all parsers.
    Parsers must read the raw data, clean it and yield it.
    They no longer need to worry about creating or closing output files.
    """
    
    def __init__(self, logger=None, separator="|"):
        self.logger = logger
        self.separator = separator

    @abstractmethod
    def parse(self, input_path: Path) -> Generator[Tuple[str, Any], None, None]:
        """
        Must read the input file and yield tuples (artifact_type, dictionary or string).
        Ex: yield "prefetch", {"Date": "2023-01-01", "Time": "12:00:00", "Data": "example"}
        """
        pass


class CsvOutputSink:
    """
    Manages standardized writing to a CSV file.
    Takes the dictionaries yielded by the parser and writes them.
    """
    def __init__(self, output_path: Path, separator="|"):
        self.output_path = output_path
        self.separator = separator
        self.file = None
        self.writer = None
        self.headers_written = False

    def write_record(self, record: Dict[str, Any]):
        if not self.file:
            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            self.file = open(self.output_path, "a", newline="", encoding="utf-8")
            
        if not self.headers_written and self.file.tell() == 0:
            self.writer = csv.DictWriter(self.file, fieldnames=record.keys(), delimiter=self.separator)
            self.writer.writeheader()
            self.headers_written = True
        elif not self.writer:
            self.writer = csv.DictWriter(self.file, fieldnames=record.keys(), delimiter=self.separator)

        self.writer.writerow(record)

    def close(self):
        if self.file:
            self.file.close()
            self.file = None
            self._sort_csv()
            
    def _sort_csv(self):
        """Trie le fichier CSV généré en se basant sur les colonnes de date/heure."""
        _sort_csv_file(self.output_path, self.separator)

class JsonlOutputSink:
    """
    Manages standardized writing to a JSONL (JSON Lines) file.
    """
    def __init__(self, output_path: Path, context=None, ingest_to_siem=True):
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


class DualOutputSink:
    def __init__(self, output_path: Path, separator="|", jsonl_dir: Path = None, context=None, ingest_to_siem=True):
        self.csv_path = output_path
        if jsonl_dir:
            self.jsonl_path = jsonl_dir / f"{output_path.stem}.jsonl"
        else:
            self.jsonl_path = output_path.with_suffix('.jsonl')
        self.separator = separator
        self.csv_file = None
        self.jsonl_file = None
        self.writer = None
        self.headers_written = False

    def write_record(self, record: Dict[str, Any]):
        if not self.csv_file:
            self.csv_path.parent.mkdir(parents=True, exist_ok=True)
            self.csv_file = open(self.csv_path, "a", newline="", encoding="utf-8")
            self.jsonl_file = open(self.jsonl_path, "a", encoding="utf-8")
            
        if not self.headers_written and self.csv_file.tell() == 0:
            self.writer = csv.DictWriter(self.csv_file, fieldnames=record.keys(), delimiter=self.separator)
            self.writer.writeheader()
            self.headers_written = True
        elif not self.writer:
            self.writer = csv.DictWriter(self.csv_file, fieldnames=record.keys(), delimiter=self.separator)

        self.writer.writerow(record)
        self.jsonl_file.write(json.dumps(record, ensure_ascii=False) + "\n")

    def close(self):
        if self.csv_file:
            self.csv_file.close()
            self.csv_file = None
            self._sort_csv()
        if self.jsonl_file:
            self.jsonl_file.close()
            self.jsonl_file = None

    def _sort_csv(self):
        _sort_csv_file(self.csv_path, self.separator)
