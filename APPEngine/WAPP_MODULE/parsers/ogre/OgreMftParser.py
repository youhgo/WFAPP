import csv
import json
from pathlib import Path
from typing import Any, Dict, Generator, Set, Tuple

from ...classes.BaseParser import BaseParser
from .OgreParser import OgreParser


class OgreMftParser(BaseParser):
    """
    Parses DFIR-Ogre MFT outputs:
    - *.mft.csv (raw_data normalized_csv) & *.mft.jsonl (timeline jsonl): expands each MFT entry
      into MACB rows (Created, Modified, Accessed, Changed) for both SI and FN.
    - *.ntfsinfo.jsonl / *.i30info.jsonl: delegates to OgreParser.
    """

    _MACB_FIELDS = (
        ("SI", "Created", "si_creation_date"),
        ("SI", "Modified", "si_lastmod_date"),
        ("SI", "Accessed", "si_lastaccess_date"),
        ("SI", "Changed", "si_lastchange_date"),
        ("FN", "Created", "fn_creation_date"),
        ("FN", "Modified", "fn_lastmod_date"),
        ("FN", "Accessed", "fn_lastaccess_date"),
        ("FN", "Changed", "fn_lastchange_date"),
    )

    @staticmethod
    def _split_iso_ts(ts_raw: str) -> Tuple[str, str]:
        if not ts_raw or "T" not in ts_raw:
            return "", ""
        date_part, time_part = ts_raw.split("T", 1)
        if "+" in time_part:
            time_part = time_part.split("+", 1)[0]
        elif "-" in time_part:
            time_part = time_part.split("-", 1)[0]
        elif "Z" in time_part:
            time_part = time_part.replace("Z", "")
        return date_part, time_part

    def _emit_macb_rows(self, row: Dict[str, Any]) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        file_path = row.get("file_path", "")
        file_name = row.get("file_name", "")
        ext = row.get("extension", "")
        file_size = row.get("file_size", "")
        in_use = row.get("file_in_use", "")
        rec_num = row.get("record_number", "")
        parent_num = row.get("parent_record_number", "")

        for attr, date_type, col_name in self._MACB_FIELDS:
            date_part, time_part = self._split_iso_ts(str(row.get(col_name, "") or ""))
            if not date_part:
                continue
            yield "ogre_mft", {
                "DATE": date_part,
                "TIME": time_part,
                "DateType": date_type,
                "SourceAttr": attr,
                "FilePath": file_path,
                "FileName": file_name,
                "Extension": ext,
                "FileSize": file_size,
                "InUse": in_use,
                "RecordNumber": rec_num,
                "ParentRecordNumber": parent_num,
            }

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name_low = input_path.name.lower()
        if name_low.endswith(".mft.csv"):
            yield from self._parse_mft_csv(input_path)
        elif name_low.endswith(".mft.jsonl"):
            yield from self._parse_mft_jsonl(input_path)
        else:
            yield from OgreParser(self.logger, self.separator).parse(input_path)

    def _parse_mft_csv(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
            reader = csv.DictReader(f, delimiter=";")
            for row in reader:
                yield from self._emit_macb_rows(row)

    def _parse_mft_jsonl(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        seen_ids: Set[str] = set()
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                data = event.get("data")
                if not isinstance(data, dict):
                    continue
                dedup_key = event.get("data_id") or data.get("ogre_id") or f"{data.get('record_number')}:{data.get('file_path')}"
                if dedup_key in seen_ids:
                    continue
                seen_ids.add(dedup_key)
                yield from self._emit_macb_rows(data)
