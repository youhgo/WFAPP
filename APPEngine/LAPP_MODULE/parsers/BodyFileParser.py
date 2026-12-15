from datetime import datetime, timezone
from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class BodyfileParser(BaseParser):
    """
    Parseur dédié aux fichiers format bodyfile (SleuthKit / UAC).
    Convertit chaque entrée en événements de timeline distincts (Access, Modified, Change, et Birth si présent).
    """

    @staticmethod
    def _convert_timestamp(ts: str) -> Tuple[str, str]:
        """Convertit un timestamp UNIX en (DATE, TIME) UTC."""
        try:
            ts_int = int(float(ts))
            if ts_int <= 0:
                return "", ""
            dt = datetime.fromtimestamp(ts_int, tz=timezone.utc)
            return dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M:%S")
        except (ValueError, OverflowError, OSError):
            return "", ""

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as infile:
            for line in infile:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                parts = line.split("|")
                if len(parts) < 10:
                    continue

                md5 = parts[0]
                filename = parts[1]
                inode = parts[2]
                mode = parts[3]
                uid = parts[4]
                gid = parts[5]
                size = parts[6]
                atime = parts[7]
                mtime = parts[8]
                ctime = parts[9]
                crtime = parts[10] if len(parts) >= 11 else ""

                ts_types = [
                    ("Access", atime),
                    ("Modified", mtime),
                    ("Change", ctime),
                ]
                if crtime and crtime != "0":
                    ts_types.append(("Birth", crtime))

                for date_type, ts_val in ts_types:
                    date_str, time_str = self._convert_timestamp(ts_val)
                    if not date_str:
                        continue
                    yield "uac_bodyfile", {
                        "DATE": date_str,
                        "TIME": time_str,
                        "DateType": date_type,
                        "Filename": filename,
                        "Inode": inode,
                        "Mode": mode,
                        "UID": uid,
                        "GID": gid,
                        "Size": size,
                        "MD5": md5,
                    }
