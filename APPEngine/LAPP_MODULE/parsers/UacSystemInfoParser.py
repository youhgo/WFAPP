from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class UacSystemInfoParser(BaseParser):
    """
    Parser for UAC system identification, OS metadata, /etc/passwd, and /etc/group.
    """

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()

        if name == "passwd":
            yield from self._parse_passwd(input_path)
        elif name == "group":
            yield from self._parse_group(input_path)
        elif name == "os-release":
            yield from self._parse_kv_file(input_path, "os-release", "uac_system_info")
        elif name == "env.txt":
            yield from self._parse_kv_file(input_path, input_path.name, "uac_env")
        elif name == "sysctl_-a.txt":
            yield from self._parse_kv_file(input_path, input_path.name, "uac_sysctl")
        elif name in ("timedatectl_status.txt", "hostnamectl.txt"):
            yield from self._parse_colon_kv(input_path, input_path.name)
        elif name in ("uname_-a.txt", "uptime_-s.txt", "hostname.txt", "hostname_-f.txt"):
            content = input_path.read_text(encoding="utf-8", errors="ignore").strip()
            if content:
                yield "uac_system_info", {
                    "Key": input_path.stem,
                    "Value": content,
                    "Source": input_path.name,
                }

    @staticmethod
    def _parse_passwd(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":")
                if len(parts) >= 7:
                    yield "uac_users", {
                        "Username": parts[0],
                        "UID": parts[2],
                        "GID": parts[3],
                        "Comment": parts[4],
                        "Home": parts[5],
                        "Shell": parts[6],
                    }

    @staticmethod
    def _parse_group(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(":")
                if len(parts) >= 4:
                    yield "uac_groups", {
                        "GroupName": parts[0],
                        "GID": parts[2],
                        "Members": parts[3],
                    }

    @staticmethod
    def _parse_kv_file(
        input_path: Path, source: str, artifact_name: str = "uac_system_info"
    ) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                yield artifact_name, {
                    "Key": k.strip(),
                    "Value": v.strip().strip('"'),
                    "Source": source,
                }

    @staticmethod
    def _parse_colon_kv(input_path: Path, source: str) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                yield "uac_system_info", {
                    "Key": k.strip(),
                    "Value": v.strip(),
                    "Source": source,
                }
