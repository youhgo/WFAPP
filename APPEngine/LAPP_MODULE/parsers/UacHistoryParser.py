import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class UacHistoryParser(BaseParser):
    """
    Parser for Linux shell histories (.bash_history, .zsh_history, .sh_history),
    login records (last, lastb, lastlog), and SSH authorized_keys.
    """

    _ZSH_EXT_RE = re.compile(r"^:\s*(\d+):(\d+);(.*)$")
    _LAST_DATE_RE = re.compile(
        r"^(\S+)\s+(\S+)\s+(.+?)\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2})(.*)$"
    )

    @staticmethod
    def _extract_user_from_path(input_path: Path) -> str:
        parts = input_path.parts
        if "home" in parts:
            idx = parts.index("home")
            if idx + 1 < len(parts):
                return parts[idx + 1]
        if "root" in parts:
            return "root"
        return "unknown"

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()

        if name in (".bash_history", ".zsh_history", ".sh_history"):
            yield from self._parse_shell_history(input_path)
        elif name in ("last.txt", "lastb_-i.txt"):
            yield from self._parse_last(input_path)
        elif name == "lastlog.txt":
            yield from self._parse_lastlog(input_path)
        elif name == "authorized_keys":
            yield from self._parse_authorized_keys(input_path)
        elif name == "known_hosts":
            yield from self._parse_known_hosts(input_path)
        elif name in (".lesshst", ".viminfo", ".python_history", ".mysql_history", ".psql_history", ".wget-hsts"):
            yield from self._parse_user_dotfile(input_path)
        elif name == "recently-used.xbel":
            yield from self._parse_recently_used_xbel(input_path)

    def _parse_shell_history(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        user = self._extract_user_from_path(input_path)
        shell = input_path.name.lstrip(".").replace("_history", "")
        pending_ts = None

        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if not line.strip():
                    continue

                if shell == "zsh":
                    m = self._ZSH_EXT_RE.match(line)
                    if m:
                        epoch_s, duration, cmd = m.groups()
                        dt = datetime.fromtimestamp(int(epoch_s), tz=timezone.utc)
                        yield "uac_shell_history", {
                            "DATE": dt.strftime("%Y-%m-%d"),
                            "TIME": dt.strftime("%H:%M:%S"),
                            "User": user,
                            "Shell": shell,
                            "Duration": duration,
                            "Command": cmd,
                            "SourceFile": str(input_path),
                        }
                        continue

                if shell == "bash" and line.startswith("#") and line[1:].strip().isdigit():
                    pending_ts = int(line[1:].strip())
                    continue

                date_str, time_str = "", ""
                if pending_ts is not None:
                    dt = datetime.fromtimestamp(pending_ts, tz=timezone.utc)
                    date_str = dt.strftime("%Y-%m-%d")
                    time_str = dt.strftime("%H:%M:%S")
                    pending_ts = None

                yield "uac_shell_history", {
                    "DATE": date_str,
                    "TIME": time_str,
                    "User": user,
                    "Shell": shell,
                    "Duration": "",
                    "Command": line.strip(),
                    "SourceFile": str(input_path),
                }

    def _parse_last(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("wtmp begins", "btmp begins")):
                    continue
                m = self._LAST_DATE_RE.match(line)
                if not m:
                    continue
                user, tty, host, dt_str, rest = m.groups()
                date_str, time_str = "", ""
                try:
                    dt = datetime.strptime(" ".join(dt_str.split()), "%a %b %d %H:%M")
                    date_str = dt.strftime("%m-%d")
                    time_str = dt.strftime("%H:%M")
                except ValueError:
                    pass

                yield "uac_logins", {
                    "DATE": date_str,
                    "TIME": time_str,
                    "User": user,
                    "TTY": tty,
                    "From": host.strip(),
                    "StatusOrDuration": rest.strip(),
                    "Source": input_path.name,
                }

    @staticmethod
    def _parse_lastlog(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.rstrip("\r\n")
                if not line.strip() or (idx == 0 and line.startswith("Username")):
                    continue
                if "**Never logged in**" in line:
                    continue
                parts = line.split(None, 3)
                if len(parts) >= 2:
                    yield "uac_lastlog", {
                        "Username": parts[0],
                        "Port": parts[1] if len(parts) > 1 else "",
                        "From": parts[2] if len(parts) > 2 else "",
                        "Latest": parts[3].strip() if len(parts) > 3 else "",
                    }

    def _parse_authorized_keys(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        user = self._extract_user_from_path(input_path)
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    yield "uac_ssh_authorized_keys", {
                        "User": user,
                        "KeyType": parts[0],
                        "KeyPrefix": parts[1][:32] + "..." if len(parts[1]) > 32 else parts[1],
                        "Comment": " ".join(parts[2:]) if len(parts) > 2 else "",
                        "SourceFile": str(input_path),
                    }

    def _parse_known_hosts(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        user = self._extract_user_from_path(input_path)
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                if len(parts) >= 3:
                    yield "uac_ssh_known_hosts", {
                        "User": user,
                        "Host": parts[0],
                        "KeyType": parts[1],
                        "KeyPrefix": parts[2][:32] + "..." if len(parts[2]) > 32 else parts[2],
                        "SourceFile": str(input_path),
                    }

    def _parse_user_dotfile(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        user = self._extract_user_from_path(input_path)
        fname = input_path.name.lower()
        section = ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                if fname == ".lesshst":
                    if s in (".less-history-file:", ".search", ".shell", ".mark"):
                        section = s.lstrip(".").rstrip(":")
                        continue
                    yield "uac_user_artifacts", {
                        "User": user,
                        "ArtifactType": f"lesshst ({section or 'entry'})",
                        "DATE": "",
                        "TIME": "",
                        "Entry": s,
                        "Details": "",
                        "SourceFile": str(input_path),
                    }
                elif fname == ".viminfo":
                    if s[0] in (":", "/", "?", ">", "#"):
                        yield "uac_user_artifacts", {
                            "User": user,
                            "ArtifactType": "viminfo",
                            "DATE": "",
                            "TIME": "",
                            "Entry": s,
                            "Details": "",
                            "SourceFile": str(input_path),
                        }
                elif fname == ".wget-hsts":
                    if s.startswith("#"):
                        continue
                    yield "uac_user_artifacts", {
                        "User": user,
                        "ArtifactType": "wget-hsts",
                        "DATE": "",
                        "TIME": "",
                        "Entry": s,
                        "Details": "",
                        "SourceFile": str(input_path),
                    }
                else:
                    yield "uac_user_artifacts", {
                        "User": user,
                        "ArtifactType": fname.lstrip("."),
                        "DATE": "",
                        "TIME": "",
                        "Entry": s,
                        "Details": "",
                        "SourceFile": str(input_path),
                    }

    def _parse_recently_used_xbel(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        user = self._extract_user_from_path(input_path)
        try:
            tree = ET.parse(input_path)
        except Exception:
            return
        for bm in tree.getroot().findall(".//bookmark"):
            href = bm.attrib.get("href", "")
            mod = bm.attrib.get("modified") or bm.attrib.get("visited") or bm.attrib.get("added") or ""
            date_part, time_part = "", ""
            if "T" in mod:
                d, t = mod.split("T", 1)
                date_part, time_part = d, t.rstrip("Z").split(".")[0]
            apps = [a.attrib.get("name", "") for a in bm.findall(".//{http://www.freedesktop.org/standards/shared-mime-info}application") or bm.findall(".//application")]
            yield "uac_user_artifacts", {
                "User": user,
                "ArtifactType": "recently-used.xbel",
                "DATE": date_part,
                "TIME": time_part,
                "Entry": href,
                "Details": ",".join(a for a in apps if a),
                "SourceFile": str(input_path),
            }
