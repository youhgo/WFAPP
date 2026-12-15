import re
from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class UacPackagesParser(BaseParser):
    """
    Parser for UAC installed packages (dpkg, snap, pip) and container listings (docker).
    """

    _DPKG_LINE_RE = re.compile(r"^([a-zA-Z]{2,3})\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$")

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()

        if name == "dpkg_-l.txt":
            yield from self._parse_dpkg(input_path)
        elif name == "snap_list.txt":
            yield from self._parse_snap(input_path)
        elif name == "pip_list.txt":
            yield from self._parse_pip(input_path)
        elif name == "docker_container_ls_--all_--size.txt":
            yield from self._parse_docker_containers(input_path)
        elif name == "docker_image_ls_--all.txt":
            yield from self._parse_docker_images(input_path)

    def _parse_dpkg(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("Desired=", "|", "+++", "||/")):
                    continue
                m = self._DPKG_LINE_RE.match(line)
                if m:
                    status, pkg_name, version, arch, desc = m.groups()
                    yield "uac_packages", {
                        "Manager": "dpkg",
                        "Name": pkg_name,
                        "Version": version,
                        "Architecture": arch,
                        "Status": status,
                        "Description": desc.strip(),
                    }

    @staticmethod
    def _parse_snap(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line or (idx == 0 and line.startswith("Name")):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    yield "uac_packages", {
                        "Manager": "snap",
                        "Name": parts[0],
                        "Version": parts[1],
                        "Architecture": "",
                        "Status": parts[3] if len(parts) > 3 else "",
                        "Description": " ".join(parts[4:]) if len(parts) > 4 else "",
                    }

    @staticmethod
    def _parse_pip(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line or (idx == 0 and line.startswith("Package")) or line.startswith("---"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    yield "uac_packages", {
                        "Manager": "pip",
                        "Name": parts[0],
                        "Version": parts[1],
                        "Architecture": "",
                        "Status": "",
                        "Description": "",
                    }

    @staticmethod
    def _parse_docker_containers(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.rstrip("\r\n")
                if not line.strip() or (idx == 0 and line.startswith("CONTAINER ID")):
                    continue
                cols = re.split(r"\s{2,}", line.strip())
                if len(cols) >= 5:
                    yield "uac_docker_containers", {
                        "ContainerID": cols[0],
                        "Image": cols[1],
                        "Command": cols[2],
                        "Created": cols[3],
                        "Status": cols[4],
                        "Name": cols[-2] if len(cols) >= 7 else cols[-1],
                        "Size": cols[-1] if len(cols) >= 7 else "",
                    }

    @staticmethod
    def _parse_docker_images(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.rstrip("\r\n")
                if not line.strip() or (idx == 0 and line.startswith("REPOSITORY")):
                    continue
                cols = re.split(r"\s{2,}", line.strip())
                if len(cols) >= 5:
                    yield "uac_docker_images", {
                        "Repository": cols[0],
                        "Tag": cols[1],
                        "ImageID": cols[2],
                        "Created": cols[3],
                        "Size": cols[4],
                    }
