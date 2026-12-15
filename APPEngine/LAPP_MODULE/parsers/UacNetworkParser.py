import re
from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class UacNetworkParser(BaseParser):
    """
    Parser for UAC network artifacts: ss, lsof -nPli, ip addr show, ip route show, /etc/hosts.
    """

    _SS_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')
    _IP_IFACE_RE = re.compile(r"^\d+:\s+([^:@]+)(?:@\S+)?:\s+<([^>]*)>.*\bstate\s+(\S+)")

    @staticmethod
    def _split_addr_port(addr_port: str) -> Tuple[str, str]:
        if addr_port.startswith("["):
            idx = addr_port.rfind("]:")
            if idx != -1:
                return addr_port[1:idx], addr_port[idx + 2 :]
        if ":" in addr_port:
            addr, port = addr_port.rsplit(":", 1)
            return addr, port
        return addr_port, ""

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()

        if name.startswith("ss_-") and name.endswith(".txt"):
            proto = "UDP" if "u" in name else "TCP"
            yield from self._parse_ss(input_path, proto)
        elif name == "lsof_-npli.txt":
            yield from self._parse_lsof_net(input_path)
        elif name == "ip_addr_show.txt":
            yield from self._parse_ip_addr(input_path)
        elif name == "ip_route_show.txt":
            yield from self._parse_ip_route(input_path)
        elif name == "hosts":
            yield from self._parse_hosts(input_path)

    def _parse_ss(self, input_path: Path, proto: str) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line or (idx == 0 and line.startswith("State")):
                    continue
                parts = line.split()
                if len(parts) < 5:
                    continue
                state, recv_q, send_q, local_ep, peer_ep = parts[:5]
                proc_info = " ".join(parts[5:]) if len(parts) > 5 else ""
                m = self._SS_PROC_RE.search(proc_info)
                proc_name, pid = (m.group(1), m.group(2)) if m else ("", "")
                local_ip, local_port = self._split_addr_port(local_ep)
                peer_ip, peer_port = self._split_addr_port(peer_ep)

                yield "uac_network_connections", {
                    "Protocol": proto,
                    "State": state,
                    "RecvQ": recv_q,
                    "SendQ": send_q,
                    "LocalAddress": local_ip,
                    "LocalPort": local_port,
                    "PeerAddress": peer_ip,
                    "PeerPort": peer_port,
                    "Process": proc_name,
                    "PID": pid,
                    "Source": input_path.name,
                }

    def _parse_lsof_net(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line or (idx == 0 and line.startswith("COMMAND")):
                    continue
                parts = line.split()
                if len(parts) < 9:
                    continue
                cmd, pid, user, fd, ip_type = parts[:5]
                proto = parts[7]
                endpoint = " ".join(parts[8:])
                yield "uac_lsof_network", {
                    "Command": cmd,
                    "PID": pid,
                    "User": user,
                    "FD": fd,
                    "IPVersion": ip_type,
                    "Protocol": proto,
                    "Endpoint": endpoint,
                }

    def _parse_ip_addr(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        current_iface = ""
        current_state = ""
        current_mac = ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    continue
                m = self._IP_IFACE_RE.match(line)
                if m:
                    current_iface, _, current_state = m.groups()
                    current_mac = ""
                    continue
                if line.startswith("link/"):
                    parts = line.split()
                    if len(parts) >= 2:
                        current_mac = parts[1]
                elif line.startswith(("inet ", "inet6 ")):
                    parts = line.split()
                    ip_addr = parts[1] if len(parts) >= 2 else ""
                    scope = ""
                    if "scope" in parts:
                        s_idx = parts.index("scope")
                        if s_idx + 1 < len(parts):
                            scope = parts[s_idx + 1]
                    yield "uac_network_interfaces", {
                        "Interface": current_iface,
                        "State": current_state,
                        "MAC": current_mac,
                        "Family": parts[0],
                        "IP": ip_addr,
                        "Scope": scope,
                    }

    @staticmethod
    def _parse_ip_route(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line:
                    yield "uac_network_routes", {"Route": line}

    @staticmethod
    def _parse_hosts(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    yield "uac_hosts", {
                        "IP": parts[0],
                        "Hostnames": " ".join(parts[1:]),
                    }
