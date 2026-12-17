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
        elif name == "ip_neighbor_show.txt":
            yield from self._parse_ip_neighbor(input_path)
        elif name.startswith(("iptables", "ip6tables")) and name.endswith(".txt"):
            yield from self._parse_iptables(input_path)
        elif name == "nft_list_ruleset.txt":
            yield from self._parse_nftables(input_path)
        elif name == "ufw_status_verbose.txt":
            yield from self._parse_ufw(input_path)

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

    @staticmethod
    def _parse_ip_neighbor(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split()
                if not parts:
                    continue
                ip = parts[0]
                iface = parts[parts.index("dev") + 1] if "dev" in parts and parts.index("dev") + 1 < len(parts) else ""
                mac = parts[parts.index("lladdr") + 1] if "lladdr" in parts and parts.index("lladdr") + 1 < len(parts) else ""
                is_router = "router" in parts
                state = parts[-1] if parts[-1].isupper() else ""
                yield "uac_arp_neighbors", {
                    "IP": ip,
                    "Interface": iface,
                    "MAC": mac,
                    "Router": is_router,
                    "State": state,
                }

    @staticmethod
    def _parse_iptables(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        tool = "ip6tables" if input_path.name.lower().startswith("ip6tables") else "iptables"
        table = "nat" if "_-t_nat" in input_path.name.lower() else "filter"
        chain, policy = "", ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                s = raw.strip()
                if not s or s.startswith("pkts "):
                    continue
                if s.startswith("Chain "):
                    m = re.match(r"^Chain\s+(\S+)\s+\((.*)\)$", s)
                    chain = m.group(1) if m else s
                    policy = m.group(2) if m else ""
                    continue
                parts = s.split(None, 2)
                if len(parts) >= 3 and parts[0].isdigit():
                    yield "uac_firewall_rules", {
                        "Tool": tool,
                        "Table": table,
                        "Chain": chain,
                        "PolicyOrHook": policy,
                        "Packets": parts[0],
                        "Bytes": parts[1],
                        "Rule": parts[2],
                    }

    @staticmethod
    def _parse_nftables(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        table, chain, hook = "", "", ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                s = raw.strip()
                if not s or s == "}":
                    continue
                if s.startswith("table ") and s.endswith("{"):
                    table = s[6:-1].strip()
                    chain, hook = "", ""
                elif s.startswith("chain ") and s.endswith("{"):
                    chain = s[6:-1].strip()
                    hook = ""
                elif s.startswith("type ") and " hook " in s:
                    hook = s.rstrip(";")
                else:
                    yield "uac_firewall_rules", {
                        "Tool": "nft",
                        "Table": table,
                        "Chain": chain,
                        "PolicyOrHook": hook,
                        "Packets": "",
                        "Bytes": "",
                        "Rule": s,
                    }

    @staticmethod
    def _parse_ufw(input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        status = ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                s = raw.strip()
                if not s or s.startswith(("To ", "--")):
                    continue
                if s.lower().startswith("status:"):
                    status = s.split(":", 1)[1].strip()
                    yield "uac_firewall_rules", {
                        "Tool": "ufw",
                        "Table": "filter",
                        "Chain": "STATUS",
                        "PolicyOrHook": status,
                        "Packets": "",
                        "Bytes": "",
                        "Rule": s,
                    }
                elif not s.lower().startswith(("logging:", "default:", "new profiles:")):
                    yield "uac_firewall_rules", {
                        "Tool": "ufw",
                        "Table": "filter",
                        "Chain": "USER",
                        "PolicyOrHook": status,
                        "Packets": "",
                        "Bytes": "",
                        "Rule": s,
                    }
