import json
import re
from pathlib import Path
from typing import Generator, Any, Dict, Tuple

from ..classes.BaseParser import BaseParser


class UacPersistenceParser(BaseParser):
    """
    Comprehensive parser for Linux persistence mechanisms across 8 categories:
    1. Services & Init (systemd units/timers, SysVinit /etc/init.d, /etc/rc*.d, /etc/rc.local)
    2. Scheduled tasks (cron, cron.*, crontabs, at)
    3. Shell & environment profiles (/etc/profile*, bash.bashrc, zshrc, ~/.bashrc, ~/.zshrc, etc.)
    4. Remote access & auth (sshd_config, authorized_keys, sudoers, pam.d, SUID/SGID/capabilities)
    5. Kernel, modules, udev, initramfs, GRUB
    6. Shared libraries (ld.so.preload, ld.so.conf*)
    7. Desktop autostart & X11 sessions (.desktop autostart, .xinitrc, .xprofile, Xsession.d)
    8. Containers & package hooks (docker_inspect RestartPolicy/Privileged, apt.conf.d hooks)
    """

    _CRON_RE = re.compile(r"^(@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.*)$")
    _SHELL_PERSIST_RE = re.compile(
        r"^\s*(export\s+\S+|alias\s+\S+|PATH\s*=|LD_PRELOAD\s*=|LD_LIBRARY_PATH\s*=|.*\b(curl|wget|nc|ncat|socat|python\d*|perl|ruby|php|bash\s+-i|sh\s+-i|eval)\b)"
    )
    _SSH_DIRECTIVE_RE = re.compile(
        r"^\s*(AuthorizedKeysCommand|AuthorizedKeysCommandUser|ForceCommand|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|Port|PermitEmptyPasswords)\s+(.*)$",
        re.IGNORECASE,
    )
    _APT_HOOK_RE = re.compile(
        r"(Pre-Invoke|Post-Invoke|Pre-Install-Pkgs|Post-Install-Pkgs|Run-Shell)",
        re.IGNORECASE,
    )

    def parse(self, input_path: Path) -> Generator[Tuple[str, Dict[str, Any]], None, None]:
        name = input_path.name.lower()
        posix = input_path.as_posix().lower()

        # 1. Systemd live_response + unit files + SysVinit
        if name == "systemctl_list-unit-files.txt":
            yield from self._parse_systemd_units(input_path)
        elif name == "systemctl_list-timers_--all.txt":
            yield from self._parse_systemd_timers(input_path)
        elif ("/systemd/system/" in posix or "/.config/systemd/user/" in posix) and name.endswith(
            (".service", ".timer", ".socket", ".path")
        ):
            yield from self._parse_systemd_unit_file(input_path)
        elif "/etc/init.d/" in posix or "/etc/rc.local" in posix or re.search(r"/etc/rc[0-6s]\.d/", posix):
            yield from self._parse_sysvinit(input_path)

        # 2. Cron & At
        elif "crontab" in posix or "/cron.d/" in posix or "/crontabs/" in posix:
            yield from self._parse_cron(input_path)
        elif re.search(r"/etc/cron\.(hourly|daily|weekly|monthly)/", posix) and not name.startswith("."):
            yield from self._emit_simple_file("Scheduled Tasks", "Cron Periodic Script", input_path)
        elif "/var/spool/at/" in posix or "/var/spool/cron/atjobs/" in posix:
            yield from self._emit_simple_file("Scheduled Tasks", "At Job", input_path)

        # 3. Shell & environment profiles
        elif (
            name in ("profile", "bash.bashrc", "zshrc", ".bashrc", ".zshrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zlogout")
            or "/etc/profile.d/" in posix
        ):
            yield from self._parse_shell_profile(input_path)

        # 4. Remote access, sudoers, PAM, SUID/SGID/caps
        elif name in ("suid.txt", "sgid.txt"):
            kind = "SUID" if "suid" in name else "SGID"
            yield from self._parse_line_list(input_path, "uac_suid_capabilities", kind)
        elif name == "getcap_-r.txt":
            yield from self._parse_capabilities(input_path)
        elif name == "sshd_config" or "/etc/ssh/sshd_config.d/" in posix:
            yield from self._parse_sshd_config(input_path)
        elif name == "sudoers" or "/etc/sudoers.d/" in posix:
            yield from self._parse_sudoers(input_path)
        elif "/etc/pam.d/" in posix:
            yield from self._parse_pam(input_path)

        # 5. Kernel modules, udev, initramfs, GRUB
        elif name == "modules" and "/etc/modules" in posix and "initramfs" not in posix:
            yield from self._parse_kernel_modules(input_path)
        elif "/etc/modules-load.d/" in posix or "/etc/modprobe.d/" in posix:
            yield from self._parse_kernel_modules(input_path)
        elif "/etc/udev/rules.d/" in posix and name.endswith(".rules"):
            yield from self._parse_udev_rules(input_path)
        elif "/etc/initramfs-tools/" in posix:
            yield from self._parse_kernel_modules(input_path, category="Kernel & Boot", mech="Initramfs")
        elif name == "grub" and "/etc/default/grub" in posix:
            yield from self._parse_grub_default(input_path)

        # 6. Shared libraries (ld.so.preload / ld.so.conf)
        elif name == "ld.so.preload" or name == "ld.so.conf" or "/etc/ld.so.conf.d/" in posix:
            yield from self._parse_ld_so(input_path)

        # 7. Desktop autostart & X11 session
        elif ("/xdg/autostart/" in posix or "/.config/autostart/" in posix) and name.endswith(".desktop"):
            yield from self._parse_desktop_autostart(input_path)
        elif name in (".xinitrc", ".xprofile") or "/etc/x11/xsession.d/" in posix:
            yield from self._parse_shell_profile(input_path, category="Desktop & Session", mech="X11 Session Script")

        # 8. Containers & APT hooks
        elif name.startswith("docker_inspect_") and name.endswith(".txt"):
            yield from self._parse_docker_inspect(input_path)
        elif "/etc/apt/apt.conf.d/" in posix:
            yield from self._parse_apt_hooks(input_path)

        # 9. Rootkit / eBPF / Kernel & Crash-hook indicators
        elif name == "hidden_pids_for_ps_command.txt":
            yield from self._parse_hidden_pids(input_path)
        elif name == "bpftool_prog_list.txt":
            yield from self._parse_bpftool(input_path)
        elif name == "ls_-la_sys_fs_bpf.txt":
            yield from self._parse_bpf_fs(input_path)
        elif name in ("lsmod.txt", "modules_tainting_the_kernel.txt", "modules_tainting_the_kernel_dmesg.txt"):
            yield from self._parse_loaded_modules(input_path)
        elif name in ("core_pattern.txt", "cat_proc_sys_kernel_tainted.txt"):
            yield from self._parse_sysctl_indicator(input_path)

    @staticmethod
    def _emit_persistence(category: str, mechanism: str, target: str, details: str, source: Path) -> Tuple[str, Dict[str, Any]]:
        return "uac_persistence", {
            "Category": category,
            "Mechanism": mechanism,
            "TargetOrCommand": target,
            "Details": details,
            "SourceFile": str(source),
        }

    def _emit_simple_file(self, category: str, mech: str, input_path: Path):
        yield self._emit_persistence(category, mech, input_path.name, "Script/Job present", input_path)

    @staticmethod
    def _parse_systemd_units(input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line or (idx == 0 and line.startswith("UNIT FILE")) or "unit files listed" in line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    yield "uac_systemd_units", {
                        "UnitFile": parts[0],
                        "State": parts[1],
                        "Preset": parts[2] if len(parts) > 2 else "",
                    }

    @staticmethod
    def _parse_systemd_timers(input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                line = line.strip()
                if not line or (idx == 0 and line.startswith("NEXT")) or "timers listed" in line:
                    continue
                yield "uac_systemd_timers", {"RawEntry": line}

    def _parse_systemd_unit_file(self, input_path: Path):
        interesting_keys = {
            "Description", "ExecStart", "ExecStartPre", "ExecStartPost",
            "ExecCondition", "OnCalendar", "OnBootSec", "ListenStream",
            "PathModified", "PathChanged", "User", "WantedBy",
        }
        kv: Dict[str, str] = {}
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("#", ";", "[")) or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k in interesting_keys:
                    kv[k] = f"{kv[k]}; {v.strip()}" if k in kv else v.strip()

        target = kv.get("ExecStart") or kv.get("OnCalendar") or kv.get("ListenStream") or kv.get("PathModified") or input_path.name
        details = " | ".join(f"{k}={v}" for k, v in kv.items() if k != "ExecStart")
        yield self._emit_persistence("Services & Init", f"Systemd {input_path.suffix}", target, details, input_path)

    def _parse_sysvinit(self, input_path: Path):
        snippet = ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    snippet = s[:150]
                    break
        yield self._emit_persistence("Services & Init", "SysVinit / rc", input_path.name, snippet, input_path)

    def _parse_cron(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line and not line.startswith(("@", "*", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9")):
                    continue
                m = self._CRON_RE.match(line)
                if m:
                    schedule, command = m.groups()
                    yield "uac_cron_jobs", {
                        "Schedule": schedule,
                        "Command": command.strip(),
                        "SourceFile": str(input_path),
                    }

    def _parse_shell_profile(self, input_path: Path, category: str = "Shell & Environment", mech: str = "Shell Profile"):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if self._SHELL_PERSIST_RE.match(s):
                    yield self._emit_persistence(category, mech, s[:200], input_path.name, input_path)

    @staticmethod
    def _parse_line_list(input_path: Path, artifact: str, kind: str):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line:
                    yield artifact, {"Type": kind, "Path": line, "Details": ""}

    @staticmethod
    def _parse_capabilities(input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if " = " in line:
                    path, caps = line.split(" = ", 1)
                elif "=" in line:
                    path, caps = line.split("=", 1)
                else:
                    path, caps = line, ""
                yield "uac_suid_capabilities", {"Type": "CAPABILITY", "Path": path.strip(), "Details": caps.strip()}

    def _parse_sshd_config(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                m = self._SSH_DIRECTIVE_RE.match(s)
                if m:
                    directive, val = m.groups()
                    yield self._emit_persistence("Remote Access & Auth", "SSH Config", f"{directive} {val.strip()}", "", input_path)

    def _parse_sudoers(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("Defaults"):
                    continue
                yield self._emit_persistence("Remote Access & Auth", "Sudoers Rule", s, "", input_path)

    def _parse_pam(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("@include"):
                    continue
                if "pam_exec" in s or ".so" in s:
                    if "pam_exec" in s or "/" in s:
                        yield self._emit_persistence("Remote Access & Auth", "PAM Module", s, input_path.name, input_path)

    def _parse_kernel_modules(self, input_path: Path, category: str = "Kernel & Boot", mech: str = "Kernel Module Config"):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                yield self._emit_persistence(category, mech, s, input_path.name, input_path)

    def _parse_udev_rules(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "RUN+" in s or "RUN=" in s or "PROGRAM" in s:
                    yield self._emit_persistence("Kernel & Boot", "Udev Rule", s[:250], input_path.name, input_path)

    def _parse_grub_default(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("GRUB_CMDLINE_LINUX"):
                    yield self._emit_persistence("Kernel & Boot", "GRUB Config", s, "", input_path)

    def _parse_ld_so(self, input_path: Path):
        mech = "ld.so.preload" if input_path.name.lower() == "ld.so.preload" else "ld.so.conf"
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or s.startswith("include "):
                    continue
                yield self._emit_persistence("Shared Libraries", mech, s, input_path.name, input_path)

    def _parse_desktop_autostart(self, input_path: Path):
        kv: Dict[str, str] = {}
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith(("#", "[")) or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                k = k.strip()
                if k in ("Name", "Exec", "Hidden", "X-GNOME-Autostart-enabled", "Terminal"):
                    kv[k] = v.strip()
        if kv.get("Exec"):
            details = " | ".join(f"{k}={v}" for k, v in kv.items() if k != "Exec")
            yield self._emit_persistence("Desktop & Session", "XDG Autostart (.desktop)", kv["Exec"], details, input_path)

    def _parse_docker_inspect(self, input_path: Path):
        try:
            data = json.loads(input_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return
        items = data if isinstance(data, list) else [data]
        for c in items:
            if not isinstance(c, dict):
                continue
            cname = (c.get("Name") or "").lstrip("/")
            image = c.get("Config", {}).get("Image", "")
            host_cfg = c.get("HostConfig", {})
            restart = host_cfg.get("RestartPolicy", {}).get("Name", "")
            privileged = host_cfg.get("Privileged", False)
            binds = host_cfg.get("Binds") or []
            if restart in ("always", "unless-stopped") or privileged:
                details = f"image={image} restart={restart} privileged={privileged} binds={','.join(binds[:3])}"
                yield self._emit_persistence("Containers & Apps", "Docker Container Persistence", cname, details, input_path)

    def _parse_apt_hooks(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith(("#", "//")):
                    continue
                if self._APT_HOOK_RE.search(s):
                    yield self._emit_persistence("Containers & Apps", "APT Hook", s[:250], input_path.name, input_path)

    def _parse_hidden_pids(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                pid = line.strip()
                if pid:
                    yield self._emit_persistence("Rootkit & Kernel Indicators", "Hidden PID (not in ps)", pid, "Detected via /proc vs ps mismatch", input_path)

    def _parse_bpftool(self, input_path: Path):
        prog_id, prog_type, prog_name, uid, loaded_at = "", "", "", "", ""
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                s = raw.strip()
                if not s:
                    continue
                if not raw.startswith((" ", "\t")) and ":" in s:
                    if prog_id:
                        yield "uac_ebpf_programs", {
                            "ID": prog_id,
                            "Type": prog_type,
                            "Name": prog_name,
                            "UID": uid,
                            "LoadedAt": loaded_at,
                        }
                    parts = s.split()
                    prog_id = parts[0].rstrip(":")
                    prog_type = parts[1] if len(parts) > 1 else ""
                    prog_name = ""
                    if "name" in parts:
                        idx = parts.index("name")
                        if idx + 1 < len(parts):
                            prog_name = parts[idx + 1]
                    uid, loaded_at = "", ""
                elif "loaded_at" in s:
                    parts = s.split()
                    if "loaded_at" in parts:
                        idx = parts.index("loaded_at")
                        if idx + 1 < len(parts):
                            loaded_at = parts[idx + 1]
                    if "uid" in parts:
                        idx = parts.index("uid")
                        if idx + 1 < len(parts):
                            uid = parts[idx + 1]
            if prog_id:
                yield "uac_ebpf_programs", {
                    "ID": prog_id,
                    "Type": prog_type,
                    "Name": prog_name,
                    "UID": uid,
                    "LoadedAt": loaded_at,
                }

    def _parse_bpf_fs(self, input_path: Path):
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("total ") or s.endswith((" .", " ..")):
                    continue
                yield self._emit_persistence("Rootkit & Kernel Indicators", "Pinned /sys/fs/bpf Object", s, input_path.name, input_path)

    def _parse_loaded_modules(self, input_path: Path):
        fname = input_path.name.lower()
        is_taint = "tainting" in fname
        is_dmesg = "dmesg" in fname
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                s = line.strip()
                if not s or (idx == 0 and s.startswith("Module ")):
                    continue
                if is_dmesg:
                    mod = ""
                    m = re.search(r"\]\s*([^:\s]+):\s", s)
                    if m:
                        mod = m.group(1)
                    yield self._emit_persistence("Rootkit & Kernel Indicators", "Kernel-Tainting Module (dmesg)", mod or "dmesg", s, input_path)
                    continue
                parts = s.split()
                mod = parts[0]
                size = parts[1] if len(parts) > 1 else ""
                if is_taint:
                    yield self._emit_persistence("Rootkit & Kernel Indicators", "Kernel-Tainting Module (Out-of-tree/Unsigned)", mod, s, input_path)
                else:
                    yield "uac_kernel_modules", {
                        "Module": mod,
                        "Size": size,
                        "UsedByCount": parts[2] if len(parts) > 2 else "",
                        "UsedBy": parts[3] if len(parts) > 3 else "",
                    }

    def _parse_sysctl_indicator(self, input_path: Path):
        content = input_path.read_text(encoding="utf-8", errors="ignore").strip()
        if not content:
            return
        name = input_path.name.lower()
        if name == "core_pattern.txt":
            # Only flag pipe handlers or always record core_pattern for analyst review
            yield self._emit_persistence("Kernel & Boot", "kernel.core_pattern", content, "Crash/core-dump handler", input_path)
        elif name == "cat_proc_sys_kernel_tainted.txt" and content != "0":
            yield self._emit_persistence("Rootkit & Kernel Indicators", "Kernel Tainted Flag", content, "/proc/sys/kernel/tainted != 0", input_path)
