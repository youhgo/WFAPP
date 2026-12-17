from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacPersistenceParser import UacPersistenceParser


@register_pipeline(name="uac_persistence")
class UacPersistencePipeline(BaseArtefactPipeline):
    """
    Parses all Linux persistence mechanisms: systemd units/timers, SysVinit, cron/at,
    shell profiles, sshd/sudoers/PAM, SUID/SGID/capabilities, kernel modules/udev/GRUB,
    ld.so.preload, XDG autostart/X11, and Docker/APT hooks.
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "systemd_units": [r"live_response/system/systemctl_list-unit-files\.txt$"],
        "systemd_timers": [r"live_response/system/systemctl_list-timers_--all\.txt$"],
        "systemd_files": [
            r"\[root\]/(etc|lib|usr/lib)/systemd/system/.*\.(service|timer|socket|path)$",
            r"/.config/systemd/user/.*\.(service|timer|socket|path)$",
        ],
        "sysvinit": [
            r"\[root\]/etc/init\.d/[^.]+$",
            r"\[root\]/etc/rc\.local$",
            r"\[root\]/etc/rc[0-6s]\.d/",
        ],
        "cron": [
            r"\[root\]/etc/crontab$",
            r"\[root\]/etc/cron\.d/[^.]+",
            r"\[root\]/etc/cron\.(hourly|daily|weekly|monthly)/[^.]+",
            r"\[root\]/var/spool/cron/crontabs/[^.]+$",
            r"\[root\]/var/spool/(at|cron/atjobs)/",
        ],
        "shell_profiles": [
            r"\[root\]/etc/(profile|bash\.bashrc|zsh/zshrc)$",
            r"\[root\]/etc/profile\.d/.*\.sh$",
            r"/(home/[^/]+|root)/\.(bashrc|zshrc|profile|bash_profile|bash_login|bash_logout|zlogout)$",
        ],
        "auth_persistence": [
            r"\[root\]/etc/ssh/sshd_config$",
            r"\[root\]/etc/ssh/sshd_config\.d/.*\.conf$",
            r"\[root\]/etc/sudoers$",
            r"\[root\]/etc/sudoers\.d/[^.]+",
            r"\[root\]/etc/pam\.d/[^.]+$",
        ],
        "suid_sgid": [r"live_response/system/(suid|sgid)\.txt$"],
        "capabilities": [r"live_response/system/getcap_-r\.txt$"],
        "kernel_boot": [
            r"\[root\]/etc/modules$",
            r"\[root\]/etc/modules-load\.d/.*\.conf$",
            r"\[root\]/etc/modprobe\.d/.*\.conf$",
            r"\[root\]/etc/udev/rules\.d/.*\.rules$",
            r"\[root\]/etc/initramfs-tools/(modules|scripts/.*)$",
            r"\[root\]/etc/default/grub$",
        ],
        "ld_preload": [
            r"\[root\]/etc/ld\.so\.(preload|conf)$",
            r"\[root\]/etc/ld\.so\.conf\.d/.*\.conf$",
        ],
        "desktop_autostart": [
            r"\[root\]/etc/xdg/autostart/.*\.desktop$",
            r"/.config/autostart/.*\.desktop$",
            r"/(home/[^/]+|root)/\.(xinitrc|xprofile)$",
            r"\[root\]/etc/X11/Xsession\.d/",
        ],
        "containers_apps": [
            r"live_response/containers/docker_inspect_.*\.txt$",
            r"\[root\]/etc/apt/apt\.conf\.d/",
        ],
        "rootkit_kernel_checks": [
            r"live_response/process/hidden_pids_for_ps_command\.txt$",
            r"live_response/system/(bpftool_prog_list|ls_-la_sys_fs_bpf|lsmod|modules_tainting_the_kernel(_dmesg)?|core_pattern|cat_proc_sys_kernel_tainted)\.txt$",
        ],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_pers_dir = self.context.parsed_dir / "persistence"
        self.parser = UacPersistenceParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_PERSISTENCE] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_pers_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_PERSISTENCE] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
