from pathlib import Path

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import register_pipeline
from ..parsers.UacNetworkParser import UacNetworkParser


@register_pipeline(name="uac_network")
class UacNetworkPipeline(BaseArtefactPipeline):
    """
    Parses UAC network sockets (ss, lsof), interfaces (ip addr), routes, and /etc/hosts.
    """

    recommended = True
    DEFAULT_PATTERNS = {
        "ss": [r"live_response/network/ss_-(tanp|uanp|tlnp|ulnp)\.txt$"],
        "lsof_net": [r"live_response/network/lsof_-nPli\.txt$"],
        "ip_addr": [r"live_response/network/ip_addr_show\.txt$"],
        "ip_route": [r"live_response/network/ip_route_show\.txt$"],
        "ip_neighbor": [r"live_response/network/ip_neighbor_show\.txt$"],
        "firewall": [
            r"live_response/network/(ip6?tables.*|nft_list_ruleset|ufw_status_verbose)\.txt$"
        ],
        "hosts": [r"\[root\]/etc/hosts$"],
    }

    def __init__(self, context: LappContext):
        super().__init__(context)
        self.out_net_dir = self.context.parsed_dir / "network"
        self.parser = UacNetworkParser(self.logger, separator=self.context.separator)

    def process(self, file_path: Path):
        self.logger.info(f"[PIPELINE][UAC_NETWORK] Traitement de {file_path.name}", header="START", indentation=1)
        try:
            self.run_parser_to_csv(self.parser, file_path, raw_dir=self.out_net_dir)
        except Exception as e:
            self.logger.error(f"[PIPELINE][UAC_NETWORK] Erreur sur {file_path.name}: {e}", header="ERROR", indentation=1)
