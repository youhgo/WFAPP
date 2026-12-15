import importlib
from pathlib import Path
from typing import List

from ..classes.BaseArtefactPipelines import BaseArtefactPipeline
from ..classes.LappContext import LappContext
from ..classes.Registry import PIPELINE_REGISTRY


class ArtefactDispatcher:
    """Le Routeur qui inspecte les fichiers UAC/Linux et les distribue aux pipelines enregistrés."""

    def __init__(self, context: LappContext) -> None:
        self.context = context
        self.pipelines: List[BaseArtefactPipeline] = []
        self._load_dynamic_pipelines()

    def _load_dynamic_pipelines(self) -> None:
        """Importe tous les pipelines *_pipeline.py et instancie ceux activés dans main_config."""
        cfg = self.context.main_config
        modules_dir = Path(__file__).parent

        self.context.logger.info("[DISPATCHER] Chargement dynamique des modules LAPP...", header="INFO")

        for file_path in sorted(modules_dir.glob("*_pipeline.py")):
            module_name = file_path.stem
            if module_name == "legacy_pipeline":
                continue
            try:
                importlib.import_module(f".{module_name}", package=__package__)
            except Exception as e:
                self.context.logger.error(
                    f"Erreur critique au chargement du module {module_name}: {e}",
                    header="ERROR",
                    indentation=1,
                )

        for name, pipeline_cls in PIPELINE_REGISTRY.items():
            if not cfg.get(name, True):
                self.context.logger.info(
                    f"[DISPATCHER] Pipeline ignoré (désactivé via config) : {name}",
                    header="INFO",
                    indentation=1,
                )
                continue
            try:
                self.pipelines.append(pipeline_cls(self.context))
                self.context.logger.info(
                    f" -> Pipeline chargé avec succès : {pipeline_cls.__name__} ({name})",
                    header="INFO",
                    indentation=1,
                )
            except Exception as e:
                self.context.logger.error(
                    f"Erreur lors de l'instanciation du pipeline {name}: {e}",
                    header="ERROR",
                    indentation=1,
                )

    def run_discovery(self, extracted_dir: Path) -> None:
        self.context.logger.info("[DISPATCHER] Lancement du routage (Single Pass)", header="START")

        for file_path in extracted_dir.rglob("*"):
            if file_path.is_symlink() or not file_path.is_file():
                continue
            for pipeline in self.pipelines:
                if pipeline.can_process(file_path):
                    pipeline.process(file_path)

        self.context.logger.info("[DISPATCHER] Routage terminé. Lancement des finalisations...", header="INFO")

        for pipeline in self.pipelines:
            try:
                pipeline.finalize()
            except Exception as e:
                self.context.logger.error(
                    f"[DISPATCHER] Erreur lors de la finalisation du pipeline {pipeline.__class__.__name__} : {e}",
                    header="ERROR",
                    indentation=1,
                )
