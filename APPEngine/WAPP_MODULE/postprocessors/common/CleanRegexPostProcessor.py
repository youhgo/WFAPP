from ...classes.BasePostProcessor import BasePostProcessor
from ...classes.OrcRenamer import OrcRenamer
from ...classes.Registry import register_postprocessor


class CleanRegexPostProcessor(BasePostProcessor):
    """
    Fast Regex renaming for DFIR-ORC extracted artifacts (fallback/cleanup).
    Runs as the very last post-processing step (ORC only) to avoid filename
    conflicts with DFIR-Ogre or standalone pipelines.
    """
    recommended = True
    importance = "Highly recommended"
    speed = "Fast"
    priority = 99
    requires = []
    default_enabled = True
    hidden = True

    def run(self) -> None:
        if not getattr(self.context, "is_orc", True) or getattr(self.context, "archive_type", "ORC") == "KAPE":
            self.logger.info("[RENAMER] Skipping regex rename: ORC-only step.", header="SKIPPED")
            return
        renamer = OrcRenamer(self.context)
        renamer.rename_with_regex(self.context.extracted_dir)


# Manual registration (hidden from GUI AST parser; controlled automatically in ORC mode)
register_postprocessor('clean_regex')(CleanRegexPostProcessor)
