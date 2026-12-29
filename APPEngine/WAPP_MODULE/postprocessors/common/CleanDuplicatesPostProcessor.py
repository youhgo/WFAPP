import hashlib
import os
from pathlib import Path
from ...classes.BasePostProcessor import BasePostProcessor
from ...classes.Registry import register_postprocessor


@register_postprocessor('clean_duplicates')
class CleanDuplicatesPostProcessor(BasePostProcessor):
    """
    Cleans duplicated lines to lighten exports.
    """
    recommended = True
    importance = "Highly recommended"
    speed = "Fast"

    priority = 1
    requires = []
    default_enabled = True

    def run(self) -> None:
        dir_to_clean = self.context.result_parsed_dir
        self.logger.info("[CLEAN DUPLICATE] Start", header="START")
        try:
            for file in Path(dir_to_clean).rglob("*"):
                if not file.is_file() or file.name.endswith(".tmp"):
                    continue
                # Preserve exact request frequency in IIS access logs and avoid high RAM sets on >100 MB bulk CSVs
                if file.name == "iis_access.csv" or file.stat().st_size > 100 * 1024 * 1024:
                    continue
                tmp_file = file.with_name(file.name + ".dedup.tmp")
                seen_hashes = set()
                try:
                    with open(file, 'r', encoding='utf-8', errors='ignore') as src, \
                            open(tmp_file, 'w', encoding='utf-8') as dst:
                        for line in src:
                            h = hashlib.blake2b(line.encode('utf-8', errors='ignore'), digest_size=8).digest()
                            if h not in seen_hashes:
                                seen_hashes.add(h)
                                dst.write(line)
                    os.replace(tmp_file, file)
                finally:
                    if tmp_file.exists():
                        tmp_file.unlink()
            self.logger.info("[CLEAN DUPLICATE] Finished", header="FINISHED")
        except Exception as e:
            self.logger.error(f"[CLEAN DUPLICATE] Error: {e}", header="ERROR")
