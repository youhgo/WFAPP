#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
from datetime import datetime, timezone
from .base_processor import BaseFileProcessor
from ...classes.elk_registry import register_elk_processor


@register_elk_processor("lnk")
class LnkJsonProcessor(BaseFileProcessor):
    """Processeur ECS/SIEM pour les fichiers LNK et JumpList au format DFIR-Ogre (.jsonl)."""

    DEFAULT_PATTERNS = {
        r'^.*\.lnk\.jsonl$': "lnk",
        r'^.*\.jumplist\.jsonl$': "jumplist",
    }

    def __init__(self, case_name="unknown", machine_name="unknown"):
        super().__init__(case_name, machine_name)

    def _format_lnk_timestamp(self, time_str: str):
        if not time_str:
            return None
        try:
            dt = datetime.fromisoformat(str(time_str).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except (ValueError, TypeError):
            try:
                dt = datetime.strptime(str(time_str), "%Y-%m-%d %H:%M:%S")
                return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, TypeError):
                return None

    def _get_valid_timestamp(self, raw_log: dict) -> str:
        # Format Ogre
        ts = self._format_lnk_timestamp(raw_log.get("timestamp"))
        if ts:
            return ts
        data = raw_log.get("data") or {}
        for key in ["file_modif_date", "file_creation_date"]:
            ts = self._format_lnk_timestamp(data.get(key))
            if ts:
                return ts
        header = data.get("header") or raw_log.get("header") or {}
        for key in ["modified_time", "accessed_time", "creation_time"]:
            ts = self._format_lnk_timestamp(header.get(key))
            if ts:
                return ts
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _process_ogre_log(self, raw_log: dict, dataset: str) -> dict:
        final_timestamp = self._get_valid_timestamp(raw_log)
        metadata = raw_log.get("metadata") or {}
        ogre_data = raw_log.get("data") or {}

        header = ogre_data.get("header") or {}
        lnk_data = ogre_data.get("data") or {}
        extra = ogre_data.get("extra") or {}
        link_info = ogre_data.get("link_info") or {}

        env_loc = extra.get("environmental_variables_location") or extra.get("ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK") or {}
        target_path = (
            env_loc.get("target_unicode")
            or env_loc.get("target_ansi")
            or link_info.get("local_base_path")
            or ogre_data.get("target_path")
            or lnk_data.get("relative_path")
        )

        orig_filename = metadata.get("original_filename") or ""
        base_doc = {
            "@timestamp": final_timestamp,
            "event": {
                "kind": "event",
                "category": "file",
                "dataset": dataset,
                "original": json.dumps(raw_log),
            },
            "host": {
                "name": metadata.get("computer") or self.machine_name,
            },
            "file": {
                "path": target_path or orig_filename or None,
                "name": os.path.basename((target_path or orig_filename).replace("\\", "/")) if (target_path or orig_filename) else None,
                "size": ogre_data.get("size") or header.get("file_size"),
                "directory": lnk_data.get("working_directory"),
                "lnk": {
                    "original_filename": orig_filename or None,
                    "description": lnk_data.get("description"),
                    "icon_location": lnk_data.get("icon_location"),
                    "command_line_arguments": lnk_data.get("command_line_arguments"),
                    "flags": header.get("link_flags"),
                    "creation_time": self._format_lnk_timestamp(ogre_data.get("file_creation_date") or header.get("creation_time")),
                    "modified_time": self._format_lnk_timestamp(ogre_data.get("file_modif_date") or header.get("modified_time")),
                    "accessed_time": self._format_lnk_timestamp(header.get("accessed_time")),
                },
            },
        }
        base_doc["file"]["lnk"] = {k: v for k, v in base_doc["file"]["lnk"].items() if v is not None}
        base_doc["file"] = {k: v for k, v in base_doc["file"].items() if v is not None}
        return self.inject_wapp_info(base_doc)

    def process_file(self, filepath: str, **kwargs):
        dataset = kwargs.get("dataset") or "lnk"
        print(f"  -> Lecture du fichier LNK/JumpList Ogre : {filepath}")
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f):
                clean_line = line.strip()
                if not clean_line:
                    continue
                try:
                    record = json.loads(clean_line)
                    if "data" in record:
                        yield self._process_ogre_log(record, dataset), "lnk"
                except Exception as e:
                    print(f"\n[Attention] Impossible de traiter l'enregistrement LNK #{i + 1} du fichier {filepath}. Erreur: {e}\n")
