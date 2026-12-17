#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
from datetime import datetime, timezone
from .base_processor import BaseFileProcessor
from ...classes.elk_registry import register_elk_processor


@register_elk_processor("registry")
class RegistryJsonProcessor(BaseFileProcessor):
    """Processeur ECS/SIEM pour les fichiers Registre, Amcache et AppCompatCache au format DFIR-Ogre (.jsonl)."""

    DEFAULT_PATTERNS = {
        r'^.*\.reg_keys\.jsonl$': "registry_keys",
        r'^.*\.reg_systeminfo\.jsonl$': "registry_systeminfo",
        r'^.*\.reg_autoruns\.jsonl$': "registry_autoruns",
        r'^.*\.x509_cert\.jsonl$': "registry_x509_cert",
        r'^.*\.clsid\.jsonl$': "registry_clsid",
        r'^.*\.scheduled_tasks\.jsonl$': "registry_scheduled_tasks",
        r'^.*\.shim_db\.jsonl$': "registry_shim_db",
        r'^.*\.user_profile\.jsonl$': "registry_user_profile",
        r'^.*\.subject_interface_package\.jsonl$': "registry_sip",
        r'^.*\.app_compat_cache\.jsonl$': "registry_app_compat_cache",
        r'^.*\.bam_dam\.jsonl$': "registry_bam_dam",
        r'^.*\.mass_storage\.jsonl$': "registry_mass_storage",
        r'^.*\.network_config\.jsonl$': "registry_network_config",
        r'^.*\.pending_rename\.jsonl$': "registry_pending_rename",
        r'^.*\.services(?:_control_set)?\.jsonl$': "registry_services",
        r'^.*\.backup_exclude\.jsonl$': "registry_backup_exclude",
        r'^.*\.amcache_driver\.jsonl$': "amcache_driver",
        r'^.*\.amcache_file\.jsonl$': "amcache_file",
        r'^.*\.amcache_program\.jsonl$': "amcache_program",
        r'^.*\.acmru\.jsonl$': "registry_acmru",
        r'^.*\.antifishing_file\.jsonl$': "registry_antifishing_file",
        r'^.*\.explorer_search_history\.jsonl$': "registry_explorer_search_history",
        r'^.*\.recent_app\.jsonl$': "registry_recent_app",
        r'^.*\.run_mru\.jsonl$': "registry_run_mru",
        r'^.*\.user_assist\.jsonl$': "registry_user_assist",
        r'^.*\.mui_cache\.jsonl$': "registry_mui_cache",
        r'^.*\.shellbags\.jsonl$': "registry_shellbags",
        r'^.*\.hive\.jsonl$': "registry_hive",
    }

    def __init__(self, case_name="unknown", machine_name="unknown"):
        super().__init__(case_name, machine_name)

    def _normalize_timestamp(self, timestamp_str: str) -> str:
        if not timestamp_str:
            return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        try:
            dt = datetime.fromisoformat(str(timestamp_str).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except (ValueError, TypeError):
            return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def process_file(self, filepath: str, **kwargs):
        dataset = kwargs.get("dataset") or "registry"

        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f):
                clean_line = line.strip()
                if not clean_line:
                    continue
                try:
                    raw_log = json.loads(clean_line)
                    metadata = raw_log.get("metadata") or {}
                    data = raw_log.get("data") or {}
                    data_type = raw_log.get("data_type") or metadata.get("data_type") or dataset
                    timestamp = self._normalize_timestamp(raw_log.get("timestamp"))

                    # Nettoyage des descripteurs de sécurité volumineux
                    cleaned_data = {
                        k: v for k, v in data.items()
                        if k not in ("security_descriptor", "key_security")
                    }

                    key_path = data.get("path") or data.get("key_path") or ""
                    hive_name = metadata.get("original_filename") or ""
                    val_name = data.get("name") or ""
                    val_data = data.get("data")
                    val_type = data.get("type") or ""

                    doc = {
                        "@timestamp": timestamp,
                        "event": {
                            "kind": "state",
                            "category": "registry",
                            "dataset": dataset,
                            "action": data_type,
                        },
                        "registry": {
                            "hive": os.path.basename(hive_name.replace("\\", "/")) if hive_name else None,
                            "path": key_path or None,
                            "value": val_name or None,
                            "data": {
                                "type": val_type or None,
                                "strings": [str(val_data)] if val_data is not None and val_data != "" else None,
                            },
                        },
                        "host": {
                            "name": metadata.get("computer") or self.machine_name,
                        },
                        "ogre": {
                            "data_type": data_type,
                            "timestamp_meaning": raw_log.get("timestamp_meaning"),
                            "description": raw_log.get("description"),
                            "additional_description": raw_log.get("additional_description"),
                            "original_filename": hive_name or None,
                            "data": cleaned_data,
                        },
                    }

                    related_user = raw_log.get("related_user")
                    if related_user:
                        doc["user"] = {"id": related_user}

                    if data_type == "app_compat_cache":
                        file_path = data.get("path") or data.get("file_path") or ""
                        if not file_path and isinstance(raw_log.get("description"), str) and raw_log["description"].startswith("path: "):
                            file_path = raw_log["description"][6:].strip()
                        if file_path:
                            doc["file"] = {
                                "path": file_path,
                                "name": os.path.basename(file_path.replace("\\", "/")),
                            }
                            doc["process"] = {"executable": file_path}

                    # Nettoyage des sous-dictionnaires None
                    doc["registry"]["data"] = {k: v for k, v in doc["registry"]["data"].items() if v is not None}
                    if not doc["registry"]["data"]:
                        del doc["registry"]["data"]
                    doc["registry"] = {k: v for k, v in doc["registry"].items() if v is not None}
                    doc["ogre"] = {k: v for k, v in doc["ogre"].items() if v is not None and v != ""}

                    doc = self.inject_wapp_info(doc)
                    yield doc, "registry"

                except Exception as e:
                    print(f"\n[Attention] Impossible de traiter l'enregistrement Registre Ogre #{i + 1} ({filepath}). Erreur: {type(e).__name__} - {e}\n")
