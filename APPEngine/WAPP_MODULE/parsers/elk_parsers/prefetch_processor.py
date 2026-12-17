#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
from datetime import datetime, timezone
from .base_processor import BaseFileProcessor
from ...classes.elk_registry import register_elk_processor


@register_elk_processor("processes")
class PrefetchJsonProcessor(BaseFileProcessor):
    """Processeur ECS/SIEM pour les fichiers Prefetch au format DFIR-Ogre (.prefetch.jsonl)."""

    DEFAULT_PATTERNS = {
        r'^.*\.prefetch\.jsonl$': "prefetch",
        r'^.*\.pf\.jsonl$': "prefetch",
        r'^prefetch\.jsonl$': "prefetch",
    }

    def __init__(self, case_name="unknown", machine_name="unknown"):
        super().__init__(case_name, machine_name)

    def _normalize_timestamp(self, timestamp_str: str):
        if not timestamp_str or str(timestamp_str).upper() == "N/A":
            return None
        try:
            dt = datetime.fromisoformat(str(timestamp_str).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except (ValueError, TypeError):
            try:
                dt = datetime.strptime(str(timestamp_str), "%Y-%m-%d %H:%M:%S")
                return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            except (ValueError, TypeError):
                return None

    def _build_doc(self, timestamp: str, executable: str, dataset: str, original_record: str,
                   computer: str = None, prefetch_hash=None, run_count=None, path_hints=None, run_key=None) -> dict:
        doc = {
            "@timestamp": timestamp,
            "event": {
                "kind": "event",
                "category": "process",
                "dataset": dataset,
                "action": "execution",
                "type": "start",
                "original": original_record,
            },
            "host": {
                "name": computer or self.machine_name,
            },
            "process": {
                "name": os.path.basename(executable.replace("\\", "/")) if executable else None,
                "executable": executable or None,
                "run_count": run_count,
            },
            "prefetch": {
                "hash": prefetch_hash,
                "run_key": run_key,
                "path_hints": path_hints if path_hints else None,
            },
        }
        if prefetch_hash:
            doc["process"]["hash"] = {"prefetch": prefetch_hash}
        if run_key:
            doc["event"]["name"] = str(run_key).replace(" ", "_")

        doc["process"] = {k: v for k, v in doc["process"].items() if v is not None}
        doc["prefetch"] = {k: v for k, v in doc["prefetch"].items() if v is not None}
        if not doc["prefetch"]:
            del doc["prefetch"]

        return self.inject_wapp_info(doc)

    def _process_ogre_record(self, record: dict, dataset: str):
        metadata = record.get("metadata") or {}
        data = record.get("data") or {}
        original_record = json.dumps(record)
        computer = metadata.get("computer") or self.machine_name

        executable = data.get("executable") or data.get("Executable") or ""
        path_hints = data.get("path_hints") or data.get("PathHints") or []
        prefetch_hash = data.get("prefetch_hash") or data.get("hash") or data.get("Prefetch Hash")
        run_count = data.get("run_count") or data.get("Run Count")

        run_times = data.get("last_run_times") or data.get("run_times") or data.get("Run Times")
        emitted = False

        if isinstance(run_times, dict):
            for run_key, ts_str in run_times.items():
                ts = self._normalize_timestamp(ts_str)
                if ts:
                    emitted = True
                    yield self._build_doc(ts, executable, dataset, original_record, computer, prefetch_hash, run_count, path_hints, run_key)
        elif isinstance(run_times, list):
            for idx, ts_str in enumerate(run_times):
                ts = self._normalize_timestamp(ts_str)
                if ts:
                    emitted = True
                    yield self._build_doc(ts, executable, dataset, original_record, computer, prefetch_hash, run_count, path_hints, f"Run_Time_{idx}")

        if not emitted:
            ts = self._normalize_timestamp(record.get("timestamp")) or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            yield self._build_doc(ts, executable, dataset, original_record, computer, prefetch_hash, run_count, path_hints)

    def process_file(self, filepath: str, **kwargs):
        dataset = kwargs.get("dataset") or "prefetch"
        print(f"  -> Traitement du fichier Prefetch Ogre : {filepath} (dataset: {dataset})")

        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f):
                clean_line = line.strip()
                if not clean_line:
                    continue
                try:
                    record = json.loads(clean_line)
                    if "data" in record:
                        for doc in self._process_ogre_record(record, dataset):
                            yield doc, "processes"
                except Exception as e:
                    print(f"\n[Attention] Impossible de traiter l'enregistrement Prefetch #{i + 1} du fichier {filepath}. Erreur: {e}\n")
