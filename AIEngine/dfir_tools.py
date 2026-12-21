import csv
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

try:
    import duckdb  # type: ignore
except ImportError:
    duckdb = None

_SQL_DANGER_RE = re.compile(
    r";|\b(INSERT|UPDATE|DELETE|DROP|ALTER|COPY|ATTACH|DETACH|CREATE|PRAGMA|UNION|CALL|EXPORT|IMPORT|INSTALL|LOAD|SET|RESET|FORCE|DESCRIBE|SHOW|USE|EXEC|EXECUTE|read_csv|read_csv_auto|read_json|read_json_auto|read_parquet|read_text|read_blob|glob|getenv)\b",
    re.IGNORECASE,
)
_SQL_COMMENT_RE = re.compile(r"--|/\*")
_SQL_QUOTED_STR_RE = re.compile(r"'(?:[^']|'')*'")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_.\- ]+$")


class DfirToolbox:
    """
    Read-only analytical toolbox over WFAPP / LAPP parsed outputs.
    Prioritizes `parsed/parsed_for_ia/` (normalized JSONL, high_signal_timeline.jsonl,
    host_summary.json, schema_catalog.json, timeline_buckets.json) with transparent
    fallback to `parsed/parsed_for_human/*.csv` and `parsed/timeline/*.csv`.
    """

    def __init__(self, machine_dir: Path, separator: str = "|"):
        self.machine_dir = Path(machine_dir).resolve()
        self.parsed_dir = self.machine_dir / "parsed"
        self.ia_dir = self.parsed_dir / "parsed_for_ia"
        self.ia_artifacts_dir = self.ia_dir / "artifacts"
        self.ia_bulk_dir = self.ia_dir / "bulk"
        self.human_dir = self.parsed_dir / "parsed_for_human"
        self.timeline_dir = self.parsed_dir / "timeline"
        self.separator = separator

    def _has_ia_pack(self) -> bool:
        return (self.ia_dir / "schema_catalog.json").exists()

    def _resolve_safe_file(self, filename: str) -> Path:
        clean_name = Path(filename).name
        if not clean_name or clean_name in (".", ".."):
            raise FileNotFoundError(f"Artifact not found: {filename}")
        stem = Path(clean_name).stem
        candidates = [
            (self.ia_artifacts_dir, f"{stem}.jsonl"),
            (self.ia_dir, clean_name),
            (self.ia_dir, f"{stem}.jsonl"),
            (self.ia_bulk_dir, f"{stem}.jsonl"),
            (self.human_dir, clean_name),
            (self.human_dir, f"{stem}.csv"),
            (self.timeline_dir, clean_name),
        ]
        for base, target_name in candidates:
            if not base.exists():
                continue
            cand = (base / target_name).resolve()
            if cand.exists() and cand.is_file() and cand.parent == base.resolve():
                return cand
        raise FileNotFoundError(f"Artifact not found: {clean_name}")

    def _duckdb_source_expr(self, path: Path) -> str:
        if path.suffix.lower() == ".jsonl":
            return "read_json_auto(?, format='newline_delimited', union_by_name=true, maximum_object_size=16777216)"
        delim = ","
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                first_line = f.readline()
            delim = self.separator if first_line.count(self.separator) >= first_line.count(",") else ","
        except Exception:
            delim = self.separator
        safe_delim = delim.replace("'", "''")
        return f"read_csv_auto(?, delim='{safe_delim}', header=true, ignore_errors=true, all_varchar=true)"

    @staticmethod
    def _validate_where(where_clause: str) -> str:
        w = (where_clause or "").strip()
        if not w:
            return ""
        # Mask single-quoted SQL string literals so search keywords like 'Update' or '/create' are allowed
        unquoted = _SQL_QUOTED_STR_RE.sub("''", w)
        if unquoted.count("'") % 2 != 0:
            raise ValueError("Unbalanced single quotes in WHERE clause.")
        if _SQL_DANGER_RE.search(unquoted) or _SQL_COMMENT_RE.search(unquoted):
            raise ValueError("Only read-only WHERE expressions are allowed.")
        return w

    @staticmethod
    def _safe_select_cols(columns: str) -> str:
        if not columns or not columns.strip():
            return "*"
        cols = []
        for raw in columns.split(","):
            c = raw.strip().strip('"')
            if c and _SAFE_IDENT_RE.match(c):
                cols.append(f'"{c}"')
        return ", ".join(cols) if cols else "*"

    @staticmethod
    def _safe_order_by(order_by: str, available_cols: Optional[set] = None) -> str:
        o = (order_by or "").strip()
        if not o:
            return ""
        parts = []
        for seg in o.split(","):
            tokens = seg.strip().split()
            if not tokens:
                continue
            col = tokens[0].strip('"')
            if not _SAFE_IDENT_RE.match(col):
                continue
            if available_cols is not None and col not in available_cols:
                continue
            direction = tokens[1].upper() if len(tokens) > 1 and tokens[1].upper() in ("ASC", "DESC") else "ASC"
            parts.append(f'"{col}" {direction}')
        return (" ORDER BY " + ", ".join(parts)) if parts else ""

    @staticmethod
    def _summarize_timeline_buckets(buckets: Dict[str, Any]) -> Dict[str, Any]:
        if not buckets:
            return {}
        realistic = [(day, info) for day, info in buckets.items() if "2000-01-01" <= day <= "2035-12-31"]
        if not realistic:
            realistic = list(buckets.items())
        peak_days = dict(
            sorted(realistic, key=lambda kv: (kv[1].get("total", 0), kv[0]), reverse=True)[:10]
        )
        recent_days = dict(sorted(realistic, key=lambda kv: kv[0], reverse=True)[:25])
        return {
            "total_days": len(buckets),
            "peak_days": peak_days,
            "recent_days": recent_days,
        }

    def list_artifacts(self, tier: str = "all") -> Dict[str, Any]:
        tier_filter = (tier or "all").strip().lower()
        if self._has_ia_pack():
            schema = json.loads((self.ia_dir / "schema_catalog.json").read_text(encoding="utf-8"))
            if tier_filter in ("artifacts", "bulk"):
                schema["artifacts"] = [a for a in schema.get("artifacts", []) if a.get("tier") == tier_filter]
            buckets_path = self.ia_dir / "timeline_buckets.json"
            if buckets_path.exists():
                buckets = json.loads(buckets_path.read_text(encoding="utf-8"))
                schema["timeline_buckets_summary"] = self._summarize_timeline_buckets(buckets)
            return schema

        artifacts: List[Dict[str, Any]] = []
        for folder, kind in ((self.human_dir, "parsed_for_human"), (self.timeline_dir, "timeline")):
            if not folder.exists():
                continue
            for p in sorted(folder.glob("*.csv")):
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        header_line = f.readline().strip()
                        cols = next(csv.reader([header_line], delimiter=self.separator), []) if header_line else []
                    artifacts.append({
                        "name": p.stem,
                        "file": p.name,
                        "tier": kind,
                        "size_bytes": p.stat().st_size,
                        "columns": cols,
                    })
                except Exception:
                    continue
        return {"machine_dir": self.machine_dir.name, "artifacts": artifacts}

    @staticmethod
    def _compact_summary_payload(payload: Dict[str, Any], max_chars: int = 20000) -> Dict[str, Any]:
        """Shrink long highlight/network lists in-place so the JSON stays structured and <= max_chars."""
        if len(json.dumps(payload, ensure_ascii=False, default=str)) <= max_chars:
            return payload

        for per_cat_cap in (8, 4, 2):
            compacted = dict(payload)
            highlights = compacted.get("security_highlights")
            if isinstance(highlights, dict):
                compacted_hl: Dict[str, Any] = {}
                for hk, hv in highlights.items():
                    if isinstance(hv, list) and len(hv) > per_cat_cap:
                        compacted_hl[hk] = hv[-per_cat_cap:]
                        compacted_hl[f"{hk}__total"] = len(hv)
                    else:
                        compacted_hl[hk] = hv
                compacted["security_highlights"] = compacted_hl
            net = compacted.get("network")
            if isinstance(net, dict) and isinstance(net.get("listening_or_active"), list) and len(net["listening_or_active"]) > 15:
                net_copy = dict(net)
                net_copy["listening_or_active"] = net["listening_or_active"][:15]
                net_copy["listening_or_active__total"] = len(net["listening_or_active"])
                compacted["network"] = net_copy
            compacted["summary_compacted"] = True
            compacted["note"] = "Use query_csv() or query_timeline() for complete artifact rows."
            if len(json.dumps(compacted, ensure_ascii=False, default=str)) <= max_chars:
                return compacted
        return compacted

    def get_system_summary(self, section: str = "all") -> Dict[str, Any]:
        sec = (section or "all").strip().lower()
        ia_summary = self.ia_dir / "host_summary.json"
        if ia_summary.exists():
            data = json.loads(ia_summary.read_text(encoding="utf-8"))
            if sec and sec != "all":
                section_map = {
                    "host": "host",
                    "users": "notable_users",
                    "notable_users": "notable_users",
                    "groups": "notable_groups",
                    "network": "network",
                    "security_highlights": "security_highlights",
                    "highlights": "security_highlights",
                    "activity_counters": "activity_counters",
                    "counters": "activity_counters",
                }
                key = section_map.get(sec)
                if key and key in data:
                    sub = {"platform": data.get("platform"), "section": key, key: data[key]}
                    return self._compact_summary_payload(sub, max_chars=21000)
            return self._compact_summary_payload(data, max_chars=21000)

        summary: Dict[str, Any] = {}
        for candidate in ("uac_system_info.csv", "uac_users.csv", "uac_groups.csv", "Systeminfo.csv", "systeminfo.csv", "ogre_systeminfo.csv"):
            path = self.human_dir / candidate
            if path.exists():
                summary[candidate] = self._read_rows(path, limit=60)
        return summary

    def query_csv(
        self,
        filename: str,
        where_clause: str = "",
        columns: str = "",
        order_by: str = "",
        limit: int = 50,
    ) -> Dict[str, Any]:
        limit = max(1, min(int(limit or 50), 200))
        path = self._resolve_safe_file(filename)
        where_sql = self._validate_where(where_clause)

        if duckdb is not None:
            con = duckdb.connect(database=":memory:")
            try:
                src_expr = self._duckdb_source_expr(path)
                schema_rel = con.execute(f"SELECT * FROM {src_expr} LIMIT 0", [str(path)])
                available_cols = [d[0] for d in schema_rel.description]
                sel_cols = self._safe_select_cols(columns or "")
                ord_sql = self._safe_order_by(order_by or "", available_cols=set(available_cols))
                sql = f"SELECT {sel_cols} FROM {src_expr}"
                if where_sql:
                    sql += f" WHERE {where_sql}"
                sql += f"{ord_sql} LIMIT {limit}"
                try:
                    rel = con.execute(sql, [str(path)])
                except Exception as sql_err:
                    return {
                        "error": str(sql_err),
                        "filename": path.name,
                        "available_columns": available_cols,
                    }
                cols = [d[0] for d in rel.description]
                rows = [dict(zip(cols, r)) for r in rel.fetchall()]
                return {"filename": path.name, "row_count": len(rows), "rows": rows}
            finally:
                con.close()

        rows = self._read_rows(path, limit=limit, filter_text=where_sql)
        return {"filename": path.name, "row_count": len(rows), "rows": rows}

    def aggregate_artifact(
        self,
        filename: str,
        group_by: str,
        where_clause: str = "",
        limit: int = 30,
    ) -> Dict[str, Any]:
        limit = max(1, min(int(limit or 30), 100))
        col = (group_by or "").strip().strip('"')
        if not col or not _SAFE_IDENT_RE.match(col):
            raise ValueError(f"Invalid group_by column: {group_by}")
        path = self._resolve_safe_file(filename)
        where_sql = self._validate_where(where_clause)

        if duckdb is not None:
            con = duckdb.connect(database=":memory:")
            try:
                src_expr = self._duckdb_source_expr(path)
                schema_rel = con.execute(f"SELECT * FROM {src_expr} LIMIT 0", [str(path)])
                available_cols = [d[0] for d in schema_rel.description]
                if col not in available_cols:
                    return {
                        "error": f"Column '{col}' not found in {path.name}",
                        "filename": path.name,
                        "available_columns": available_cols,
                    }
                sql = f'SELECT COALESCE(CAST("{col}" AS VARCHAR), \'\') AS "{col}", COUNT(*) AS count FROM {src_expr}'
                if where_sql:
                    sql += f" WHERE {where_sql}"
                sql += f' GROUP BY "{col}" ORDER BY count DESC LIMIT {limit}'
                try:
                    rel = con.execute(sql, [str(path)])
                except Exception as sql_err:
                    return {
                        "error": str(sql_err),
                        "filename": path.name,
                        "available_columns": available_cols,
                    }
                cols = [d[0] for d in rel.description]
                rows = [dict(zip(cols, r)) for r in rel.fetchall()]
                return {"filename": path.name, "group_by": col, "rows": rows}
            finally:
                con.close()

        cnt = Counter()
        for r in self._read_rows(path, limit=50_000, filter_text=where_sql):
            cnt[str(r.get(col, ""))] += 1
        return {
            "filename": path.name,
            "group_by": col,
            "rows": [{col: k, "count": v} for k, v in cnt.most_common(limit)],
        }

    def query_timeline(
        self,
        start_ts: str = "",
        end_ts: str = "",
        keyword: str = "",
        data_type: str = "",
        limit: int = 100,
    ) -> Dict[str, Any]:
        limit = max(1, min(int(limit or 100), 200))
        start_ts = (start_ts or "").strip()
        end_ts = (end_ts or "").strip()
        keyword = (keyword or "").strip()
        data_type = (data_type or "").strip()
        ia_tl = self.ia_dir / "high_signal_timeline.jsonl"

        if ia_tl.exists():
            return self._query_ia_timeline(ia_tl, start_ts, end_ts, keyword, data_type, limit)

        # Fallback: parsed/timeline/*.csv or parsed_for_human/small_timeline.csv
        tl_files = sorted(self.timeline_dir.glob("*.csv")) if self.timeline_dir.exists() else []
        if not tl_files:
            small_tl = self.human_dir / "small_timeline.csv"
            if small_tl.exists():
                tl_files = [small_tl]
        if not tl_files:
            return {"error": "No timeline found in parsed_for_ia/, parsed/timeline/, or small_timeline.csv."}
        tl_path = tl_files[0]

        if duckdb is not None:
            con = duckdb.connect(database=":memory:")
            try:
                src_expr = self._duckdb_source_expr(tl_path)
                rel_cols = con.execute(f"SELECT * FROM {src_expr} LIMIT 0", [str(tl_path)])
                header = [d[0] for d in rel_cols.description]
                header_set = set(header)

                if "DATE" in header_set and "TIME" in header_set:
                    ts_expr = "(\"DATE\" || ' ' || \"TIME\")"
                else:
                    ts_col = next((c for c in ("timestamp", "ts", "datetime") if c in header_set), "timestamp")
                    ts_expr = f'"{ts_col}"'

                clauses = []
                params: List[Any] = [str(tl_path)]
                if start_ts and ("DATE" in header_set and "TIME" in header_set or ts_col in header_set):
                    clauses.append(f"{ts_expr} >= ?")
                    params.append(start_ts.replace("T", " ").rstrip("Z"))
                if end_ts and ("DATE" in header_set and "TIME" in header_set or ts_col in header_set):
                    clauses.append(f"{ts_expr} <= ?")
                    params.append(end_ts.replace("T", " ").rstrip("Z"))

                type_col = next((c for c in ("data_type", "ArtifactType") if c in header_set), None)
                if data_type and type_col:
                    clauses.append(f'"{type_col}" ILIKE ?')
                    params.append(f"%{data_type}%")
                if keyword:
                    text_cols = [c for c in ("description", "additional_description", "related_user", "Details") if c in header_set]
                    if text_cols:
                        clauses.append("(" + " OR ".join(f'"{c}" ILIKE ?' for c in text_cols) + ")")
                        params.extend([f"%{keyword}%"] * len(text_cols))

                sql = f"SELECT * FROM {src_expr}"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += f" LIMIT {limit}"
                rel = con.execute(sql, params)
                cols = [d[0] for d in rel.description]
                rows = [dict(zip(cols, r)) for r in rel.fetchall()]
                return {"filename": tl_path.name, "row_count": len(rows), "rows": rows}
            finally:
                con.close()

        return {"filename": tl_path.name, "rows": self._read_rows(tl_path, limit=limit, filter_text=keyword)}

    def _query_ia_timeline(
        self, ia_tl: Path, start_ts: str, end_ts: str, keyword: str, data_type: str, limit: int
    ) -> Dict[str, Any]:
        if duckdb is not None:
            con = duckdb.connect(database=":memory:")
            try:
                src = "read_json_auto(?, format='newline_delimited', union_by_name=true)"
                schema_rel = con.execute(f"SELECT * FROM {src} LIMIT 0", [str(ia_tl)])
                available_cols = [d[0] for d in schema_rel.description]
                avail_set = set(available_cols)

                wanted_cols = [c for c in ("ts", "source", "user", "summary") if c in avail_set]
                select_expr = ", ".join(f'"{c}"' for c in wanted_cols) if wanted_cols else "*"

                clauses = []
                params: List[Any] = [str(ia_tl)]
                if start_ts and "ts" in avail_set:
                    clauses.append("ts >= ?")
                    params.append(start_ts.strip().replace(" ", "T").rstrip("Z"))
                if end_ts and "ts" in avail_set:
                    clauses.append("ts <= ?")
                    params.append(end_ts.strip().replace(" ", "T").rstrip("Z"))
                if data_type and "source" in avail_set:
                    clauses.append("source ILIKE ?")
                    params.append(f"%{data_type}%")
                if keyword:
                    text_cols = [c for c in ("summary", "user", "source") if c in avail_set]
                    if text_cols:
                        clauses.append("(" + " OR ".join(f'COALESCE(CAST("{c}" AS VARCHAR), \'\') ILIKE ?' for c in text_cols) + ")")
                        kw = f"%{keyword}%"
                        params.extend([kw] * len(text_cols))

                sql = f"SELECT {select_expr} FROM {src}"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += f" LIMIT {limit}"
                rel = con.execute(sql, params)
                cols = [d[0] for d in rel.description]
                rows = [dict(zip(cols, r)) for r in rel.fetchall()]
                return {"filename": ia_tl.name, "row_count": len(rows), "rows": rows}
            finally:
                con.close()

        matches = []
        s_norm = start_ts.strip().replace(" ", "T").rstrip("Z")
        e_norm = end_ts.strip().replace(" ", "T").rstrip("Z")
        kw_low = keyword.lower()
        dt_low = data_type.lower()
        with open(ia_tl, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                ts_v = obj.get("ts", "")
                if s_norm and ts_v < s_norm:
                    continue
                if e_norm and ts_v > e_norm:
                    continue
                if dt_low and dt_low not in (obj.get("source") or "").lower():
                    continue
                if kw_low and kw_low not in line.lower():
                    continue
                matches.append(obj)
                if len(matches) >= limit:
                    break
        return {"filename": ia_tl.name, "row_count": len(matches), "rows": matches}

    def search_ioc(self, pattern: str, include_large: bool = False, limit: int = 50) -> Dict[str, Any]:
        limit = max(1, min(int(limit or 50), 150))
        if not pattern:
            return {"hits": []}

        jsonl_regex = None
        try:
            regex = re.compile(pattern, re.IGNORECASE)
            if "\\\\" in pattern:
                try:
                    jsonl_regex = re.compile(pattern.replace("\\\\", "\\\\\\\\"), re.IGNORECASE)
                except re.error:
                    jsonl_regex = None
        except re.error:
            regex = re.compile(re.escape(pattern), re.IGNORECASE)
            if "\\" in pattern:
                jsonl_regex = re.compile(re.escape(pattern.replace("\\", "\\\\")), re.IGNORECASE)
        hits: List[Dict[str, Any]] = []

        search_files: List[Path] = []
        if self.ia_artifacts_dir.exists():
            # Scan compact normalized artifacts first, then high_signal_timeline
            search_files.extend(sorted(self.ia_artifacts_dir.glob("*.jsonl")))
            ia_tl = self.ia_dir / "high_signal_timeline.jsonl"
            if ia_tl.exists():
                search_files.append(ia_tl)
            if include_large and self.human_dir.exists():
                search_files.extend(
                    sorted(
                        p for p in self.human_dir.glob("*.csv")
                        if p.stem != "small_timeline" and not (self.ia_artifacts_dir / f"{p.stem}.jsonl").exists()
                    )
                )
        elif self.human_dir.exists():
            search_files.extend(sorted(self.human_dir.glob("*.csv")))

        for p in search_files:
            # Always scan artifacts/*.jsonl and high_signal_timeline.jsonl; apply 50MB guard only to raw CSV bulk files
            is_ia_tl = p.name == "high_signal_timeline.jsonl"
            if not include_large and not is_ia_tl and p.suffix.lower() == ".csv" and p.stat().st_size > 50 * 1024 * 1024:
                continue
            try:
                is_jsonl = p.suffix.lower() == ".jsonl"
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    header_line = "" if is_jsonl else f.readline().strip()
                    start_ln = 1 if is_jsonl else 2
                    for idx, line in enumerate(f, start=start_ln):
                        if regex.search(line) or (is_jsonl and jsonl_regex is not None and jsonl_regex.search(line)):
                            hit: Dict[str, Any] = {"file": p.name, "line": idx, "raw": line.strip()[:500]}
                            if header_line:
                                hit["header"] = header_line
                            hits.append(hit)
                            if len(hits) >= limit:
                                return {"pattern": pattern, "truncated": True, "hits": hits}
            except Exception:
                continue
        return {"pattern": pattern, "truncated": False, "hits": hits}

    def _read_rows(self, path: Path, limit: int = 50, filter_text: str = "") -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        flt = (filter_text or "").lower()
        if path.suffix.lower() == ".jsonl":
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if flt and flt not in line.lower():
                        continue
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        continue
                    if len(rows) >= limit:
                        break
            return rows

        with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
            reader = csv.DictReader(f, delimiter=self.separator)
            for row in reader:
                if flt and not any(flt in (v or "").lower() for v in row.values()):
                    continue
                rows.append(row)
                if len(rows) >= limit:
                    break
        return rows

    @staticmethod
    def get_openai_tools_schema() -> List[Dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "list_artifacts",
                    "description": "List all available parsed artifacts (columns, row counts, real min/max dates) plus compact timeline_buckets_summary.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "tier": {
                                "type": "string",
                                "description": "Optional filter: 'all' (default), 'artifacts', or 'bulk'.",
                            }
                        },
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_system_summary",
                    "description": "Get pre-extracted host profile, users, network state, and high-signal security highlights (host_summary.json).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "section": {
                                "type": "string",
                                "description": "Optional section: 'all' (default), 'host', 'users', 'network', 'security_highlights', or 'activity_counters'.",
                            }
                        },
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "query_csv",
                    "description": "Query a parsed artifact (JSONL in parsed_for_ia/ or CSV fallback) with SQL WHERE, optional column projection, and ORDER BY.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "filename": {"type": "string", "description": "Artifact name (e.g. 4624, 4688, powershell_console_history, uac_persistence, uac_auth_logs)"},
                            "where_clause": {"type": "string", "description": "Optional SQL WHERE condition (e.g. \"EventCategory = 'ssh'\" or \"logon_type = '10'\")"},
                            "columns": {"type": "string", "description": "Optional comma-separated columns to return"},
                            "order_by": {"type": "string", "description": "Optional ORDER BY clause (e.g. 'DATE DESC, TIME DESC')"},
                            "limit": {"type": "integer", "description": "Max rows to return (default 50, max 200)"},
                        },
                        "required": ["filename"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "aggregate_artifact",
                    "description": "Aggregate/count distinct values in a column (GROUP BY + COUNT DESC) on any parsed artifact.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "filename": {"type": "string", "description": "Artifact name (e.g. 4624, 4688, uac_auth_logs, ogre_mft)"},
                            "group_by": {"type": "string", "description": "Column name to group by (e.g. ip_address, target_user_name, new_process_name)"},
                            "where_clause": {"type": "string", "description": "Optional SQL WHERE filter"},
                            "limit": {"type": "integer", "description": "Top N groups (default 30, max 100)"},
                        },
                        "required": ["filename", "group_by"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "query_timeline",
                    "description": "Query the chronological high_signal_timeline (works for ORC, KAPE, and UAC) by time range, keyword, or source.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "start_ts": {"type": "string", "description": "Start timestamp (YYYY-MM-DD HH:MM:SS)"},
                            "end_ts": {"type": "string", "description": "End timestamp (YYYY-MM-DD HH:MM:SS)"},
                            "keyword": {"type": "string", "description": "Case-insensitive keyword filter"},
                            "data_type": {"type": "string", "description": "Filter by source artifact name (e.g. 4624, 7045, uac_auth_logs, ogre_prefetch)"},
                            "limit": {"type": "integer", "description": "Max rows (default 100, max 200)"},
                        },
                        "required": [],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "search_ioc",
                    "description": "Regex/substring search across all artifacts and high-signal timeline.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "pattern": {"type": "string", "description": "Regex or IOC string to search (IP, hash, username, binary, etc.)"},
                            "include_large": {"type": "boolean", "description": "Include >50MB bulk files (MFT, Hive, USN, Syslog, Journald, Bodyfile)"},
                            "limit": {"type": "integer", "description": "Max hits (default 50)"},
                        },
                        "required": ["pattern"],
                    },
                },
            },
        ]

    def execute_tool(self, name: str, arguments_json: Any) -> str:
        dispatch: Dict[str, Callable[..., Any]] = {
            "list_artifacts": lambda tier="all", **_: self.list_artifacts(tier=tier),
            "get_system_summary": lambda section="all", **_: self.get_system_summary(section=section),
            "query_csv": lambda filename, where_clause="", columns="", order_by="", limit=50, **_: self.query_csv(
                filename, where_clause or "", columns or "", order_by or "", limit or 50
            ),
            "aggregate_artifact": lambda filename, group_by, where_clause="", limit=30, **_: self.aggregate_artifact(
                filename, group_by, where_clause or "", limit or 30
            ),
            "query_timeline": lambda start_ts="", end_ts="", keyword="", data_type="", limit=100, **_: self.query_timeline(
                start_ts or "", end_ts or "", keyword or "", data_type or "", limit or 100
            ),
            "search_ioc": lambda pattern, include_large=False, limit=50, **_: self.search_ioc(
                pattern, bool(include_large), limit or 50
            ),
        }
        fn = dispatch.get(name)
        if not fn:
            return json.dumps({"error": f"Unknown tool: {name}"})
        try:
            if isinstance(arguments_json, dict):
                args = arguments_json
            elif arguments_json:
                args = json.loads(arguments_json)
            else:
                args = {}
            if not isinstance(args, dict):
                args = {}
            res = fn(**args)
            serialized = json.dumps(res, ensure_ascii=False, default=str)
            max_chars = 24000
            if len(serialized) <= max_chars:
                return serialized
            # Trim list payloads cleanly so tool output stays valid JSON
            if isinstance(res, dict):
                for list_key in ("rows", "hits", "artifacts"):
                    if isinstance(res.get(list_key), list) and res[list_key]:
                        trimmed = dict(res)
                        items = list(res[list_key])
                        while items and len(json.dumps(trimmed, ensure_ascii=False, default=str)) > max_chars:
                            cut = max(1, len(items) // 2)
                            items = items[: len(items) - cut]
                            trimmed[list_key] = items
                            trimmed["truncated"] = True
                        serialized_trimmed = json.dumps(trimmed, ensure_ascii=False, default=str)
                        if len(serialized_trimmed) <= max_chars:
                            return serialized_trimmed
            return json.dumps({"truncated": True, "preview": serialized[: max_chars - 64]}, ensure_ascii=False)
        except Exception as e:
            return json.dumps({"error": str(e)})
