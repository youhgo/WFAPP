import csv
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List

try:
    import duckdb  # type: ignore
except ImportError:
    duckdb = None


class DfirToolbox:
    """
    Read-only analytical toolbox over WFAPP / LAPP parsed outputs
    (parsed/parsed_for_human/*.csv and parsed/timeline/*.csv).
    Uses DuckDB when available for fast SQL queries, with a pure-Python CSV fallback.
    """

    def __init__(self, machine_dir: Path, separator: str = "|"):
        self.machine_dir = Path(machine_dir).resolve()
        self.parsed_dir = self.machine_dir / "parsed"
        self.human_dir = self.parsed_dir / "parsed_for_human"
        self.timeline_dir = self.parsed_dir / "timeline"
        self.separator = separator

    def _resolve_safe_csv(self, filename: str) -> Path:
        clean_name = Path(filename).name
        for base in (self.human_dir, self.timeline_dir):
            candidate = (base / clean_name).resolve()
            if candidate.exists() and candidate.is_file() and (
                candidate.parent == self.human_dir.resolve() or candidate.parent == self.timeline_dir.resolve()
            ):
                return candidate
        raise FileNotFoundError(f"Artifact not found: {clean_name}")

    def list_artifacts(self) -> Dict[str, Any]:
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
                        "filename": p.name,
                        "category": kind,
                        "size_bytes": p.stat().st_size,
                        "columns": cols,
                    })
                except Exception:
                    continue
        return {"machine_dir": str(self.machine_dir), "artifacts": artifacts}

    def get_system_summary(self) -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        for candidate in ("uac_system_info.csv", "uac_users.csv", "uac_groups.csv", "Systeminfo.csv", "ogre_systeminfo.csv"):
            path = self.human_dir / candidate
            if path.exists():
                summary[candidate] = self._read_csv_rows(path, limit=60)
        return summary

    def query_csv(self, filename: str, where_sql: str = "", limit: int = 50) -> Dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        path = self._resolve_safe_csv(filename)

        if duckdb is not None:
            if where_sql and re.search(r";|\b(INSERT|UPDATE|DELETE|DROP|ALTER|COPY|ATTACH)\b", where_sql, re.IGNORECASE):
                raise ValueError("Only read-only WHERE expressions are allowed.")
            con = duckdb.connect(database=":memory:")
            try:
                sql = f"SELECT * FROM read_csv_auto(?, delim=?, header=true, ignore_errors=true, all_varchar=true)"
                if where_sql.strip():
                    sql += f" WHERE {where_sql.strip()}"
                sql += f" LIMIT {limit}"
                rel = con.execute(sql, [str(path), self.separator])
                cols = [d[0] for d in rel.description]
                rows = [dict(zip(cols, r)) for r in rel.fetchall()]
                return {"filename": path.name, "row_count": len(rows), "rows": rows}
            finally:
                con.close()

        # Pure-Python fallback
        rows = self._read_csv_rows(path, limit=limit, filter_text=where_sql)
        return {"filename": path.name, "row_count": len(rows), "rows": rows}

    def query_timeline(
        self,
        start_ts: str = "",
        end_ts: str = "",
        keyword: str = "",
        data_type: str = "",
        limit: int = 100,
    ) -> Dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        tl_files = sorted(self.timeline_dir.glob("*.csv")) if self.timeline_dir.exists() else []
        if not tl_files:
            return {"error": "No timeline CSV found in parsed/timeline/."}
        tl_path = tl_files[0]

        if duckdb is not None:
            con = duckdb.connect(database=":memory:")
            try:
                with open(tl_path, "r", encoding="utf-8", errors="ignore") as f:
                    header = next(csv.reader([f.readline()], delimiter=self.separator), [])
                has_date_time = "DATE" in header and "TIME" in header
                ts_expr = "(\"DATE\" || ' ' || \"TIME\")" if has_date_time else "\"timestamp\""

                clauses = []
                params: List[Any] = [str(tl_path), self.separator]
                if start_ts:
                    clauses.append(f"{ts_expr} >= ?")
                    params.append(start_ts.replace("T", " ").rstrip("Z"))
                if end_ts:
                    clauses.append(f"{ts_expr} <= ?")
                    params.append(end_ts.replace("T", " ").rstrip("Z"))
                if data_type:
                    clauses.append("\"data_type\" ILIKE ?")
                    params.append(f"%{data_type}%")
                if keyword:
                    clauses.append("(\"description\" ILIKE ? OR \"additional_description\" ILIKE ? OR \"related_user\" ILIKE ?)")
                    kw = f"%{keyword}%"
                    params.extend([kw, kw, kw])

                sql = f"SELECT * FROM read_csv_auto(?, delim=?, header=true, ignore_errors=true, all_varchar=true)"
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += f" LIMIT {limit}"
                rel = con.execute(sql, params)
                cols = [d[0] for d in rel.description]
                rows = [dict(zip(cols, r)) for r in rel.fetchall()]
                return {"filename": tl_path.name, "row_count": len(rows), "rows": rows}
            finally:
                con.close()

        # Pure-Python fallback
        matches: List[Dict[str, Any]] = []
        s_norm = start_ts.replace("T", " ").rstrip("Z")
        e_norm = end_ts.replace("T", " ").rstrip("Z")
        kw_low = keyword.lower()
        dt_low = data_type.lower()

        with open(tl_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f, delimiter=self.separator)
            for row in reader:
                ts_val = f"{row.get('DATE', '')} {row.get('TIME', '')}".strip() if "DATE" in row else row.get("timestamp", "")
                if s_norm and ts_val < s_norm:
                    continue
                if e_norm and ts_val > e_norm:
                    continue
                if dt_low and dt_low not in (row.get("data_type") or "").lower():
                    continue
                if kw_low and not any(kw_low in (v or "").lower() for v in row.values()):
                    continue
                matches.append(row)
                if len(matches) >= limit:
                    break
        return {"filename": tl_path.name, "row_count": len(matches), "rows": matches}

    def search_ioc(self, pattern: str, include_large: bool = False, limit: int = 50) -> Dict[str, Any]:
        limit = max(1, min(int(limit), 150))
        if not pattern:
            return {"hits": []}

        regex = re.compile(pattern, re.IGNORECASE)
        hits: List[Dict[str, Any]] = []
        if not self.human_dir.exists():
            return {"hits": hits}

        for p in sorted(self.human_dir.glob("*.csv")):
            if not include_large and p.stat().st_size > 50 * 1024 * 1024:
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    header_line = f.readline().strip()
                    for idx, line in enumerate(f, start=2):
                        if regex.search(line):
                            hits.append({
                                "file": p.name,
                                "line": idx,
                                "header": header_line,
                                "raw": line.strip()[:500],
                            })
                            if len(hits) >= limit:
                                return {"pattern": pattern, "truncated": True, "hits": hits}
            except Exception:
                continue
        return {"pattern": pattern, "truncated": False, "hits": hits}

    def _read_csv_rows(self, path: Path, limit: int = 50, filter_text: str = "") -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        flt = (filter_text or "").lower()
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f, delimiter=self.separator)
            for row in reader:
                if flt and not any(flt in (v or "").lower() for v in row.values()):
                    continue
                rows.append(row)
                if len(rows) >= limit:
                    break
        return rows

    def get_openai_tools_schema(self) -> List[Dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "list_artifacts",
                    "description": "List all available parsed CSV artifacts and timeline files with their columns and sizes.",
                    "parameters": {"type": "object", "properties": {}, "required": []},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_system_summary",
                    "description": "Get system metadata, users, and groups for the analyzed machine.",
                    "parameters": {"type": "object", "properties": {}, "required": []},
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "query_csv",
                    "description": "Query a CSV file in parsed_for_human/ using an optional SQL WHERE clause (DuckDB).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "filename": {"type": "string", "description": "CSV filename (e.g. uac_persistence.csv, uac_auth_logs.csv)"},
                            "where_clause": {"type": "string", "description": "Optional SQL WHERE condition (e.g. \"EventCategory = 'ssh'\")"},
                            "limit": {"type": "integer", "description": "Max rows to return (default 50, max 200)"},
                        },
                        "required": ["filename"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "query_timeline",
                    "description": "Query the unified chronological timeline by time range, keyword, or data_type.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "start_ts": {"type": "string", "description": "Start timestamp (YYYY-MM-DD HH:MM:SS)"},
                            "end_ts": {"type": "string", "description": "End timestamp (YYYY-MM-DD HH:MM:SS)"},
                            "keyword": {"type": "string", "description": "Case-insensitive keyword filter"},
                            "data_type": {"type": "string", "description": "Filter by data_type (e.g. uac_auth_log, uac_process)"},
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
                    "description": "Regex/substring search across all parsed_for_human CSV artifacts.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "pattern": {"type": "string", "description": "Regex or IOC string to search (IP, hash, username, binary, etc.)"},
                            "include_large": {"type": "boolean", "description": "Include >50MB files like bodyfile/syslog"},
                            "limit": {"type": "integer", "description": "Max hits (default 50)"},
                        },
                        "required": ["pattern"],
                    },
                },
            },
        ]

    def execute_tool(self, name: str, arguments_json: str) -> str:
        dispatch: Dict[str, Callable[..., Any]] = {
            "list_artifacts": self.list_artifacts,
            "get_system_summary": self.get_system_summary,
            "query_csv": lambda filename, where_clause="", limit=50: self.query_csv(filename, where_clause, limit),
            "query_timeline": self.query_timeline,
            "search_ioc": self.search_ioc,
        }
        fn = dispatch.get(name)
        if not fn:
            return json.dumps({"error": f"Unknown tool: {name}"})
        try:
            args = json.loads(arguments_json) if arguments_json else {}
            res = fn(**args)
            return json.dumps(res, ensure_ascii=False, default=str)[:24000]
        except Exception as e:
            return json.dumps({"error": str(e)})
