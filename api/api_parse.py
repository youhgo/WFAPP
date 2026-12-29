import json
import os
import re
import shutil
import sys
import time
import uuid  # Replaced random.randint
import traceback
from werkzeug.utils import secure_filename  # Crucial addition for security
from flask import Blueprint, request, url_for, jsonify, make_response
from flask_login import login_required
from worker import celery

parse_api = Blueprint('parse_api', __name__)
WAPP_API = "https://wapp.localhost"
SHARED_FOLDER_PATH = "/python-docker/shared_files/"
DEPOT_FOLDER_PATH = os.environ.get("API_DEPOT_FOLDER_PATH", os.path.join(SHARED_FOLDER_PATH, "depot"))
CHUNKS_FOLDER_PATH = os.path.join(DEPOT_FOLDER_PATH, ".chunks")
WORKING_FOLDER_PATH = os.path.join(SHARED_FOLDER_PATH, "work")
LOG_FOLDER_PATH = os.path.join(WORKING_FOLDER_PATH, "execution_logs")

os.makedirs(DEPOT_FOLDER_PATH, exist_ok=True)
os.makedirs(CHUNKS_FOLDER_PATH, exist_ok=True)
os.makedirs(WORKING_FOLDER_PATH, exist_ok=True)
os.makedirs(LOG_FOLDER_PATH, exist_ok=True)

# Allowed extensions (additional security)
ALLOWED_EXTENSIONS = {'.zip', '.7z', '.tar', '.gz', '.tgz', '.xz', '.bz2', '.json'}
_UPLOAD_ID_RE = re.compile(r'^[a-zA-Z0-9_-]{8,64}$')

@parse_api.route('/upload_orc_bits', methods=['POST', 'BITS_POST'])
def upload_orc_bits():
    """
    Minimal BITS server implementation to allow DFIR-ORC to upload directly.
    """
    packet_type = request.headers.get('BITS-Packet-Type')
    
    if not packet_type:
        return jsonify({"error": "Missing BITS-Packet-Type header"}), 400
        
    if packet_type == 'Ping':
        response = make_response()
        response.headers['BITS-Packet-Type'] = 'Ack'
        response.headers['BITS-Supported-Protocols'] = '1.5'
        response.headers['Content-Length'] = '0'
        return response, 200
        
    elif packet_type == 'Create-Session':
        response = make_response()
        session_id = str(uuid.uuid4())
        response.headers['BITS-Packet-Type'] = 'Ack'
        response.headers['BITS-Session-Id'] = session_id
        response.headers['BITS-Supported-Protocols'] = '1.5'
        response.headers['Content-Length'] = '0'
        return response, 200
        
    elif packet_type == 'Fragment':
        session_id = request.headers.get('BITS-Session-Id')
        if not session_id:
            return "Missing BITS-Session-Id", 400
            
        file_path = os.path.join(DEPOT_FOLDER_PATH, f"bits_temp_{session_id}.tmp")
        
        with open(file_path, "ab") as f:
            f.write(request.get_data())
            
        response = make_response()
        response.headers['BITS-Packet-Type'] = 'Ack'
        response.headers['BITS-Session-Id'] = session_id
        response.headers['Content-Length'] = '0'
        return response, 200
        
    elif packet_type == 'Close-Session':
        session_id = request.headers.get('BITS-Session-Id')
        if not session_id:
            return "Missing BITS-Session-Id", 400
            
        old_file_path = os.path.join(DEPOT_FOLDER_PATH, f"bits_temp_{session_id}.tmp")
        new_file_name = f"DFIR-ORC_BITS_{session_id}.zip"
        new_file_path = os.path.join(DEPOT_FOLDER_PATH, new_file_name)
        
        if os.path.exists(old_file_path):
            os.rename(old_file_path, new_file_path)
            
        # Trigger Celery Task automatically for ORC archive
        case_name = request.args.get('caseName', 'BITS_Auto_Ingest')
        machine_name = request.args.get('machineName', f"Host_{session_id[:8]}")
        
        content = {
            "archiveType": "ORC",
            "caseName": case_name,
            "machineName": machine_name
        }
        
        task = celery.send_task("tasks.parse_archive", args=[content, new_file_name], queue="parse")
            
        response = make_response()
        response.headers['BITS-Packet-Type'] = 'Ack'
        response.headers['BITS-Session-Id'] = session_id
        response.headers['Content-Length'] = '0'
        return response, 200
        
    elif packet_type == 'Cancel-Session':
        session_id = request.headers.get('BITS-Session-Id')
        old_file_path = os.path.join(DEPOT_FOLDER_PATH, f"bits_temp_{session_id}.tmp")
        if os.path.exists(old_file_path):
            os.remove(old_file_path)
            
        response = make_response()
        response.headers['BITS-Packet-Type'] = 'Ack'
        response.headers['BITS-Session-Id'] = session_id
        response.headers['Content-Length'] = '0'
        return response, 200

    return jsonify({"error": "Unknown BITS-Packet-Type"}), 400




def _sanitize_upload_content(content, is_ogre_mode):
    """Validate and enforce server-side archiveType and parser_config flags."""
    if not isinstance(content, dict):
        content = {}
    if is_ogre_mode:
        if content.get("archiveType") not in ("ORC", "KAPE"):
            content["archiveType"] = "ORC"
        if "parser_config" in content and isinstance(content["parser_config"], dict):
            allowed_ogre = [
                "wazuh", "elk", "extract", "rename_from_orc", "restore",
                "process", "network", "system_info", "scripts", "forensic_extras",
                "iis_logs", "text_logs",
                "clean_duplicates", "create_timeline", "ogre_timeline", "ai_export"
            ]
            for k in list(content["parser_config"].keys()):
                if not k.startswith("ogre_") and k not in allowed_ogre:
                    content["parser_config"][k] = False
            # Ensure mandatory modules are always enabled
            content["parser_config"]["extract"] = 1
            content["parser_config"]["ogre_preprocessor"] = 1
            content["parser_config"]["ogre_generic"] = 1
            if content.get("archiveType") == "KAPE":
                content["parser_config"]["ogre_timeline"] = False
                content["parser_config"]["rename_from_orc"] = False
    else:
        # UAC / Linux Mode: ensure no Windows Ogre flags are enabled
        if not content.get("archiveType"):
            content["archiveType"] = "UAC"
        if "parser_config" in content and isinstance(content["parser_config"], dict):
            for k in list(content["parser_config"].keys()):
                if k.startswith("ogre_"):
                    content["parser_config"][k] = False
    return content


def _queue_parse_task(content, file_name):
    """Dispatch archive parsing task to Celery and build standard 202 response."""
    task = celery.send_task("tasks.parse_archive", args=[content, file_name], queue="parse")
    status_uri = url_for('wapp_api.get_task_status', task_id=task.id)
    run_uri = url_for('wapp_api.running_log', task_id=task.id)
    return {
        "message": "Your analysis request has been sent to the queue",
        "taskId": str(task.id),
        "statusUrl": f"{WAPP_API}{status_uri}",
        "runLogUrl": f"{WAPP_API}{run_uri}"
    }


def _cleanup_stale_chunks(max_age_seconds=86400):
    """Best-effort cleanup of abandoned chunk upload folders older than 24h."""
    try:
        now = time.time()
        for entry in os.scandir(CHUNKS_FOLDER_PATH):
            if entry.is_dir() and (now - entry.stat().st_mtime) > max_age_seconds:
                shutil.rmtree(entry.path, ignore_errors=True)
    except OSError:
        pass


def _process_upload(is_ogre_mode):
    try:
        # 1. Validate file presence
        if 'file' not in request.files:
            return jsonify({"error": "No file provided in the request"}), 400

        file = request.files['file']
        if file.filename == '':
            return jsonify({"error": "Filename is empty"}), 400

        # Optional but recommended: Check extension
        ext = os.path.splitext(file.filename)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            return jsonify({"error": f"Extension {ext} not allowed"}), 400

        # 2. Securing and renaming
        safe_filename = secure_filename(os.path.basename(file.filename)) or f"archive{ext}"
        unique_prefix = uuid.uuid4().hex[:8]
        file_name = f"{unique_prefix}__{safe_filename}"

        file_path = os.path.join(DEPOT_FOLDER_PATH, file_name)
        file.save(file_path)

        # 3. Validate JSON data
        if 'json' not in request.form:
            return jsonify({"error": "The 'json' field is missing from the form"}), 400

        try:
            content = json.loads(request.form['json'])
        except json.JSONDecodeError:
            return jsonify({"error": "The 'json' field contains an invalid format"}), 400

        content = _sanitize_upload_content(content, is_ogre_mode)

        # 4. Send to Celery
        response = _queue_parse_task(content, file_name)

        # Using 202 (Accepted) code suitable for asynchronous tasks
        return jsonify(response), 202

    except Exception as e:
        sys.stderr.write(f"\n[CRITICAL ERROR] process_upload: {traceback.format_exc()}\n")
        return jsonify({"error": "An internal error occurred while processing the request"}), 500


@parse_api.route('/upload_chunk', methods=['POST'])
@login_required
def upload_chunk():
    """Receive a single archive chunk and store it atomically on the shared volume."""
    try:
        upload_id = (request.form.get('uploadId') or '').strip()
        filename = (request.form.get('filename') or '').strip()
        raw_index = request.form.get('chunkIndex')
        raw_total = request.form.get('totalChunks')

        if not _UPLOAD_ID_RE.match(upload_id):
            return jsonify({"error": "Invalid uploadId"}), 400

        ext = os.path.splitext(filename)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            return jsonify({"error": f"Extension {ext} not allowed"}), 400

        try:
            chunk_index = int(raw_index)
            total_chunks = int(raw_total)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid chunkIndex or totalChunks"}), 400

        if chunk_index < 0 or total_chunks < 1 or chunk_index >= total_chunks:
            return jsonify({"error": "Out-of-range chunkIndex"}), 400

        if 'chunk' not in request.files:
            return jsonify({"error": "Missing chunk data"}), 400

        chunk_dir = os.path.join(CHUNKS_FOLDER_PATH, upload_id)
        os.makedirs(chunk_dir, exist_ok=True)
        if chunk_index == 0:
            _cleanup_stale_chunks()

        part_path = os.path.join(chunk_dir, f"chunk_{chunk_index:06d}.part")
        tmp_path = f"{part_path}.{uuid.uuid4().hex[:6]}.tmp"
        request.files['chunk'].save(tmp_path)
        os.replace(tmp_path, part_path)

        return jsonify({"status": "ok", "uploadId": upload_id, "chunkIndex": chunk_index}), 200
    except Exception:
        sys.stderr.write(f"\n[CRITICAL ERROR] upload_chunk: {traceback.format_exc()}\n")
        return jsonify({"error": "Failed to store upload chunk"}), 500


@parse_api.route('/upload_complete', methods=['POST'])
@login_required
def upload_complete():
    """Assemble uploaded chunks into the depot and queue the Celery parsing task."""
    assembling_path = None
    chunk_dir = None
    try:
        data = request.get_json(silent=True) or {}
        upload_id = (data.get('uploadId') or '').strip()
        filename = (data.get('filename') or '').strip()
        mode = (data.get('mode') or 'ogre').strip().lower()
        content = data.get('json') or {}

        if not _UPLOAD_ID_RE.match(upload_id):
            return jsonify({"error": "Invalid uploadId"}), 400

        ext = os.path.splitext(filename)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            return jsonify({"error": f"Extension {ext} not allowed"}), 400

        try:
            total_chunks = int(data.get('totalChunks'))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid totalChunks"}), 400

        if total_chunks < 1:
            return jsonify({"error": "totalChunks must be >= 1"}), 400

        chunk_dir = os.path.join(CHUNKS_FOLDER_PATH, upload_id)
        if not os.path.isdir(chunk_dir):
            return jsonify({"error": "Upload session not found"}), 404

        chunk_paths = []
        for idx in range(total_chunks):
            p = os.path.join(chunk_dir, f"chunk_{idx:06d}.part")
            if not os.path.isfile(p):
                return jsonify({"error": f"Missing chunk {idx}/{total_chunks}"}), 400
            chunk_paths.append(p)

        safe_filename = secure_filename(os.path.basename(filename)) or f"archive{ext}"
        unique_prefix = uuid.uuid4().hex[:8]
        file_name = f"{unique_prefix}__{safe_filename}"
        final_path = os.path.join(DEPOT_FOLDER_PATH, file_name)
        assembling_path = os.path.join(DEPOT_FOLDER_PATH, f".assembling_{file_name}")

        with open(assembling_path, "wb") as out_f:
            for cp in chunk_paths:
                with open(cp, "rb") as in_f:
                    shutil.copyfileobj(in_f, out_f, length=1024 * 1024)

        os.replace(assembling_path, final_path)
        assembling_path = None
        shutil.rmtree(chunk_dir, ignore_errors=True)

        content = _sanitize_upload_content(content, is_ogre_mode=(mode == 'ogre'))
        response = _queue_parse_task(content, file_name)
        return jsonify(response), 202
    except Exception:
        if assembling_path and os.path.exists(assembling_path):
            try:
                os.remove(assembling_path)
            except OSError:
                pass
        sys.stderr.write(f"\n[CRITICAL ERROR] upload_complete: {traceback.format_exc()}\n")
        return jsonify({"error": "Failed to assemble uploaded archive"}), 500


@parse_api.route('/upload_abort', methods=['POST'])
@login_required
def upload_abort():
    """Remove temporary chunks for an aborted or cancelled upload."""
    data = request.get_json(silent=True) or {}
    upload_id = (data.get('uploadId') or '').strip()
    if not _UPLOAD_ID_RE.match(upload_id):
        return jsonify({"error": "Invalid uploadId"}), 400
    chunk_dir = os.path.join(CHUNKS_FOLDER_PATH, upload_id)
    shutil.rmtree(chunk_dir, ignore_errors=True)
    return jsonify({"status": "aborted"}), 200

@parse_api.route('/parse_ogre', methods=['POST'])
@login_required
def parse_ogre():
    return _process_upload(is_ogre_mode=True)

@parse_api.route('/parse_uac', methods=['POST'])
@login_required
def parse_uac():
    return _process_upload(is_ogre_mode=False)