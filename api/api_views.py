import sys
from datetime import datetime
import os
import uuid
import re
import fcntl

from flask import Blueprint, Response, jsonify, render_template, request, send_from_directory, abort
from flask_login import login_user, logout_user, login_required, current_user
from worker import celery
from extensions import db, login_manager
from models import User   # ✅ Import model

wapp_api = Blueprint('wapp_api', __name__)
SHARED_FOLDER_PATH = "/python-docker/shared_files/"
DB_FOLDER_PATH = "/python-docker/db/"
DEPOT_FOLDER_PATH = os.path.join(SHARED_FOLDER_PATH, "depot")
WORKING_FOLDER_PATH = os.path.join(SHARED_FOLDER_PATH, "work")
LOG_FOLDER_PATH = os.path.join(WORKING_FOLDER_PATH, "execution_logs")
RESOURCES_FOLDER_PATH = "/python-docker/ressources"


# Profile and Admin page
@wapp_api.route("/admin/users")
@login_required
def users_admin():
    return render_template("users.html")


# API to fetch the list of users
@wapp_api.route("/api/users", methods=["GET"])
@login_required
def list_users():
    if not current_user.is_admin:
        return jsonify({"message": "Access forbidden"}), 403
    users = User.query.all()
    # Include admin status and api key in the response
    return jsonify([{"id": u.id, "username": u.username, "is_admin": u.is_admin, "api_key": u.api_key} for u in users])


# API to update a user
@wapp_api.route("/api/users/<int:user_id>", methods=["PUT"])
@login_required
def update_user(user_id):
    if not current_user.is_admin:
        return jsonify({"message": "Access forbidden"}), 403
    data = request.get_json()
    user = User.query.get_or_404(user_id)
    if "username" in data:
        user.username = data["username"]
    if "password" in data:
        user.set_password(data["password"])
    # Add logic to update the admin status
    if "is_admin" in data:
        user.is_admin = data["is_admin"]
    if "api_key" in data:
        user.api_key = data["api_key"]
    if data.get("generate_api_key"):
        user.api_key = str(uuid.uuid4())
    if data.get("revoke_api_key"):
        user.api_key = None
        
    db.session.commit()
    return jsonify({"message": "User updated", "api_key": user.api_key})


# API to delete a user
@wapp_api.route("/api/users/<int:user_id>", methods=["DELETE"])
@login_required
def delete_user(user_id):
    if not current_user.is_admin:
        return jsonify({"message": "Access forbidden"}), 403
    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    return jsonify({"message": "User deleted"})

# Make sure to apply the same logic to other admin routes.


@wapp_api.route("/index")
@login_required
def gui_index():
    return render_template('index.html')


@wapp_api.route("/login_page")
def login_page():
    return render_template("login.html")


# User loader function
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@login_manager.request_loader
def load_user_from_request(request):
    api_key = request.headers.get('X-API-Key')
    if not api_key:
        auth_header = request.headers.get('Authorization')
        if auth_header and auth_header.startswith('Bearer '):
            api_key = auth_header.split('Bearer ', 1)[1]
    if api_key:
        user = User.query.filter_by(api_key=api_key).first()
        if user:
            return user
    return None

@wapp_api.route('/api/me', methods=['GET'])
@login_required
def get_me():
    return jsonify({
        "id": current_user.id,
        "username": current_user.username,
        "is_admin": current_user.is_admin,
        "api_key": current_user.api_key
    })


@wapp_api.route('/api/me/api_key', methods=['POST'])
@login_required
def manage_my_api_key():
    data = request.get_json() or {}
    
    if data.get("action") == "revoke":
        current_user.api_key = None
    elif data.get("action") == "generate":
        current_user.api_key = str(uuid.uuid4())
    else:
        return jsonify({"message": "Invalid action. Use 'revoke' or 'generate'"}), 400
        
    db.session.commit()
    return jsonify({"message": "API key updated successfully", "api_key": current_user.api_key})


@wapp_api.route('/api/register', methods=['POST'])
@login_required
def register():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({"message": "Username and password are required"}), 400

    existing_user = User.query.filter_by(username=username).first()
    if existing_user:
        return jsonify({"message": "Username already exists"}), 409

    new_user = User(username=username)
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.commit()
    return jsonify({"message": "User created successfully"}), 201


@wapp_api.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    user = User.query.filter_by(username=username).first()
    if user and user.check_password(password):
        login_user(user)
        return jsonify({"message": "Logged in successfully"}), 200
    else:
        return jsonify({"message": "Invalid username or password"}), 401


@wapp_api.route('/api/logout', methods=['POST'])
@login_required
def logout():
    """Logs out the current user and redirects them to the login page."""
    logout_user()
    return jsonify({"message": "Successfully logged out"}), 200


@wapp_api.route("/")
def index():
    dt_string = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    response = {
        "message": "Welcome to Windows Forensic Artefact Parser Project",
        "status": "OK",
        "serveurTime": "{}".format(dt_string)
    }
    return jsonify(response)

@wapp_api.route('/api/stop_task/<task_id>', methods=['POST'])
@login_required
def stop_single_task(task_id):
    try:
        celery.control.revoke(task_id, terminate=True, signal='SIGKILL')
        response = {
            "message": f"Task {task_id} killed.",
            "status": "OK"
        }
        return jsonify(response)
    except Exception as e:
        response = {
            "message": f"An error occurred: {str(e)}",
            "status": "ERROR"
        }
        return jsonify(response), 500


@wapp_api.route('/api/get_running_tasks')
@login_required
def get_running_tasks():
    inspector = celery.control.inspect()
    active_tasks = inspector.active() or {}
    reserved_tasks = inspector.reserved() or {}
    
    tasks_with_status = {}
    
    def process_task_dict(task_dict):
        for worker, tasks in task_dict.items():
            if worker not in tasks_with_status:
                tasks_with_status[worker] = []
            for task in tasks:
                task_id = task.get("id")
                # Get real-time status from AsyncResult
                res = celery.AsyncResult(task_id)
                task["status"] = res.state
                
                # Extract archive name from args string
                args_str = str(task.get("args", ""))
                archive_name = "Unknown Archive"
                import re
                # Try to extract the last string parameter which is usually the filename
                match = re.search(r"'([^']+)'(?:\]|\)|,?\s*)$", args_str)
                if match:
                    archive_name = match.group(1)
                elif ".zip" in args_str or ".7z" in args_str or ".tar" in args_str:
                    match = re.search(r"'([^']+\.(?:zip|7z|tar|gz|bz2))'", args_str)
                    if match:
                        archive_name = match.group(1)
                        
                task["archive_name"] = archive_name
                tasks_with_status[worker].append(task)

    process_task_dict(active_tasks)
    process_task_dict(reserved_tasks)

    response = {
        "active": tasks_with_status,
        "killedTasks": []
    }
    return jsonify(response)


def stop_task(task_list):
    l_killed_tasks = []
    for task_info in task_list:
        task_id = task_info.get('id', "")
        if task_id:
            celery.control.revoke(task_id, terminate=True, signal='SIGKILL')
            l_killed_tasks.append(task_id)
    return l_killed_tasks


@wapp_api.route('/api/get_running_tasks_parse')
@login_required
def get_parser_tasks():
    all_nodes = celery.control.inspect()
    worker_parser_name = get_parser_worker_name(all_nodes)
    worker_parser_tasks = all_nodes.active().get(worker_parser_name, [])
    return worker_parser_tasks


def get_parser_worker_name(all_nodes):
    for node in all_nodes.active().keys():
        if "parser" in node:
            return node

@wapp_api.route('/api/get_parser_worker_name')
@login_required
def get_parser_worker_name_api():
    all_nodes = celery.control.inspect()
    return jsonify(get_parser_worker_name(all_nodes))


@wapp_api.route('/api/get_worker_details')
@login_required
def get_worker_details_api():
    all_nodes = celery.control.inspect()
    return jsonify(all_nodes.stats())


@wapp_api.route('/api/get_task_status/<task_id>')
@login_required
def get_task_status(task_id):
    task = celery.AsyncResult(task_id)
    response = {
        "task_id": task.id,
        "task_status": task.status,
        "task_result": task.result if task.result else "Still running"
    }
    return jsonify(response)


@wapp_api.route('/api/running_log/<task_id>')
@login_required
def running_log(task_id):
    log_file = os.path.join(LOG_FOLDER_PATH, f"{task_id}_running.log")
    try:
        with open(log_file, "r") as f:
            return Response(f.read(), mimetype='text/plain')
    except IOError:
        return jsonify({"ERROR": "Log file not found", "TASKID": task_id}), 404
    except Exception as e:
        return jsonify({"ERROR": str(e), "TASKID": task_id}), 500


@wapp_api.route('/api/download/dfir-orc-full')
@login_required
def download_dfir_orc_classic():
    try:
        orc_classic_path = os.path.join(RESOURCES_FOLDER_PATH, "config_classic")
        print("Trying to send:", os.path.join(orc_classic_path, 'DFIR-Orc.exe'), file=sys.stderr)
        return send_from_directory(
            directory=orc_classic_path,
            path="DFIR-Orc.exe",
            as_attachment=True
        )
    except FileNotFoundError:
        abort(404, description="DFIR-Orc.exe not found in resources folder.")
    except Exception as e:
        print(f"Error during download: {e}", file=sys.stderr)
        abort(500, description="Internal Server Error during download.")


@wapp_api.route('/api/download/dfir-orc-offlinemode')
@login_required
def download_dfir_orc_offline():
    try:
        orc_offline_path = os.path.join(RESOURCES_FOLDER_PATH, "config_offline")
        print("Trying to send:", os.path.join(RESOURCES_FOLDER_PATH, 'DFIR-Orc_offline.exe'), file=sys.stderr)
        return send_from_directory(
            directory=orc_offline_path,
            path="DFIR-Orc_offline.exe",
            as_attachment=True
        )
    except FileNotFoundError:
        abort(404, description="DFIR-Orc_offline.exe not found in resources folder.")
    except Exception as e:
        print(f"Error during download: {e}", file=sys.stderr)
        abort(500, description="Internal Server Error during download.")


@wapp_api.route('/api/download/dfir-orc-wmem')
@login_required
def download_dfir_orc_wmemory():
    try:
        orc_wmem_path = os.path.join(RESOURCES_FOLDER_PATH, "config_wmemory")
        print("Trying to send:", os.path.join(orc_wmem_path, 'DFIR-Orc_wmem.exe'), file=sys.stderr)
        return send_from_directory(
            directory=orc_wmem_path,
            path="DFIR-Orc_wmem.exe",
            as_attachment=True
        )
    except FileNotFoundError:
        abort(404, description="DFIR-Orc_wmem.exe not found in resources folder.")
    except Exception as e:
        print(f"Error during download: {e}", file=sys.stderr)
        abort(500, description="Internal Server Error during download.")


@wapp_api.route('/api/download/uac')
@login_required
def download_uac_collector():
    try:
        uac_path = os.path.join(RESOURCES_FOLDER_PATH, "config_uac")
        print("Trying to send:", os.path.join(uac_path, 'uac.zip'), file=sys.stderr)
        return send_from_directory(
            directory=uac_path,
            path="uac.zip",
            as_attachment=True
        )
    except FileNotFoundError:
        abort(404, description="uac.zip not found in resources folder.")
    except Exception as e:
        print(f"Error during download: {e}", file=sys.stderr)
        abort(500, description="Internal Server Error during download.")

@wapp_api.route('/api/binaries/info', methods=['GET'])
@login_required
def get_binaries_info():
    binaries = [
        {
            "id": "classic",
            "name": "DFIR-ORC Classic",
            "filename": "DFIR-Orc.exe",
            "profile": "Standard / Recommandé",
            "description": "Profil complet de collecte standard DFIR-ORC (registres, MFT, journaux EVTX, autoruns, navigateurs).",
            "download_url": "/api/download/dfir-orc-full",
            "subfolder": "config_classic"
        },
        {
            "id": "offline",
            "name": "DFIR-ORC Mode Hors-Ligne",
            "filename": "DFIR-Orc_offline.exe",
            "profile": "Air-Gapped / Isolé",
            "description": "Profil optimisé pour les postes hors réseau. L'archive résultante est stockée localement sur le support cible.",
            "download_url": "/api/download/dfir-orc-offlinemode",
            "subfolder": "config_offline"
        },
        {
            "id": "wmem",
            "name": "DFIR-ORC WMemory",
            "filename": "DFIR-Orc_wmem.exe",
            "profile": "Acquisition Mémoire RAM",
            "description": "Configuration intégrant l'acquisition complète de la mémoire vive (RAM) à chaud ainsi que les artefacts système vitaux.",
            "download_url": "/api/download/dfir-orc-wmem",
            "subfolder": "config_wmemory"
        },
        {
            "id": "uac",
            "name": "UAC (Linux / Unix)",
            "filename": "uac.zip",
            "profile": "Linux / Unix Triage",
            "description": "Collecteur Unix-like Artifacts Collector (UAC) pour la collecte forensique à chaud sur systèmes Linux/Unix.",
            "download_url": "/api/download/uac",
            "subfolder": "config_uac"
        }
    ]
    for b in binaries:
        full_path = os.path.join(RESOURCES_FOLDER_PATH, b["subfolder"], b["filename"])
        if os.path.exists(full_path):
            stat = os.stat(full_path)
            b["exists"] = True
            b["size_bytes"] = stat.st_size
            b["size_mb"] = round(stat.st_size / (1024 * 1024), 2)
            b["modified"] = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        else:
            b["exists"] = False
            b["size_bytes"] = 0
            b["size_mb"] = 0
            b["modified"] = None
    return jsonify(binaries)


@wapp_api.route('/api/debug/list_resources')
@login_required
def list_resources_api():
    try:
        contents = os.listdir(RESOURCES_FOLDER_PATH)
        files = [f for f in contents if os.path.isfile(os.path.join(RESOURCES_FOLDER_PATH, f))]
        directories = [d for d in contents if os.path.isdir(os.path.join(RESOURCES_FOLDER_PATH, d))]
        response = {
            "status": "OK",
            "path_checked": RESOURCES_FOLDER_PATH,
            "contents": {
                "files": files,
                "directories": directories
            }
        }
        return jsonify(response)
    except FileNotFoundError:
        response = {
            "status": "ERROR",
            "message": f"The directory {RESOURCES_FOLDER_PATH} was not found."
        }
        return jsonify(response), 404
    except Exception as e:
        response = {
            "status": "ERROR",
            "message": f"An error occurred: {str(e)}"
        }
        return jsonify(response), 500

import re

import ast

def extract_plugin_info(file_path):
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=file_path)
    except Exception as e:
        print(f"AST Error reading {file_path}: {e}", file=sys.stderr)
        return None

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            is_plugin = False
            plugin_name = None
            plugin_type = None
            
            for decorator in node.decorator_list:
                if isinstance(decorator, ast.Call) and getattr(decorator.func, 'id', '') in ['register_pipeline', 'register_preprocessor', 'register_postprocessor']:
                    is_plugin = True
                    func_id = getattr(decorator.func, 'id', '')
                    if func_id == 'register_preprocessor': plugin_type = 'preprocessor'
                    elif func_id == 'register_pipeline': plugin_type = 'pipeline'
                    elif func_id == 'register_postprocessor': plugin_type = 'postprocessor'
                    
                    if decorator.args and isinstance(decorator.args[0], ast.Constant):
                        plugin_name = decorator.args[0].value
                    elif decorator.keywords:
                        for kw in decorator.keywords:
                            if kw.arg == 'name' and isinstance(kw.value, ast.Constant):
                                plugin_name = kw.value.value
            
            if is_plugin and plugin_name:
                description = ast.get_docstring(node)
                if description:
                    description = description.strip()
                else:
                    description = "No description available."
                    
                recommended = True
                importance = None
                speed = None
                hidden = False
                for item in node.body:
                    if isinstance(item, ast.Assign):
                        for target in item.targets:
                            target_id = getattr(target, 'id', '')
                            if target_id == 'recommended':
                                if isinstance(item.value, ast.Constant):
                                    recommended = item.value.value
                            elif target_id == 'importance':
                                if isinstance(item.value, ast.Constant):
                                    importance = item.value.value
                            elif target_id == 'speed':
                                if isinstance(item.value, ast.Constant):
                                    speed = item.value.value
                            elif target_id == 'hidden':
                                if isinstance(item.value, ast.Constant):
                                    hidden = item.value.value
                
                if hidden:
                    return None
                    
                return {
                    "name": plugin_name,
                    "description": description,
                    "recommended": recommended,
                    "importance": importance,
                    "speed": speed,
                    "type": plugin_type
                }
    return None

@wapp_api.route('/api/pipelines', methods=['GET'])
@login_required
def get_pipelines():
    base_app_engine = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "APPEngine"))
    scan_targets = [
        ("windows", "/python-docker/WAPP_MODULE/preprocessors", os.path.join(base_app_engine, "WAPP_MODULE", "preprocessors")),
        ("windows", "/python-docker/WAPP_MODULE/modules", os.path.join(base_app_engine, "WAPP_MODULE", "modules")),
        ("windows", "/python-docker/WAPP_MODULE/postprocessors", os.path.join(base_app_engine, "WAPP_MODULE", "postprocessors")),
        ("linux", "/python-docker/LAPP_MODULE/modules", os.path.join(base_app_engine, "LAPP_MODULE", "modules")),
    ]
    pipelines = []

    for os_target, docker_dir, local_dir in scan_targets:
        d = docker_dir if os.path.exists(docker_dir) else local_dir
        try:
            if os.path.exists(d):
                for root, _, files in os.walk(d):
                    for file_name in files:
                        if file_name.endswith('.py') and not file_name.startswith('__'):
                            file_path = os.path.join(root, file_name)
                            info = extract_plugin_info(file_path)
                            if info:
                                info["os"] = os_target
                                pipelines.append(info)
        except Exception as e:
            print(f"Error scanning directory {d}: {e}", file=sys.stderr)

    # Expose LAPP unified timeline & SIEM export toggles for the Linux/UAC UI
    pipelines.append({
        "name": "uac_timeline",
        "description": "Builds a unified chronologically sorted timeline from all timestamped UAC artifacts.",
        "recommended": True,
        "importance": "Highly recommended",
        "speed": "Fast",
        "type": "postprocessor",
        "os": "linux",
    })
    pipelines.append({
        "name": "uac_ai_export",
        "description": "Generates parsed/parsed_for_ia/ (normalized JSONL, host_summary.json, high_signal_timeline.jsonl) optimized for AI agents.",
        "recommended": True,
        "importance": "Recommended",
        "speed": "Fast",
        "type": "postprocessor",
        "os": "linux",
    })
    pipelines.append({
        "name": "siem_timeline",
        "description": "Exports the unified UAC timeline as *.timeline.csv so Vector streams it to the SIEM (Wazuh/ELK).",
        "recommended": False,
        "importance": "Optional",
        "speed": "Fast",
        "type": "export",
        "os": "linux",
    })

    return jsonify({"status": "OK", "pipelines": pipelines})


@wapp_api.route('/api/ogre_yaml_plugins', methods=['GET'])
@login_required
def get_ogre_yaml_plugins():
    yaml_path = "/python-docker/WAPP_MODULE/config/ogre.yaml"
    if not os.path.exists(yaml_path):
        yaml_path = os.path.join(os.path.dirname(__file__), "..", "APPEngine", "WAPP_MODULE", "config", "ogre.yaml")
        
    plugins = {}
    if os.path.exists(yaml_path):
        with open(yaml_path, 'r', encoding='utf-8') as f:
            content = f.read()
            
        blocks = re.split(r'\n(?=\s*(?:#\s*)?-\s*(?:original_file_pattern|archive_file_pattern):)', '\n' + content)
        for block in blocks:
            if not block.strip(): continue
            m_label = re.search(r'mapping_label:\s*(\w+)', block)
            if m_label:
                label = m_label.group(1)
                is_enabled = not block.strip().startswith('#')
                if label not in plugins:
                    plugins[label] = is_enabled
                else:
                    plugins[label] = plugins[label] or is_enabled
                    
    return jsonify({"status": "OK", "plugins": plugins})


@wapp_api.route('/api/ogre_yaml_plugins', methods=['POST'])
@login_required
def set_ogre_yaml_plugins():
    data = request.get_json()
    label = data.get('label')
    enable = data.get('enable')
    
    yaml_path = "/python-docker/WAPP_MODULE/config/ogre.yaml"
    if not os.path.exists(yaml_path):
        yaml_path = os.path.join(os.path.dirname(__file__), "..", "APPEngine", "WAPP_MODULE", "config", "ogre.yaml")
        
    if not os.path.exists(yaml_path):
        return jsonify({"status": "ERROR", "message": "ogre.yaml not found"}), 404
        
    with open(yaml_path, 'r+', encoding='utf-8') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        content = f.read()
        
        lines = content.split('\n')
        new_lines = []
        current_block = []
        
        def process_block(block):
            if not block: return block
            has_label = any(re.search(rf'mapping_label:\s*{label}\b', line) for line in block)
            if has_label:
                if enable:
                    return [re.sub(r'^# ?', '', line) for line in block]
                else:
                    return [f"# {line}" if not line.startswith('#') else line for line in block]
            return block
            
        for line in lines:
            is_block_start = re.match(r'^\s*(#\s*)?-\s*(original_file_pattern|archive_file_pattern):', line)
            if is_block_start:
                if current_block:
                    new_lines.extend(process_block(current_block))
                current_block = [line]
            else:
                if current_block:
                    current_block.append(line)
                else:
                    new_lines.append(line)
                    
        if current_block:
            new_lines.extend(process_block(current_block))
            
        f.seek(0)
        f.write('\n'.join(new_lines))
        f.truncate()
        fcntl.flock(f, fcntl.LOCK_UN)
        
    return jsonify({"status": "OK"})


def _is_llm_configured() -> bool:
    return bool(
        os.environ.get("LLM_BASE_URL", "").strip()
        and os.environ.get("LLM_MODEL", "").strip()
    )


@wapp_api.route('/api/ai/cases', methods=['GET'])
@login_required
def list_ai_cases():
    cases = []
    if os.path.exists(WORKING_FOLDER_PATH):
        for case_name in sorted(os.listdir(WORKING_FOLDER_PATH)):
            if case_name == "execution_logs":
                continue
            case_path = os.path.join(WORKING_FOLDER_PATH, case_name)
            if not os.path.isdir(case_path):
                continue
            machines = []
            for m_folder in sorted(os.listdir(case_path), reverse=True):
                m_path = os.path.join(case_path, m_folder)
                if not os.path.isdir(m_path):
                    continue
                parsed_human = os.path.join(m_path, "parsed", "parsed_for_human")
                parsed_ia = os.path.join(m_path, "parsed", "parsed_for_ia")
                if not (os.path.isdir(parsed_human) or os.path.isdir(parsed_ia)):
                    continue
                report_md = os.path.join(m_path, "parsed", "ai_report", "dfir_ai_report.md")
                machines.append({
                    "machineFolder": m_folder,
                    "hasReport": os.path.exists(report_md),
                    "hasAiPack": os.path.isdir(parsed_ia),
                })
            if machines:
                cases.append({"caseName": case_name, "machines": machines})
    return jsonify({"status": "OK", "llm_configured": _is_llm_configured(), "cases": cases})


@wapp_api.route('/api/ai/analyze', methods=['POST'])
@login_required
def trigger_ai_analysis():
    if not _is_llm_configured():
        return jsonify({"error": "LLM is not configured. Set LLM_BASE_URL and LLM_MODEL in .env and restart wapp_api and wapp_ai."}), 400

    data = request.get_json() or {}
    case_name = (data.get("caseName") or "").strip()
    machine_folder = (data.get("machineFolder") or "").strip()
    analyst_prompt = (data.get("analystPrompt") or "").strip()

    if not case_name:
        return jsonify({"error": "caseName is required"}), 400

    payload = {
        "caseName": case_name,
        "machineFolder": machine_folder,
        "analystPrompt": analyst_prompt,
    }
    task = celery.send_task("ai.analyze_machine", args=[payload], queue="ai")
    return jsonify({"status": "queued", "taskId": str(task.id)}), 202


@wapp_api.route('/api/ai/report', methods=['GET'])
@login_required
def get_ai_report():
    task_id = request.args.get("taskId", "").strip()
    case_name = request.args.get("caseName", "").strip()
    machine_folder = request.args.get("machineFolder", "").strip()

    if task_id:
        res = celery.AsyncResult(task_id)
        if not res.ready():
            return jsonify({"status": res.state, "ready": False})
        result_data = res.result if isinstance(res.result, dict) else {}
        if result_data.get("status") == "failed":
            return jsonify({"status": "failed", "ready": True, "error": result_data.get("error", "Unknown error")}), 500
        md_path = result_data.get("report_md_path")
        if md_path and os.path.exists(md_path):
            with open(md_path, "r", encoding="utf-8") as f:
                return jsonify({"status": "finished", "ready": True, "report": f.read()})

    if case_name and machine_folder:
        safe_case = os.path.basename(case_name)
        safe_machine = os.path.basename(machine_folder)
        md_path = os.path.join(WORKING_FOLDER_PATH, safe_case, safe_machine, "parsed", "ai_report", "dfir_ai_report.md")
        if os.path.exists(md_path):
            with open(md_path, "r", encoding="utf-8") as f:
                return jsonify({"status": "finished", "ready": True, "report": f.read()})

    return jsonify({"status": "not_found", "ready": False}), 404


@wapp_api.route('/api/ai/chat', methods=['POST'])
@login_required
def post_ai_chat():
    if not _is_llm_configured():
        return jsonify({"error": "LLM is not configured. Set LLM_BASE_URL and LLM_MODEL in .env and restart wapp_api and wapp_ai."}), 400

    data = request.get_json() or {}
    case_name = (data.get("caseName") or "").strip()
    machine_folder = (data.get("machineFolder") or "").strip()
    message = (data.get("message") or "").strip()
    history = data.get("history") or []

    if not case_name or not message:
        return jsonify({"error": "caseName and message are required"}), 400

    payload = {
        "caseName": case_name,
        "machineFolder": machine_folder,
        "message": message,
        "history": history,
    }
    task = celery.send_task("ai.chat_machine", args=[payload], queue="ai")
    return jsonify({"status": "queued", "taskId": str(task.id)}), 202


@wapp_api.route('/api/ai/chat', methods=['GET'])
@login_required
def get_ai_chat():
    task_id = request.args.get("taskId", "").strip()
    if not task_id:
        return jsonify({"error": "taskId is required"}), 400

    res = celery.AsyncResult(task_id)
    if not res.ready():
        return jsonify({"status": res.state, "ready": False})

    result_data = res.result if isinstance(res.result, dict) else {}
    if result_data.get("status") == "failed":
        return jsonify({"status": "failed", "ready": True, "error": result_data.get("error", "Unknown error")}), 500

    return jsonify({
        "status": "finished",
        "ready": True,
        "reply": result_data.get("reply", ""),
        "tools_used": result_data.get("tools_used", []),
    })
