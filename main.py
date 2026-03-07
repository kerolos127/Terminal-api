from flask import Flask, request, jsonify
import subprocess
import os
import shlex
import hmac
import logging
import ipaddress
from datetime import datetime, timedelta
from functools import wraps
import json
import secrets

app = Flask(__name__)

API_KEYS_FILE = 'api_keys.json'

DEFAULT_KEYS = {
    "admin_123456": {
        "name": "Admin Key",
        "created_at": "2024-01-01",
        "permissions": "full",
        "rate_limit": 100,
        "max_command_length": 1000,
        "allowed_ips": [],
        "commands_whitelist": ["all"],
        "last_used": None,
        "expires_at": None
    },
    "@HackerExosVipKey": {
        "name": "HackerExos Key",
        "created_at": "2026-03-07",
        "permissions": "full",
        "rate_limit": 100,
        "max_command_length": 1000,
        "allowed_ips": [],
        "commands_whitelist": ["all"],
        "last_used": None,
        "expires_at": None
    }
}

def load_api_keys():
    if os.path.exists(API_KEYS_FILE):
        try:
            with open(API_KEYS_FILE, 'r') as f:
                return json.load(f)
        except:
            return DEFAULT_KEYS
    else:
        save_api_keys(DEFAULT_KEYS)
        return DEFAULT_KEYS

def save_api_keys(keys):
    with open(API_KEYS_FILE, 'w') as f:
        json.dump(keys, f, indent=4)

API_KEYS = load_api_keys()

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s', handlers=[logging.FileHandler('terminal_api.log'), logging.StreamHandler()])
logger = logging.getLogger(__name__)

request_history = {}

DANGEROUS_COMMANDS = ['rm -rf /', 'mkfs', 'dd if=', 'format', '> /dev/sd', ':(){', 'fork()', 'chmod 777 /', 'reboot', 'shutdown', 'init 0', 'init 6', 'poweroff']

def check_rate_limit(api_key, key_data):
    now = datetime.now()
    rate_limit = key_data.get('rate_limit', 10)
    if api_key in request_history:
        request_history[api_key] = [t for t in request_history[api_key] if t > now - timedelta(minutes=1)]
        if len(request_history[api_key]) >= rate_limit:
            return False
        request_history[api_key].append(now)
    else:
        request_history[api_key] = [now]
    return True

def is_allowed_ip(ip, key_data):
    allowed_ips = key_data.get('allowed_ips', [])
    if not allowed_ips:
        return True
    try:
        client_ip = ipaddress.ip_address(ip)
        for allowed in allowed_ips:
            if '/' in allowed:
                if client_ip in ipaddress.ip_network(allowed):
                    return True
            else:
                if client_ip == ipaddress.ip_address(allowed):
                    return True
    except:
        return False
    return False

def is_key_expired(key_data):
    expires_at = key_data.get('expires_at')
    if expires_at:
        try:
            expiry_date = datetime.strptime(expires_at, '%Y-%m-%d')
            if datetime.now() > expiry_date:
                return True
        except:
            pass
    return False

def validate_command(command, key_data):
    max_length = key_data.get('max_command_length', 500)
    if len(command) > max_length:
        return False, f"Command too long (max {max_length})"
    permissions = key_data.get('permissions', 'limited')
    if permissions == 'readonly':
        return False, "This key has read-only permissions"
    command_lower = command.lower()
    for dangerous in DANGEROUS_COMMANDS:
        if dangerous in command_lower:
            return False, f"Dangerous command: {dangerous}"
    dangerous_chars = [';', '&&', '||', '`', '$(']
    for char in dangerous_chars:
        if char in command:
            return False, f"Dangerous character: {char}"
    whitelist = key_data.get('commands_whitelist', [])
    if permissions == 'limited' and whitelist and 'all' not in whitelist:
        cmd_first = command.split()[0] if command.split() else ''
        if cmd_first not in whitelist:
            return False, f"Command not allowed. Allowed: {whitelist}"
    return True, "OK"

def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header:
            return jsonify({"error": "Missing API Key"}), 401
        if not auth_header.startswith('Bearer '):
            return jsonify({"error": "Invalid Authorization format"}), 401
        provided_key = auth_header.split(' ')[1]
        if provided_key not in API_KEYS:
            return jsonify({"error": "Invalid API Key"}), 401
        key_data = API_KEYS[provided_key]
        if is_key_expired(key_data):
            return jsonify({"error": "API Key expired"}), 403
        if not is_allowed_ip(request.remote_addr, key_data):
            return jsonify({"error": "IP address not allowed"}), 403
        if not check_rate_limit(provided_key, key_data):
            return jsonify({"error": "Rate limit exceeded"}), 429
        request.key_data = key_data
        request.api_key = provided_key
        return f(*args, **kwargs)
    return decorated

@app.route('/')
def index():
    return jsonify({
        "name": "Terminal API Server",
        "version": "2.0",
        "status": "secure",
        "endpoints": {
            "/terminal": "POST - Execute commands",
            "/health": "GET - Check status",
            "/keys": "GET/POST - Manage API keys (admin only)",
            "/keys/<key>": "DELETE - Delete API key"
        }
    })

@app.route('/terminal', methods=['POST'])
@require_api_key
def execute_command():
    data = request.get_json()
    if not data or 'command' not in data:
        return jsonify({"error": "Command is required"}), 400
    command = data['command']
    is_valid, message = validate_command(command, request.key_data)
    if not is_valid:
        return jsonify({"error": message}), 400
    try:
        API_KEYS[request.api_key]['last_used'] = datetime.now().isoformat()
        save_api_keys(API_KEYS)
        args = shlex.split(command)
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        return jsonify({
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
            "executed_by": request.key_data.get('name')
        })
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Command timed out"}), 408
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "running", "timestamp": datetime.now().isoformat()})

@app.route('/keys', methods=['GET'])
@require_api_key
def list_keys():
    if request.key_data.get('permissions') != 'full':
        return jsonify({"error": "Admin access required"}), 403
    safe_keys = {}
    for key, data in API_KEYS.items():
        safe_keys[key] = {k: v for k, v in data.items() if k != 'last_used'}
    return jsonify(safe_keys)

@app.route('/keys', methods=['POST'])
@require_api_key
def create_key():
    if request.key_data.get('permissions') != 'full':
        return jsonify({"error": "Admin access required"}), 403
    data = request.get_json()
    new_key = secrets.token_hex(16)
    API_KEYS[new_key] = {
        "name": data.get('name', 'New Key'),
        "created_at": datetime.now().strftime('%Y-%m-%d'),
        "permissions": data.get('permissions', 'limited'),
        "rate_limit": data.get('rate_limit', 10),
        "max_command_length": data.get('max_command_length', 500),
        "allowed_ips": data.get('allowed_ips', []),
        "commands_whitelist": data.get('commands_whitelist', []),
        "last_used": None,
        "expires_at": data.get('expires_at')
    }
    save_api_keys(API_KEYS)
    return jsonify({"api_key": new_key, "details": API_KEYS[new_key]})

@app.route('/keys/<key>', methods=['DELETE'])
@require_api_key
def delete_key(key):
    if request.key_data.get('permissions') != 'full':
        return jsonify({"error": "Admin access required"}), 403
    if key == request.api_key:
        return jsonify({"error": "Cannot delete your own key"}), 400
    if key in API_KEYS:
        del API_KEYS[key]
        save_api_keys(API_KEYS)
        return jsonify({"message": "Key deleted"})
    return jsonify({"error": "Key not found"}), 404

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)