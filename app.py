import json
import platform
import re
import subprocess
import threading
import time
from collections import deque
from functools import wraps
from ipaddress import ip_address
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session, url_for


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
HOSTS_FILE = DATA_DIR / "hosts.json"
TRAFFIC_HOSTS_FILE = DATA_DIR / "traffic_hosts.json"
ESTQ_FILE = BASE_DIR / "arquivos" / "ESTQ.TXT"
PING_WARNING_MS = 20
PING_TIMEOUT_SECONDS = 2
STATUS_CACHE_TTL_SECONDS = 5
TRAFFIC_RANGE_PREFIX = "192.168.1."
TRAFFIC_MIN_HOST = 1
TRAFFIC_MAX_HOST = 199
TRAFFIC_TOP_COUNT = 10
TRAFFIC_WINDOW_SECONDS = 10
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "801973"
ESTAC_USERNAME = "estac"
ESTAC_PASSWORD = "estac"
STORE_CODES = ["LIM", "AME", "UBL", "UBR", "JUN", "ANA", "ACT", "RCL", "ARA", "RIO", "SRP"]
VISIBLE_STORE_CODES = ["UBL", "UBR", "JUN", "ACT", "RCL", "ARA", "RIO", "SRP"]
ESTAC_OPTIONS = [
    "Entrada de Veiculos",
    "Reimprime a ultima Entrada",
    "Cancela ultima Entrada",
    "Saida de veiculos",
    "Consulta Estacionamento",
    "Cadastra precos",
]
TRAFFIC_IGNORED_IPS = set([
    "192.168.1.32",
    "192.168.1.33",
    "192.168.1.34",
    "192.168.1.55",
    "192.168.1.111",
    "192.168.1.168",
    "192.168.1.173",
    "192.168.1.185",
    "192.168.1.190",
    "192.168.1.193",
    "192.168.1.194",
    "192.168.1.196",
    "192.168.1.197",
    "192.168.1.199",
    "192.168.1.200",
])
TCPDUMP_COMMAND = [
    "tcpdump",
    "-l",
    "-n",
    "-q",
    "-i",
    "any",
    "net",
    "192.168.1.0/24",
]
IGNORED_NEIGH_STATES = set(["FAILED", "INCOMPLETE", "NOARP"])

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False
app.secret_key = "monitoramento-de-rede-login-801973"

_status_cache = {}
_cache_lock = threading.Lock()
_traffic_lock = threading.Lock()
_traffic_events = deque()
_traffic_state = {
    "started": False,
    "available": True,
    "message": "Captura de trafego inicializando.",
    "last_packet_at": None,
}
_tcpdump_process = None
_tcpdump_thread = None
_inventory_cache = {
    "mtime": None,
    "references": [],
    "items": {},
}


def ensure_storage():
    if not DATA_DIR.exists():
        DATA_DIR.mkdir()
    if not HOSTS_FILE.exists():
        with HOSTS_FILE.open("w", encoding="utf-8") as host_file:
            host_file.write("[]")
    if not TRAFFIC_HOSTS_FILE.exists():
        with TRAFFIC_HOSTS_FILE.open("w", encoding="utf-8") as traffic_hosts_file:
            traffic_hosts_file.write("{}")


def load_hosts():
    ensure_storage()
    try:
        with HOSTS_FILE.open("r", encoding="utf-8") as host_file:
            return json.loads(host_file.read())
    except ValueError:
        return []


def save_hosts(hosts):
    ensure_storage()
    with HOSTS_FILE.open("w", encoding="utf-8") as host_file:
        host_file.write(json.dumps(hosts, ensure_ascii=False, indent=2))


def load_traffic_hosts():
    ensure_storage()
    try:
        with TRAFFIC_HOSTS_FILE.open("r", encoding="utf-8") as traffic_hosts_file:
            return json.loads(traffic_hosts_file.read())
    except ValueError:
        return {}


def load_inventory_data():
    if not ESTQ_FILE.exists():
        return {
            "references": [],
            "items": {},
            "available": False,
            "message": "Arquivo ESTQ.TXT nao encontrado em arquivos/ESTQ.TXT.",
        }

    current_mtime = ESTQ_FILE.stat().st_mtime
    if _inventory_cache["mtime"] == current_mtime:
        return {
            "references": _inventory_cache["references"],
            "items": _inventory_cache["items"],
            "available": True,
            "message": "",
        }

    references = []
    items = {}

    with ESTQ_FILE.open("r", encoding="utf-8", errors="ignore") as inventory_file:
        header_line = inventory_file.readline()
        if not header_line:
            return {
                "references": [],
                "items": {},
                "available": False,
                "message": "Arquivo ESTQ.TXT esta vazio.",
            }

        headers = [column.strip() for column in header_line.strip().split("|")]
        header_indexes = {}
        for index, column in enumerate(headers):
            header_indexes[column] = index

        required_columns = ["Referencia", "Descricao", "Ref.Fornecedor", "Fornecedor", "Setor"]
        for column in required_columns + STORE_CODES:
            if column not in header_indexes:
                return {
                    "references": [],
                    "items": {},
                    "available": False,
                    "message": "Coluna obrigatoria ausente no ESTQ.TXT: {0}".format(column),
                }

        for line in inventory_file:
            raw_line = line.strip()
            if not raw_line:
                continue

            parts = raw_line.split("|")
            if len(parts) < len(headers):
                continue

            reference = parts[header_indexes["Referencia"]].strip()
            if not reference:
                continue

            item_data = {
                "reference": reference,
                "description": parts[header_indexes["Descricao"]].strip(),
                "supplier_reference": parts[header_indexes["Ref.Fornecedor"]].strip(),
                "supplier": parts[header_indexes["Fornecedor"]].strip(),
                "sector": parts[header_indexes["Setor"]].strip(),
                "stock_by_store": {},
            }

            for store_code in STORE_CODES:
                item_data["stock_by_store"][store_code] = parts[header_indexes[store_code]].strip()

            references.append(reference)
            items[reference] = item_data

    _inventory_cache["mtime"] = current_mtime
    _inventory_cache["references"] = references
    _inventory_cache["items"] = items

    return {
        "references": references,
        "items": items,
        "available": True,
        "message": "",
    }


def find_inventory_item(reference_code):
    inventory_data = load_inventory_data()
    normalized_reference = reference_code.strip()

    if not normalized_reference:
        return inventory_data, None

    item = inventory_data["items"].get(normalized_reference)
    if item:
        return inventory_data, item

    trimmed_reference = normalized_reference.lstrip("0")
    for reference, candidate in inventory_data["items"].items():
        if reference.lstrip("0") == trimmed_reference:
            return inventory_data, candidate

    return inventory_data, None


def build_inventory_store_rows(item):
    store_rows = []
    total_stock = 0

    if not item:
        return store_rows, total_stock

    for store_code in VISIBLE_STORE_CODES:
        quantity_text = item["stock_by_store"].get(store_code, "0").strip() or "0"
        try:
            quantity_value = int(float(quantity_text.replace(",", ".")))
        except ValueError:
            quantity_value = 0

        store_rows.append({
            "code": store_code,
            "quantity_text": quantity_text,
            "quantity_value": quantity_value,
            "has_stock": quantity_value > 0,
        })
        total_stock += quantity_value

    return store_rows, total_stock


def is_logged_in():
    return session.get("authenticated") is True


def is_estac_logged_in():
    return session.get("estac_authenticated") is True


def login_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if not is_logged_in():
            return redirect(url_for("login", next=request.path))
        return view_function(*args, **kwargs)

    return wrapped_view


def estac_login_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if not is_estac_logged_in():
            return redirect(url_for("estac_login", next=request.path))
        return view_function(*args, **kwargs)

    return wrapped_view


@app.context_processor
def inject_auth_data():
    return {
        "is_authenticated": is_logged_in(),
        "session_username": session.get("username", ""),
    }


def validate_host(name, ip):
    normalized_name = name.strip()
    normalized_ip = ip.strip()

    if not normalized_name:
        raise ValueError("Informe um nome para o host.")

    try:
        ip_address(normalized_ip)
    except ValueError:
        raise ValueError("Informe um IP valido.")

    return normalized_name, normalized_ip


def build_ping_command(ip):
    if platform.system().lower() == "windows":
        timeout_ms = str(PING_TIMEOUT_SECONDS * 1000)
        return ["ping", "-n", "1", "-w", timeout_ms, ip]
    return ["ping", "-c", "1", "-W", str(PING_TIMEOUT_SECONDS), ip]


def parse_latency_ms(output):
    success_line = None
    for line in output.splitlines():
        lowered = line.lower()
        if "ttl" in lowered or "bytes from" in lowered:
            success_line = line
            break

    target_line = success_line or output
    match = re.search(r"(\d+(?:[.,]\d+)?)\s*ms", target_line, flags=re.IGNORECASE)
    if not match:
        return None

    return float(match.group(1).replace(",", "."))


def classify_status(latency_ms, success):
    if not success:
        return "down", "Sem resposta"
    if latency_ms is None:
        return "up", "Respondendo"
    if latency_ms > PING_WARNING_MS:
        return "slow", "Lento ({0:.0f} ms)".format(latency_ms)
    return "up", "Online ({0:.0f} ms)".format(latency_ms)


def host_sort_key(host_item):
    name = host_item.get("name", "").lower()
    return name


def is_tracked_traffic_ip(ip):
    if ip in TRAFFIC_IGNORED_IPS:
        return False

    if not ip.startswith(TRAFFIC_RANGE_PREFIX):
        return False

    suffix = ip[len(TRAFFIC_RANGE_PREFIX):]
    try:
        host_number = int(suffix)
    except ValueError:
        return False

    return TRAFFIC_MIN_HOST <= host_number <= TRAFFIC_MAX_HOST


def get_active_neighbor_ips():
    try:
        process = subprocess.Popen(
            ["ip", "neigh", "show"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        stdout, _stderr = process.communicate()
    except OSError:
        return None

    active_ips = set()
    for line in stdout.splitlines():
        parts = line.split()
        if not parts:
            continue

        ip = parts[0]
        if not is_tracked_traffic_ip(ip):
            continue

        state = parts[-1].upper()
        if state in IGNORED_NEIGH_STATES:
            continue

        active_ips.add(ip)

    return active_ips


def trim_traffic_events(now_epoch):
    while _traffic_events and now_epoch - _traffic_events[0]["ts"] > TRAFFIC_WINDOW_SECONDS:
        _traffic_events.popleft()


def parse_tcpdump_line(line):
    match = re.search(
        r"IP\s+(\d+\.\d+\.\d+\.\d+)(?:\.\d+)?\s*>\s*(\d+\.\d+\.\d+\.\d+)(?:\.\d+)?:.*length\s+(\d+)",
        line
    )
    if not match:
        return None

    return {
        "src_ip": match.group(1),
        "dst_ip": match.group(2),
        "length": int(match.group(3)),
    }


def register_traffic_event(packet_info):
    now_epoch = time.time()

    with _traffic_lock:
        if is_tracked_traffic_ip(packet_info["src_ip"]):
            _traffic_events.append({
                "ts": now_epoch,
                "ip": packet_info["src_ip"],
                "bytes": packet_info["length"],
            })

        if is_tracked_traffic_ip(packet_info["dst_ip"]):
            _traffic_events.append({
                "ts": now_epoch,
                "ip": packet_info["dst_ip"],
                "bytes": packet_info["length"],
            })

        trim_traffic_events(now_epoch)
        _traffic_state["last_packet_at"] = now_epoch
        _traffic_state["available"] = True
        _traffic_state["message"] = "Captura de trafego ativa."


def traffic_capture_worker():
    global _tcpdump_process

    try:
        _tcpdump_process = subprocess.Popen(
            TCPDUMP_COMMAND,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            bufsize=1,
        )
    except OSError:
        with _traffic_lock:
            _traffic_state["available"] = False
            _traffic_state["message"] = "Nao foi possivel iniciar o tcpdump. Instale o pacote tcpdump no servidor."
        return

    while True:
        line = _tcpdump_process.stdout.readline()
        if not line:
            break

        packet_info = parse_tcpdump_line(line)
        if packet_info:
            register_traffic_event(packet_info)

    with _traffic_lock:
        _traffic_state["available"] = False
        if _traffic_state["message"] == "Captura de trafego ativa.":
            _traffic_state["message"] = "A captura de trafego foi encerrada."


def ensure_traffic_capture_started():
    global _tcpdump_thread

    with _traffic_lock:
        if _traffic_state["started"]:
            return
        _traffic_state["started"] = True

    _tcpdump_thread = threading.Thread(target=traffic_capture_worker)
    _tcpdump_thread.daemon = True
    _tcpdump_thread.start()


def get_top_traffic_hosts():
    ensure_traffic_capture_started()
    now_epoch = time.time()
    traffic_hosts = load_traffic_hosts()

    with _traffic_lock:
        trim_traffic_events(now_epoch)
        byte_totals = {}
        for event in _traffic_events:
            byte_totals[event["ip"]] = byte_totals.get(event["ip"], 0) + event["bytes"]

        ranked = []
        for ip, total_bytes in byte_totals.items():
            ranked.append({
                "ip": ip,
                "host": traffic_hosts.get(ip, "Nao identificado"),
                "bytes_total": total_bytes,
                "bytes_per_second": total_bytes / float(TRAFFIC_WINDOW_SECONDS),
            })

        ranked.sort(key=lambda item: (-item["bytes_total"], item["ip"]))
        active_neighbor_ips = get_active_neighbor_ips()
        if active_neighbor_ips is not None:
            ranked = [item for item in ranked if item["ip"] in active_neighbor_ips]
        return {
            "items": ranked[:TRAFFIC_TOP_COUNT],
            "available": _traffic_state["available"],
            "message": _traffic_state["message"],
            "window_seconds": TRAFFIC_WINDOW_SECONDS,
            "updated_at": _traffic_state["last_packet_at"],
        }


def ping_host(ip):
    now = time.time()

    with _cache_lock:
        cached = _status_cache.get(ip)
        if cached and now - cached["checked_at_epoch"] < STATUS_CACHE_TTL_SECONDS:
            return cached

    command = build_ping_command(ip)
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        stdout, stderr = process.communicate(timeout=PING_TIMEOUT_SECONDS + 1)
        output = (stdout or "") + "\n" + (stderr or "")
        latency_ms = parse_latency_ms(output)
        status, label = classify_status(latency_ms, process.returncode == 0)
    except TypeError:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        stdout, stderr = process.communicate()
        output = (stdout or "") + "\n" + (stderr or "")
        latency_ms = parse_latency_ms(output)
        status, label = classify_status(latency_ms, process.returncode == 0)
    except OSError:
        latency_ms = None
        status, label = "down", "Erro ao executar ping"

    result = {
        "status": status,
        "label": label,
        "latency_ms": latency_ms,
        "checked_at_epoch": now,
    }

    with _cache_lock:
        _status_cache[ip] = result

    return result


@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET"])
def login():
    if is_logged_in():
        return redirect(url_for("menu"))

    error = request.args.get("error")
    next_url = request.args.get("next", url_for("menu"))
    return render_template("login.html", error=error, next_url=next_url)


@app.route("/login", methods=["POST"])
def login_submit():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    next_url = request.form.get("next_url", url_for("menu"))

    if username == DEFAULT_USERNAME and password == DEFAULT_PASSWORD:
        session["authenticated"] = True
        session["username"] = DEFAULT_USERNAME
        if not next_url or not next_url.startswith("/"):
            next_url = url_for("menu")
        return redirect(next_url)

    return redirect(url_for("login", error="Usuario ou senha invalidos.", next=next_url))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/menu", methods=["GET"])
@login_required
def menu():
    return render_template("menu.html")


@app.route("/estac/login", methods=["GET"])
def estac_login():
    if is_estac_logged_in():
        return redirect(url_for("estac_menu"))

    error = request.args.get("error")
    next_url = request.args.get("next", url_for("estac_menu"))
    return render_template("estac_login.html", error=error, next_url=next_url)


@app.route("/estac/login", methods=["POST"])
def estac_login_submit():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    next_url = request.form.get("next_url", url_for("estac_menu"))

    if username == ESTAC_USERNAME and password == ESTAC_PASSWORD:
        session["estac_authenticated"] = True
        session["estac_username"] = ESTAC_USERNAME
        if not next_url or not next_url.startswith("/"):
            next_url = url_for("estac_menu")
        return redirect(next_url)

    return redirect(url_for("estac_login", error="Usuario ou senha invalidos.", next=next_url))


@app.route("/estac/logout", methods=["POST"])
@estac_login_required
def estac_logout():
    session.pop("estac_authenticated", None)
    session.pop("estac_username", None)
    return redirect(url_for("estac_login"))


@app.route("/estac", methods=["GET"])
@estac_login_required
def estac_menu():
    return render_template("estac_menu.html", estac_options=ESTAC_OPTIONS)


@app.route("/vendas-por-periodo", methods=["GET"])
@login_required
def vendas_por_periodo():
    reference_code = request.args.get("reference", "").strip()
    inventory_error = None
    item = None
    store_rows = []
    total_stock = 0

    inventory_data, item = find_inventory_item(reference_code)
    if not inventory_data["available"]:
        inventory_error = inventory_data["message"]
    elif reference_code and not item:
        inventory_error = "Referencia nao encontrada no arquivo ESTQ.TXT."
    elif item:
        store_rows, total_stock = build_inventory_store_rows(item)

    return render_template(
        "vendas_por_periodo.html",
        reference_code=reference_code,
        references=inventory_data["references"],
        item=item,
        inventory_error=inventory_error,
        store_rows=store_rows,
        total_stock=total_stock,
    )


@app.route("/cadastro", methods=["GET"])
@login_required
def cadastro():
    hosts = load_hosts()
    error = request.args.get("error")
    return render_template(
        "cadastro.html",
        hosts=hosts,
        error=error,
        warning_threshold=PING_WARNING_MS,
    )


@app.route("/monitor", methods=["GET"])
def monitor():
    hosts = load_hosts()
    return render_template(
        "monitor.html",
        hosts=hosts,
        warning_threshold=PING_WARNING_MS,
    )


@app.route("/monitoradados", methods=["GET"])
@login_required
def monitoradados():
    traffic_data = get_top_traffic_hosts()
    return render_template(
        "monitoradados.html",
        traffic_data=traffic_data,
        traffic_items=traffic_data["items"],
        top_count=TRAFFIC_TOP_COUNT,
        traffic_range_start="{0}{1}".format(TRAFFIC_RANGE_PREFIX, TRAFFIC_MIN_HOST),
        traffic_range_end="{0}{1}".format(TRAFFIC_RANGE_PREFIX, TRAFFIC_MAX_HOST),
    )


@app.route("/hosts", methods=["POST"])
@login_required
def add_host():
    hosts = load_hosts()
    name = request.form.get("name", "")
    ip = request.form.get("ip", "")

    try:
        normalized_name, normalized_ip = validate_host(name, ip)
    except ValueError as exc:
        return redirect(url_for("cadastro", error=str(exc)))

    if any(host["ip"] == normalized_ip for host in hosts):
        return redirect(url_for("cadastro", error="Este IP ja esta cadastrado."))

    hosts.append({"name": normalized_name, "ip": normalized_ip})
    hosts.sort(key=lambda item: item["name"].lower())
    save_hosts(hosts)
    return redirect(url_for("cadastro"))


@app.route("/hosts/<path:ip>/delete", methods=["POST"])
@login_required
def delete_host(ip):
    hosts = load_hosts()
    filtered_hosts = [host for host in hosts if host["ip"] != ip]
    save_hosts(filtered_hosts)
    with _cache_lock:
        _status_cache.pop(ip, None)
    return redirect(url_for("cadastro"))


@app.route("/hosts/<path:ip>/edit", methods=["POST"])
@login_required
def edit_host(ip):
    hosts = load_hosts()
    new_name = request.form.get("name", "").strip()

    if not new_name:
        return redirect(url_for("cadastro", error="Informe um nome para o host."))

    updated = False
    for host in hosts:
        if host["ip"] == ip:
            host["name"] = new_name
            updated = True
            break

    if not updated:
        return redirect(url_for("cadastro", error="Host nao encontrado para edicao."))

    hosts.sort(key=lambda item: item["name"].lower())
    save_hosts(hosts)
    return redirect(url_for("cadastro"))


@app.route("/api/hosts", methods=["GET"])
def api_hosts():
    hosts = load_hosts()
    response = []
    for host in hosts:
        status_data = ping_host(host["ip"])
        response.append(
            {
                "name": host["name"],
                "ip": host["ip"],
                "status": status_data["status"],
                "label": status_data["label"],
                "latency_ms": status_data["latency_ms"],
            }
        )
    response.sort(key=host_sort_key)
    return jsonify(response)


@app.route("/api/monitoradados", methods=["GET"])
@login_required
def api_monitoradados():
    return jsonify(get_top_traffic_hosts())


if __name__ == "__main__":
    ensure_storage()
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)
