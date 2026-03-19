import json
import platform
import re
import subprocess
import threading
import time
from collections import deque
from ipaddress import ip_address
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
HOSTS_FILE = DATA_DIR / "hosts.json"
TRAFFIC_HOSTS_FILE = DATA_DIR / "traffic_hosts.json"
PING_WARNING_MS = 20
PING_TIMEOUT_SECONDS = 2
STATUS_CACHE_TTL_SECONDS = 5
TRAFFIC_RANGE_PREFIX = "192.168.1."
TRAFFIC_MIN_HOST = 1
TRAFFIC_MAX_HOST = 199
TRAFFIC_TOP_COUNT = 10
TRAFFIC_WINDOW_SECONDS = 10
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
    status = host_item.get("status")
    latency_ms = host_item.get("latency_ms")
    name = host_item.get("name", "").lower()

    if status == "down":
        return (0, 0, name)
    if latency_ms is None:
        return (2, 0, name)
    return (1, -latency_ms, name)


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
    return redirect(url_for("monitor"))


@app.route("/cadastro", methods=["GET"])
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
def delete_host(ip):
    hosts = load_hosts()
    filtered_hosts = [host for host in hosts if host["ip"] != ip]
    save_hosts(filtered_hosts)
    with _cache_lock:
        _status_cache.pop(ip, None)
    return redirect(url_for("cadastro"))


@app.route("/hosts/<path:ip>/edit", methods=["POST"])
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
def api_monitoradados():
    return jsonify(get_top_traffic_hosts())


if __name__ == "__main__":
    ensure_storage()
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)
