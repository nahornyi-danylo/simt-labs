from __future__ import annotations

import argparse
import csv
import json
import re
import shlex
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote
from getpass import getpass

import docker
import paramiko
import requests


INVENTORY_FILE = Path("inventory.json")
REPORT_FILE = Path("report.csv")
MONITORING_FILE = Path("monitoring.csv")


def verbose_print(cli_args, *args, **kwargs):
    if cli_args.verbose:
        print(*args, **kwargs)

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def sort_ports(ports: list[dict[str, str]]) -> list[dict[str, str]]:
    """Return a deterministic representation of published port bindings."""
    unique = {
        (
            item["container_port"],
            item["host_ip"],
            item["host_port"],
        )
        for item in ports
    }
    return [
        {
            "container_port": container_port,
            "host_ip": host_ip,
            "host_port": host_port,
        }
        for container_port, host_ip, host_port in sorted(unique)
    ]


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def write_report(rows: list[dict[str, str]]) -> None:
    fields = ["time", "check", "result", "details"]
    with REPORT_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def add_report(
    rows: list[dict[str, str]], check: str, result: str, details: str
) -> None:
    item = {
        "time": utc_now(),
        "check": check,
        "result": result,
        "details": details,
    }
    rows.append(item)


# ---------------------------------------------------------------------------
# SSH / Docker CLI via Paramiko
# ---------------------------------------------------------------------------


def connect_ssh(args: argparse.Namespace) -> paramiko.SSHClient:
    ssh = paramiko.SSHClient()
    ssh.load_system_host_keys()
    ssh.set_missing_host_key_policy(paramiko.RejectPolicy())

    ssh.connect(
        hostname=args.ssh_host,
        port=args.ssh_port,
        username=args.ssh_user,
        password=getpass("SSH password: "),
        timeout=15,
        banner_timeout=15,
        auth_timeout=15,
        allow_agent=False,
        look_for_keys=False,
    )

    return ssh


def ssh_command(
    ssh: paramiko.SSHClient,
    command: str,
    *,
    timeout: int = 30,
    check: bool = True,
) -> tuple[str, str, int]:
    """Execute one remote command; return stdout, stderr and exit status."""
    _stdin, stdout, stderr = ssh.exec_command(command, timeout=timeout)
    out = decode(stdout.read()).strip()
    err = decode(stderr.read()).strip()
    exit_code = stdout.channel.recv_exit_status()

    if check and exit_code != 0:
        raise RuntimeError(
            f"Remote command failed ({exit_code}): {command}\n"
            f"stderr: {err or '(empty)'}"
        )
    return out, err, exit_code


def parse_docker_port_output(output: str) -> list[dict[str, str]]:
    """Parse `docker port CONTAINER` output into the common port format."""
    ports: list[dict[str, str]] = []

    for line in output.splitlines():
        if "->" not in line:
            continue

        container_port, address = (part.strip() for part in line.split("->", 1))

        # IPv6 is normally displayed as [::]:8080; IPv4 as 0.0.0.0:8080.
        if address.startswith("["):
            closing = address.rfind("]:")
            if closing == -1:
                continue
            host_ip = address[1:closing]
            host_port = address[closing + 2 :]
        else:
            host_ip, separator, host_port = address.rpartition(":")
            if not separator:
                continue

        ports.append(
            {
                "container_port": container_port,
                "host_ip": host_ip,
                "host_port": host_port,
            }
        )

    return sort_ports(ports)


def ports_from_inspect(network_settings: dict[str, Any]) -> list[dict[str, str]]:
    """Extract host-published bindings from Docker inspect NetworkSettings."""
    ports: list[dict[str, str]] = []
    bindings_by_port = network_settings.get("Ports") or {}

    for container_port, bindings in bindings_by_port.items():
        # None means exposed inside Docker but not published on the host.
        if not bindings:
            continue

        for binding in bindings:
            ports.append(
                {
                    "container_port": str(container_port),
                    "host_ip": str(binding.get("HostIp") or "0.0.0.0"),
                    "host_port": str(binding.get("HostPort") or ""),
                }
            )

    return sort_ports(ports)


def normalize_inspect(raw: dict[str, Any]) -> dict[str, Any]:
    """Convert either CLI inspect JSON or SDK container.attrs to one schema."""
    config = raw.get("Config") or {}
    state = raw.get("State") or {}
    network_settings = raw.get("NetworkSettings") or {}
    networks_raw = network_settings.get("Networks") or {}
    labels = config.get("Labels") or {}

    name = str(raw.get("Name") or "").lstrip("/")
    service = labels.get("com.docker.compose.service") or name or "unknown"

    networks = sorted(networks_raw.keys())
    ip_addresses: dict[str, dict[str, str]] = {}
    for network_name, network_data in networks_raw.items():
        ip_addresses[network_name] = {
            "ipv4": str(network_data.get("IPAddress") or ""),
            "ipv6": str(network_data.get("GlobalIPv6Address") or ""),
        }

    return {
        "service": str(service),
        "name": name,
        "id": str(raw.get("Id") or ""),
        "image": str(config.get("Image") or raw.get("Image") or ""),
        "state": str(state.get("Status") or "unknown").lower(),
        "started_at": str(state.get("StartedAt") or ""),
        "networks": networks,
        "ip_addresses": ip_addresses,
        "ports": ports_from_inspect(network_settings),
    }


def collect_cli(
    args: argparse.Namespace,
    ssh: paramiko.SSHClient, project: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collect containers with docker ps, inspect each, and call docker port."""
    filter_value = f"label=com.docker.compose.project={project}"
    verbose_print(args, "\n> Task 2\n")
    command = (
        "docker ps -a --no-trunc --filter "
        f"{shlex.quote(filter_value)} "
        "--format '{{json .}}'"
    )
    output, _stderr, _code = ssh_command(ssh, command)
    verbose_print(args, f"\n>> {command}:\n")
    verbose_print(args, output)

    containers: list[dict[str, Any]] = []
    port_audit: list[dict[str, Any]] = []

    for line in output.splitlines():
        if not line.strip():
            continue

        summary = json.loads(line)
        container_id = str(summary.get("ID") or "")
        if not container_id:
            raise RuntimeError(f"Cannot find full container ID in: {line}")

        inspect_command = (
            "docker inspect --format '{{json .}}' "
            f"{shlex.quote(container_id)}"
        )
        inspect_output, _stderr, _code = ssh_command(ssh, inspect_command)

        verbose_print(args, f"\n>> {inspect_command}:\n")
        verbose_print(args, inspect_output)

        inspect_data = json.loads(inspect_output)
        if not isinstance(inspect_data, dict):
            raise RuntimeError(f"Unexpected docker inspect output for {container_id}")

        record = normalize_inspect(inspect_data)
        containers.append(record)

        # `docker port` is collected separately as a CLI cross-check against
        # NetworkSettings.Ports from inspect. It does not replace inspect data.
        port_command = f"docker port {shlex.quote(container_id)}"
        port_output, port_error, port_code = ssh_command(
            ssh, port_command, check=False
        )

        verbose_print(args, f"\n>> {port_command}:\n")
        verbose_print(args, port_output)

        parsed_ports = parse_docker_port_output(port_output)
        port_audit.append(
            {
                "container_id": container_id,
                "container_name": record["name"],
                "inspect_ports": record["ports"],
                "docker_port_ports": parsed_ports,
                "matches_inspect": port_code == 0 and parsed_ports == record["ports"],
                "exit_code": port_code,
                "stderr": port_error,
            }
        )

    containers.sort(key=lambda item: item["id"])
    port_audit.sort(key=lambda item: item["container_id"])
    return containers, port_audit


# ---------------------------------------------------------------------------
# Docker Engine API via Docker SDK over SSH
# ---------------------------------------------------------------------------

def make_docker_client(args: argparse.Namespace) -> docker.DockerClient:
    base_url = f"ssh://docker-api"
    return docker.DockerClient(
        base_url=base_url,
        version="auto",
        timeout=15,
        use_ssh_client=True,
    )


def collect_api(
    args: argparse.Namespace,
    client: docker.DockerClient
) -> list[dict[str, Any]]:
    filters = {"label": [f"com.docker.compose.project={args.project}"]}
    containers = client.containers.list(all=True, filters=filters)

    verbose_print(args, f"\n>> client.containers.list(all=True, filters={filters}):\n")
    verbose_print(args, containers)

    records: list[dict[str, Any]] = []
    for container in containers:
        # list() returns Container objects. reload() fetches full inspect data;
        # attrs is the Docker Engine API response used by normalize_inspect().
        container.reload()
        verbose_print(args, f"\n>>> container.attrs:\n")
        verbose_print(args, container.attrs)
        records.append(normalize_inspect(container.attrs))

    records.sort(key=lambda item: item["id"])
    return records


# ---------------------------------------------------------------------------
# Comparison, network table and policy checks
# ---------------------------------------------------------------------------

def compare_snapshots(
    cli_containers: list[dict[str, Any]],
    api_containers: list[dict[str, Any]],
) -> list[str]:
    """Compare normalized snapshots by full container ID, independent of order."""
    cli_by_id = {item["id"]: item for item in cli_containers}
    api_by_id = {item["id"]: item for item in api_containers}
    differences: list[str] = []

    cli_ids = set(cli_by_id)
    api_ids = set(api_by_id)

    for container_id in sorted(cli_ids - api_ids):
        item = cli_by_id[container_id]
        differences.append(
            f"Only in CLI: {item['name']} ({container_id})"
        )

    for container_id in sorted(api_ids - cli_ids):
        item = api_by_id[container_id]
        differences.append(
            f"Only in API: {item['name']} ({container_id})"
        )

    # Compare the fields required by the assignment. IP addresses and image are
    # useful extra checks; started_at is kept in inventory but not compared.
    fields = ("service", "image", "state", "networks", "ip_addresses", "ports")
    for container_id in sorted(cli_ids & api_ids):
        cli_item = cli_by_id[container_id]
        api_item = api_by_id[container_id]
        for field in fields:
            if cli_item[field] != api_item[field]:
                differences.append(
                    f"{cli_item['name']} ({container_id}): {field}: "
                    f"CLI={cli_item[field]!r}, API={api_item[field]!r}"
                )

    return differences


def build_network_table(
    containers: list[dict[str, Any]],
) -> dict[str, list[str]]:
    network_to_containers: dict[str, set[str]] = defaultdict(set)
    for container in containers:
        for network in container["networks"]:
            network_to_containers[network].add(
                container["name"] or container["id"][:12]
            )

    return {
        network: sorted(names)
        for network, names in sorted(network_to_containers.items())
    }


def check_published_port_policy(
    containers: list[dict[str, Any]],
    proxy_service: str,
    app_service: str,
    db_service: str,
) -> list[str]:
    """Only the proxy should publish host ports; the proxy must publish one."""
    required_services = {proxy_service, app_service, db_service}
    present_services = {item["service"] for item in containers}
    violations: list[str] = []

    for service in sorted(required_services - present_services):
        violations.append(f"Required service '{service}' was not found")

    proxy_has_published_port = False
    for container in containers:
        published = container["ports"]
        if container["service"] == proxy_service:
            if published:
                proxy_has_published_port = True
            else:
                violations.append(
                    f"{container['name']} ({proxy_service}) has no host-published port"
                )
        elif published:
            port_text = ", ".join(
                f"{p['container_port']} -> {p['host_ip']}:{p['host_port']}"
                for p in published
            )
            violations.append(
                f"{container['name']} ({container['service']}) has unexpected "
                f"host-published port(s): {port_text}"
            )


    return violations


# ---------------------------------------------------------------------------
# HTTP checks
# ---------------------------------------------------------------------------


def extract_counter(body: str) -> int | None:
    try:
        parsed = json.loads(body)
        return int(parsed["counter"])
    except Exception:
        return None


def http_get(url: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        response = requests.get(url, timeout=(3.0, 5.0))
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "status": response.status_code,
            "ok": 200 <= response.status_code < 400,
            "elapsed_ms": elapsed_ms,
            "counter": extract_counter(response.text),
            "body_preview": response.text[:300],
            "error": "",
        }
    except requests.RequestException as error:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "status": None,
            "ok": False,
            "elapsed_ms": elapsed_ms,
            "counter": None,
            "body_preview": "",
            "error": f"{type(error).__name__}: {error}",
        }


def run_two_http_checks(url: str) -> dict[str, Any]:
    first = http_get(url)
    second = http_get(url)

    if first["counter"] is not None and second["counter"] is not None:
        counter_result = (
            "PASS" if second["counter"] > first["counter"] else "FAIL"
        )
    else:
        counter_result = "UNKNOWN"

    return {
        "url": url,
        "requests": [first, second],
        "counter_check": {
            "result": counter_result,
            "first_value": first["counter"],
            "second_value": second["counter"],
        },
    }


# ---------------------------------------------------------------------------
# Periodic monitoring
# ---------------------------------------------------------------------------

def append_monitoring_rows(rows: list[dict[str, str]]) -> None:
    fields = [
        "checked_at",
        "service",
        "container_names",
        "container_ids",
        "container_states",
        "http_status",
        "http_elapsed_ms",
        "error",
    ]
    write_header = not MONITORING_FILE.exists() or MONITORING_FILE.stat().st_size == 0

    with MONITORING_FILE.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        if write_header:
            writer.writeheader()
        writer.writerows(rows)


def monitor_loop(
    client: docker.DockerClient, args: argparse.Namespace
) -> None:
    print(
        f"Monitoring every {args.interval:g}s. "
        "Press Ctrl+C to stop."
    )

    try:
        while True:
            checked_at = utc_now()
            rows: list[dict[str, str]] = []
            api_error = ""

            try:
                containers = collect_api(args, client)
            except Exception as error:  # Keep the monitor alive on API failures.
                containers = []
                api_error = f"{type(error).__name__}: {error}"

            http_result = http_get(args.proxy_url)
            http_status = (
                str(http_result["status"])
                if http_result["status"] is not None
                else "ERROR"
            )
            error_parts = [part for part in (api_error, http_result["error"]) if part]

            grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for container in containers:
                grouped[container["service"]].append(container)

            if not grouped:
                rows.append(
                    {
                        "checked_at": checked_at,
                        "service": "__docker_api__" if api_error else "(no containers)",
                        "container_names": "",
                        "container_ids": "",
                        "container_states": "ERROR" if api_error else "",
                        "http_status": http_status,
                        "http_elapsed_ms": str(http_result["elapsed_ms"]),
                        "error": " | ".join(error_parts),
                    }
                )
            else:
                for service, service_containers in sorted(grouped.items()):
                    rows.append(
                        {
                            "checked_at": checked_at,
                            "service": service,
                            "container_names": ";".join(
                                sorted(item["name"] for item in service_containers)
                            ),
                            "container_ids": ";".join(
                                sorted(item["id"] for item in service_containers)
                            ),
                            "container_states": ";".join(
                                sorted(item["state"] for item in service_containers)
                            ),
                            "http_status": http_status,
                            "http_elapsed_ms": str(http_result["elapsed_ms"]),
                            "error": " | ".join(error_parts),
                        }
                    )

            append_monitoring_rows(rows)
            status_text = http_status
            print(
                f"{checked_at}: "
                f"{len(containers)} container(s), HTTP {status_text}"
                + (f", error={'; '.join(error_parts)}" if error_parts else "")
            )
            time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\nMonitoring stopped. Results are in monitoring.csv.")


# ---------------------------------------------------------------------------
# One-shot audit and entry point
# ---------------------------------------------------------------------------

def run_audit(args: argparse.Namespace) -> tuple[docker.DockerClient, dict[str, Any]]:
    report_rows: list[dict[str, str]] = []
    collected_at = utc_now()

    ssh = connect_ssh(args)
    try:
        verbose_print(args, "\n> Task 1\n")
        docker_info, _stderr, _code = ssh_command(ssh, "docker info")
        add_report(
            report_rows,
            "SSH / docker info",
            "PASS",
            docker_info.splitlines()[0] if docker_info else "docker info returned no text",
        )
        verbose_print(args, "\n>> Docker info:\n")
        verbose_print(args, docker_info)

        compose_command = (
            f"cd {shlex.quote(args.compose_dir)} && "
            f"docker compose -p {shlex.quote(args.project)} ps"
        )
        compose_ps, _stderr, _code = ssh_command(ssh, compose_command)
        add_report(
            report_rows,
            "SSH / docker compose ps",
            "PASS",
            compose_ps.replace("\n", " | ")[:1000] or "No Compose containers listed",
        )
        verbose_print(args, "\n>> Docker compose ps:\n")
        verbose_print(args, compose_ps)

        host_name, _stderr, _code = ssh_command(ssh, "hostname -f", check=False)
        if not host_name:
            host_name, _stderr, _code = ssh_command(ssh, "hostname")

        cli_containers, port_audit = collect_cli(args, ssh, args.project)
        verbose_print(args, "\n> Task 4, CLI\n")
        verbose_print(args, cli_containers)
        add_report(
            report_rows,
            "Docker CLI inventory",
            "PASS",
            f"Collected {len(cli_containers)} container(s)",
        )
    finally:
        ssh.close()


    verbose_print(args, "\n> Task 3\n")

    client = make_docker_client(args)
    try:
        api_info = client.info()
        verbose_print(args, "\n>> client.info():\n")
        verbose_print(args, api_info)
        api_containers = collect_api(args, client)
        verbose_print(args, "\n> Task 4, API\n")
        verbose_print(args, api_containers)

        add_report(
            report_rows,
            "Docker Engine API inventory",
            "PASS",
            f"Host={api_info.get('Name', host_name)}; "
            f"collected {len(api_containers)} container(s)",
        )
    except Exception:
        client.close()
        raise

    differences = compare_snapshots(cli_containers, api_containers)
    verbose_print(args, "\n> Task 7\n")
    verbose_print(args, ">> No differences" if not differences else differences)
    add_report(
        report_rows,
        "CLI vs API comparison",
        "PASS" if not differences else "FAIL",
        "No differences" if not differences else " | ".join(differences),
    )

    port_mismatches = [item for item in port_audit if not item["matches_inspect"]]
    add_report(
        report_rows,
        "docker port vs inspect",
        "PASS" if not port_mismatches else "FAIL",
        (
            f"Checked {len(port_audit)} container(s); all outputs match"
            if not port_mismatches
            else " | ".join(
                f"{item['container_name']}: inspect={item['inspect_ports']}, "
                f"docker_port={item['docker_port_ports']}, stderr={item['stderr']}"
                for item in port_mismatches
            )
        ),
    )

    network_table = build_network_table(cli_containers)
    verbose_print(args, "\n> Task 5\n")
    verbose_print(args, network_table)
    for network, names in network_table.items():
        add_report(
            report_rows,
            f"Network: {network}",
            "INFO",
            ", ".join(names),
        )

    policy_violations = check_published_port_policy(
        cli_containers,
        args.proxy_service,
        args.app_service,
        args.db_service,
    )
    verbose_print(args, "\n>> " "відповідає вимогам" if not policy_violations else f"{policy_violations}")

    add_report(
        report_rows,
        "Host port publishing policy",
        "PASS" if not policy_violations else "FAIL",
        "відповідає вимогам"
        if not policy_violations
        else " | ".join(policy_violations),
    )

    http_result = run_two_http_checks(args.proxy_url)
    verbose_print(args, "\n> Task 6\n")
    verbose_print(args, http_result)
    for index, result in enumerate(http_result["requests"], start=1):
        add_report(
            report_rows,
            f"HTTP request {index}",
            "PASS" if result["ok"] else "FAIL",
            f"status={result['status']}; elapsed_ms={result['elapsed_ms']}; "
            f"error={result['error'] or '-'}; body={result['body_preview']!r}",
        )
    counter = http_result["counter_check"]
    add_report(
        report_rows,
        "Visit counter check",
        counter["result"],
        f"first={counter['first_value']}; second={counter['second_value']}; "
    )

    inventory = {
        "host_name": host_name,
        "compose_project": args.project,
        "collected_at": collected_at,
        "sources": {
            "cli": {
                "collected_at": utc_now(),
                "containers": cli_containers,
                "docker_port_audit": port_audit,
            },
            "api": {
                "collected_at": utc_now(),
                "containers": api_containers,
                "docker_info_name": api_info.get("Name", ""),
            },
        },
        "comparison": {
            "result": "PASS" if not differences else "FAIL",
            "differences": differences,
        },
        "network_to_containers": network_table,
        "host_port_policy": {
            "result": "PASS" if not policy_violations else "FAIL",
            "violations": policy_violations,
        },
        "http_probe": http_result,
    }

    write_json(INVENTORY_FILE, inventory)
    write_report(report_rows)
    verbose_print(args, "\n> Task 8\n")
    print(f"Wrote {INVENTORY_FILE} and {REPORT_FILE}.")

    return client, inventory


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inventory and monitor a remote Docker Compose project."
    )
    parser.add_argument("--ssh-host", required=True, help="VM IP, hostname or SSH alias")
    parser.add_argument("--ssh-user", required=True, help="SSH username")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--ssh-key", help="Optional private-key path for Paramiko")
    parser.add_argument(
        "--compose-dir",
        required=True,
        help="Remote directory containing the Compose file",
    )
    parser.add_argument(
        "--project",
        required=True,
        help="Compose project name used by com.docker.compose.project label",
    )
    parser.add_argument(
        "--proxy-url",
        required=True,
        help="URL reachable from the management machine through the web proxy",
    )
    parser.add_argument("--proxy-service", default="proxy")
    parser.add_argument("--app-service", default="app")
    parser.add_argument("--db-service", default="database")
    parser.add_argument(
        "--monitor",
        action="store_true",
        help="After the one-shot audit, start periodic SDK + HTTP monitoring",
    )
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--verbose", action="store_true")

    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval must be greater than zero")
    return args


def main() -> int:
    args = parse_args()
    client: docker.DockerClient | None = None
    try:
        client, _inventory = run_audit(args)
        if args.monitor:
            monitor_loop(client, args)
        return 0
    except (paramiko.SSHException, docker.errors.DockerException, requests.RequestException,
            OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":
    raise SystemExit(main())
