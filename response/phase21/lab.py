import json
import os
import subprocess

NETWORK = "sentinelsoc-soar-network"
CONTAINER = "sentinelsoc-soar-target"
IMAGE = "sentinelsoc-linux-lab:1.0"

LABEL = "com.sentinelsoc.phase21"
LABEL_VALUE = "disposable-response-lab"


def docker_raw(*arguments):
    result = subprocess.run(
        ["docker", *arguments],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )

    return result.stdout.strip()


def local_context():
    if os.getenv("DOCKER_HOST"):
        raise RuntimeError("DOCKER_HOST override is not allowed")

    context = docker_raw("context", "show")

    data = json.loads(docker_raw("context", "inspect", context))[0]

    endpoint = data["Endpoints"]["docker"]["Host"]

    if not endpoint.startswith("unix://"):
        raise RuntimeError("Only a local Unix-socket Docker context is allowed")

    return context


def docker(context, *arguments):
    return docker_raw("--context", context, *arguments)


def inspect_lab(pinned=None):
    context = local_context()

    container = json.loads(docker(context, "container", "inspect", CONTAINER))[0]

    network = json.loads(docker(context, "network", "inspect", NETWORK))[0]

    config = container["Config"]
    host_config = container["HostConfig"]

    container_labels = config.get("Labels") or {}
    network_labels = network.get("Labels") or {}

    if container_labels.get(LABEL) != LABEL_VALUE:
        raise RuntimeError("Unrecognized laboratory container")

    if network_labels.get(LABEL) != LABEL_VALUE:
        raise RuntimeError("Unrecognized laboratory network")

    if container["Name"] != f"/{CONTAINER}":
        raise RuntimeError("Unexpected container name")

    if network["Name"] != NETWORK:
        raise RuntimeError("Unexpected network name")

    if config["Image"] != IMAGE:
        raise RuntimeError("Unexpected laboratory image")

    if not network["Internal"] or network["Driver"] != "bridge":
        raise RuntimeError("Network is not an internal lab bridge")

    if (
        host_config.get("Privileged")
        or host_config.get("PortBindings")
        or container.get("Mounts")
    ):
        raise RuntimeError("Unsafe laboratory container configuration")

    if not container["State"]["Running"]:
        raise RuntimeError("Laboratory target is not running")

    target = {
        "context": context,
        "container_id": container["Id"],
        "network_id": network["Id"],
    }

    if pinned is not None and target != pinned:
        raise RuntimeError("Laboratory identity changed since execution")

    endpoints = container["NetworkSettings"]["Networks"]

    if set(endpoints) - {NETWORK}:
        raise RuntimeError("Unexpected network attachment")

    attached = NETWORK in endpoints

    if attached:
        if endpoints[NETWORK]["NetworkID"] != network["Id"]:
            raise RuntimeError("Network identity mismatch")

    members = set((network.get("Containers") or {}).keys())

    if members - {container["Id"]}:
        raise RuntimeError("Unexpected containers on the dedicated network")

    return target, attached


def setup_lab():
    context = local_context()

    docker(context, "image", "inspect", IMAGE)

    containers = docker(
        context,
        "container",
        "ls",
        "-a",
        "--format",
        "{{.Names}}",
    ).splitlines()

    networks = docker(
        context,
        "network",
        "ls",
        "--format",
        "{{.Name}}",
    ).splitlines()

    has_container = CONTAINER in containers
    has_network = NETWORK in networks

    if has_container and has_network:
        return inspect_lab()

    if has_container or has_network:
        raise RuntimeError("Partial lab setup detected. Inspect it manually.")

    docker(
        context,
        "network",
        "create",
        "--internal",
        "--label",
        f"{LABEL}={LABEL_VALUE}",
        NETWORK,
    )

    docker(
        context,
        "run",
        "-d",
        "--pull",
        "never",
        "--name",
        CONTAINER,
        "--network",
        NETWORK,
        "--label",
        f"{LABEL}={LABEL_VALUE}",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--memory",
        "64m",
        "--cpus",
        "0.25",
        "--entrypoint",
        "/bin/sleep",
        IMAGE,
        "86400",
    )

    return inspect_lab()


def isolate_lab(target):
    validated, attached = inspect_lab(target)

    if attached:
        docker(
            validated["context"],
            "network",
            "disconnect",
            validated["network_id"],
            validated["container_id"],
        )

    _, attached_after = inspect_lab(target)

    if attached_after:
        raise RuntimeError("Laboratory isolation could not be confirmed")

    return {
        "network_attached": False,
        "verified": True,
        "scope": "disposable_lab_only",
    }


def restore_lab(target):
    validated, attached = inspect_lab(target)

    if not attached:
        docker(
            validated["context"],
            "network",
            "connect",
            validated["network_id"],
            validated["container_id"],
        )

    _, attached_after = inspect_lab(target)

    if not attached_after:
        raise RuntimeError("Laboratory restoration could not be confirmed")

    return {
        "network_attached": True,
        "verified": True,
        "scope": "disposable_lab_only",
    }
