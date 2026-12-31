import subprocess

from backend.vulnerability.schemas import (
    InventorySnapshot,
    SoftwareItem,
)


def docker_output(container, *arguments):
    result = subprocess.run(
        ["docker", "exec", container, *arguments],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return result.stdout


def collect_inventory(container):
    image = subprocess.run(
        [
            "docker",
            "inspect",
            "--format",
            "{{.Config.Image}}",
            container,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout.strip()

    if not image.startswith("sentinelsoc-linux-lab:"):
        raise ValueError("Not a SentinelSOC Linux laboratory")

    os_release = docker_output(container, "cat", "/etc/os-release")

    if 'VERSION_ID="24.04"' not in os_release:
        raise ValueError("Expected Ubuntu 24.04 laboratory")

    output = docker_output(
        container,
        "dpkg-query",
        "-W",
        "-f=${db:Status-Abbrev}\t${binary:Package}"
        "\t${Version}\t${source:Package}"
        "\t${source:Version}\n",
    )

    packages = []

    for line in output.splitlines():
        status, name, version, source, source_version = line.split("\t")

        if len(status) < 2 or status[1] != "i":
            continue

        packages.append(
            SoftwareItem(
                name=name,
                version=version,
                source_name=source,
                source_version=source_version,
            )
        )

    return InventorySnapshot(
        hostname=container,
        ecosystem="Ubuntu:24.04:LTS",
        packages=packages,
    )
