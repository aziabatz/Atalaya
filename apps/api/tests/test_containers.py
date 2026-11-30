import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from bson import ObjectId
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.containers import (
    check_compose_path,
    interpolate,
    parse_compose,
    parse_files,
    parse_image,
    remote_script,
    split_output,
)
from app.main import app
from app.scanner import parse_output
from app.targets import TargetUpdate
from tests.fakes import FakeMongo

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    "path", ["/opt/stacks/*/compose.yaml", "/srv/app", "/home/me/docker-compose.v2.yml"]
)
def test_valid_paths(path: str):
    assert check_compose_path(f" {path} ") == path


@pytest.mark.parametrize(
    "path",
    [
        "relative/compose.yaml",
        "/opt/my stack/compose.yaml",
        "/opt/$(reboot)",
        "/opt/a;rm -rf ~",
        "/opt/`id`",
        "/opt/'x'",
        "/opt/stack?/compose.yaml",
        "/opt/[ab]/compose.yaml",
        "/opt/a\nb",
        "/" + "a" * 300,
    ],
)
def test_invalid_paths(path: str):
    with pytest.raises(ValueError):
        check_compose_path(path)


def test_target_update_validates_paths():
    assert TargetUpdate(compose_paths=["/opt/*/compose.yaml"]).compose_paths == [
        "/opt/*/compose.yaml"
    ]
    with pytest.raises(ValidationError):
        TargetUpdate(compose_paths=["/opt/$HOME"])
    with pytest.raises(ValidationError):
        TargetUpdate(compose_paths=[f"/opt/{number}" for number in range(21)])


@pytest.mark.parametrize(
    ("image", "registry", "repository", "tag", "digest"),
    [
        ("nginx", "docker.io", "library/nginx", None, None),
        ("nginx:1.27", "docker.io", "library/nginx", "1.27", None),
        ("grafana/grafana:11.2.0", "docker.io", "grafana/grafana", "11.2.0", None),
        ("ghcr.io/org/app@sha256:abc", "ghcr.io", "org/app", None, "sha256:abc"),
        ("localhost:5000/app:1.0@sha256:abc", "localhost:5000", "app", "1.0", "sha256:abc"),
        ("localhost/app", "localhost", "app", None, None),
    ],
)
def test_parse_image(image, registry, repository, tag, digest):
    ref = parse_image(image)
    assert (ref.registry, ref.repository, ref.tag, ref.digest) == (
        registry,
        repository,
        tag,
        digest,
    )


def test_interpolate():
    assert interpolate("${IMG:-redis:7}") == ("redis:7", True)
    assert interpolate("app:${TAG-1.0}") == ("app:1.0", True)
    assert interpolate("app:${TAG}") == ("app:${TAG}", False)
    assert interpolate("app:$TAG") == ("app:$TAG", False)
    assert interpolate("app:${TAG:?required}") == ("app:${TAG:?required}", False)
    assert interpolate("a$$b") == ("a$b", True)


def test_parse_compose():
    path = "/opt/stacks/shop/compose.yaml"
    found = {
        container.service: container
        for container in parse_compose(path, (FIXTURES / "compose-stack.yaml").read_text())
    }
    assert set(found) == {"web", "db", "cache", "app", "worker", "proxy", "metrics"}
    top_level_name_instead_of_directory = "shop"
    assert {container.project for container in found.values()} == {
        top_level_name_instead_of_directory
    }

    assert found["web"].tag == "latest"
    assert found["web"].flags == ["latest", "no-digest"]

    db = found["db"]
    assert (db.repository, db.tag) == ("library/postgres", "16.4")
    assert db.digest and db.digest.startswith("sha256:4ec3")
    assert db.flags == []

    assert found["cache"].image == "redis:7.4-alpine"
    assert found["cache"].tag == "7.4-alpine"

    app_ = found["app"]
    assert app_.built_locally and app_.image is None and app_.flags == []

    worker = found["worker"]
    assert worker.built_locally
    assert worker.image == "registry.example.org:5000/shop/worker:${TAG}"
    assert worker.flags == ["unresolved"] and worker.registry is None

    assert found["proxy"].flags == ["no-tag", "no-digest"]
    assert found["proxy"].registry == "ghcr.io"
    assert found["metrics"].registry == "localhost"


def test_project_defaults_to_directory():
    [c] = parse_compose("/srv/blog/compose.yaml", "services:\n  ghost:\n    image: ghost:5\n")
    assert c.project == "blog"


def test_split_output_and_parse_files():
    rocky = (FIXTURES / "rocky9.txt").read_text()
    host, files = split_output(rocky + (FIXTURES / "compose-output.txt").read_text())
    assert host == rocky.removesuffix("\n")
    assert parse_output(host).packages

    assert [file.path for file in files] == [
        "/opt/stacks/blog/compose.yaml",
        "/opt/stacks/notes/docker-compose.yml",
        "/opt/stacks/secret/compose.yaml",
        "/srv/*/compose.yaml",
    ]
    assert files[0].content is not None and "ghost:5.96" in files[0].content

    scan = parse_files(files)
    assert [
        (container.project, container.service, container.tag) for container in scan.containers
    ] == [("blog", "ghost", "5.96")]
    issues = {issue.path: issue.error for issue in scan.issues}
    assert issues["/opt/stacks/secret/compose.yaml"] == "Not readable by the SSH user"
    assert issues["/srv/*/compose.yaml"] == "Not found"
    assert issues["/opt/stacks/notes/docker-compose.yml"].startswith("Invalid YAML")


def test_no_compose_section():
    assert split_output("ID=debian\n@@ATALAYA:none\n") == ("ID=debian\n@@ATALAYA:none\n", [])
    assert remote_script([]) == ""


def test_remote_script_runs_in_sh(tmp_path: Path):
    stacks = tmp_path / "stacks"
    for name, file in (("blog", "compose.yaml"), ("wiki", "docker-compose.yml")):
        (stacks / name).mkdir(parents=True)
        without_trailing_newline = f"services:\n  {name}:\n    image: {name}:1"
        (stacks / name / file).write_text(without_trailing_newline)
    (stacks / "empty").mkdir()
    secret = tmp_path / "secret.yaml"
    secret.write_text("services: {}\n")
    secret.chmod(0)

    script = remote_script([f"{stacks}/*", str(secret), f"{tmp_path}/nope/*/compose.yaml"])
    output = subprocess.run(
        ["sh", "-s"], input="echo '@@ATALAYA:none'\n" + script, capture_output=True, text=True
    ).stdout
    _, files = split_output(output)
    scan = parse_files(files)

    assert sorted(container.service for container in scan.containers) == ["blog", "wiki"]
    issues = {issue.path: issue.error for issue in scan.issues}
    assert issues[f"{stacks}/empty"] == "Not found"
    assert issues[f"{tmp_path}/nope/*/compose.yaml"] == "Not found"
    if os.geteuid() != 0:
        assert issues[str(secret)] == "Not readable by the SSH user"


def test_containers_endpoint():
    target = ObjectId()
    now = datetime.now(UTC)
    base = {"target_id": str(target), "compose_file": "/srv/a/compose.yaml", "scanned_at": now}
    app.state.mongo = FakeMongo(
        {
            "targets": [{"_id": target}],
            "containers": [
                {**base, "project": "a", "service": "web", "image": "nginx", "flags": ["no-tag"]},
                {**base, "project": "a", "service": "app", "built_locally": True},
                {**base, "target_id": "other", "project": "x", "service": "y"},
            ],
        }
    )
    client = TestClient(app)
    response = client.get(f"/api/targets/{target}/containers")
    assert response.status_code == 200
    body = response.json()
    assert [container["service"] for container in body] == ["app", "web"]
    assert body[0]["built_locally"] and body[0]["image"] is None
    assert body[1]["flags"] == ["no-tag"]

    assert client.get(f"/api/targets/{ObjectId()}/containers").status_code == 404
    assert client.get("/api/targets/not-an-id/containers").status_code == 404
