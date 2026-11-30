import re
from datetime import datetime
from pathlib import PurePosixPath
from typing import Annotated, Any

import yaml
from fastapi import APIRouter, Request
from pydantic import AfterValidator, BaseModel

from app.db import db, find_target

COMPOSE_MARKER = "@@ATALAYA-COMPOSE:"
COMPOSE_SECTION_START = f"\n{COMPOSE_MARKER}begin\n"
COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
MAX_FILE_BYTES = 1024 * 1024
MAX_PATHS = 20
MAX_PATH_LENGTH = 255
SHELL_SAFE_ABSOLUTE_PATH_WITH_GLOBS = re.compile(r"/[A-Za-z0-9._+@,:=*/-]*")
UNREADABLE_FILE_ERRORS = {"unreadable": "Not readable by the SSH user", "missing": "Not found"}
DEFAULT_REGISTRY = "docker.io"
DOCKER_OFFICIAL_IMAGES_NAMESPACE = "library"


def check_compose_path(path: str) -> str:
    path = path.strip()
    too_long = len(path) > MAX_PATH_LENGTH
    if too_long or not SHELL_SAFE_ABSOLUTE_PATH_WITH_GLOBS.fullmatch(path):
        raise ValueError(
            f"Invalid path {path!r}: it must be absolute and use only letters, digits, "
            "`._+@,:=-/` and `*` as a wildcard"
        )
    return path


ComposePath = Annotated[str, AfterValidator(check_compose_path)]


def remote_script(paths: list[str]) -> str:
    if not paths:
        return ""
    candidate_names = " ".join(f'"$p/{name}"' for name in COMPOSE_NAMES)
    unquoted_paths = " ".join(check_compose_path(path) for path in paths)
    marker = COMPOSE_MARKER
    return f"""
echo '{marker}begin'
for p in {unquoted_paths}; do
    if [ -d "$p" ]; then set -- {candidate_names}; else set -- "$p"; fi
    found=
    for f in "$@"; do
        [ -e "$f" ] || continue
        found=1
        if [ -f "$f" ] && [ -r "$f" ]; then
            echo "{marker}file $f"
            head -c {MAX_FILE_BYTES} "$f"
            echo
        else
            echo "{marker}unreadable $f"
        fi
    done
    [ -n "$found" ] || echo "{marker}missing $p"
done
"""


class ComposeFile(BaseModel):
    path: str
    content: str | None = None
    error: str | None = None


def compose_file_from_header(header_line: str) -> ComposeFile:
    kind, _, path = header_line.removeprefix(COMPOSE_MARKER).rstrip("\n").partition(" ")
    if kind == "file":
        return ComposeFile(path=path, content="")
    return ComposeFile(path=path, error=UNREADABLE_FILE_ERRORS.get(kind, kind))


def split_output(output: str) -> tuple[str, list[ComposeFile]]:
    host_output, section_found, compose_output = output.partition(COMPOSE_SECTION_START)
    if not section_found:
        return output, []
    files: list[ComposeFile] = []
    for line in compose_output.splitlines(keepends=True):
        if line.startswith(COMPOSE_MARKER):
            files.append(compose_file_from_header(line))
        elif files and files[-1].content is not None:
            files[-1].content += line
    return host_output, files


class ImageRef(BaseModel):
    registry: str
    repository: str
    tag: str | None = None
    digest: str | None = None


def split_tag(name: str) -> tuple[str, str | None]:
    last_slash = name.rfind("/")
    last_colon = name.rfind(":")
    if last_colon > last_slash:
        return name[:last_colon], name[last_colon + 1 :]
    return name, None


def looks_like_registry(component: str) -> bool:
    return "." in component or ":" in component or component == "localhost"


def split_registry(name: str) -> tuple[str, str]:
    first, has_slash, rest = name.partition("/")
    if has_slash and looks_like_registry(first):
        return first, rest
    if "/" in name:
        return DEFAULT_REGISTRY, name
    return DEFAULT_REGISTRY, f"{DOCKER_OFFICIAL_IMAGES_NAMESPACE}/{name}"


def parse_image(image: str) -> ImageRef:
    name_and_tag, _, digest = image.partition("@")
    name, tag = split_tag(name_and_tag)
    registry, repository = split_registry(name)
    return ImageRef(registry=registry, repository=repository, tag=tag, digest=digest or None)


COMPOSE_VARIABLE = re.compile(
    r"\$\$|\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?P<op>:?[-?+])?(?P<arg>[^}]*)\}"
    r"|\$(?P<plain>[A-Za-z_][A-Za-z0-9_]*)"
)
ESCAPED_DOLLAR = "$$"
DEFAULT_VALUE_OPERATORS = (":-", "-")


def interpolate(text: str) -> tuple[str, bool]:
    fully_resolved = True

    def replace(variable: re.Match[str]) -> str:
        nonlocal fully_resolved
        if variable.group(0) == ESCAPED_DOLLAR:
            return "$"
        if variable.group("op") in DEFAULT_VALUE_OPERATORS:
            return variable.group("arg")
        fully_resolved = False
        return variable.group(0)

    return COMPOSE_VARIABLE.sub(replace, text), fully_resolved


class ComposeIssue(BaseModel):
    path: str
    error: str


class Container(BaseModel):
    compose_file: str
    project: str
    service: str
    image: str | None = None
    registry: str | None = None
    repository: str | None = None
    tag: str | None = None
    digest: str | None = None
    built_locally: bool = False
    flags: list[str] = []


def image_flags(ref: ImageRef) -> list[str]:
    flags = []
    if ref.tag == "latest":
        flags.append("latest")
    elif not ref.tag and not ref.digest:
        flags.append("no-tag")
    if not ref.digest:
        flags.append("no-digest")
    return flags


def load_services(content: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        compose = yaml.safe_load(content)
    except yaml.YAMLError as error:
        raise ValueError(f"Invalid YAML: {error}") from None
    if not isinstance(compose, dict) or not isinstance(compose.get("services"), dict):
        raise ValueError("No services section")
    return compose, compose["services"]


def project_name(path: str, compose: dict[str, Any]) -> str:
    if isinstance(compose.get("name"), str):
        name, _ = interpolate(compose["name"])
        return name
    return PurePosixPath(path).parent.name


def with_image(container: Container, image: str) -> Container:
    text, fully_resolved = interpolate(image)
    container.image = text
    if not fully_resolved:
        container.flags = ["unresolved"]
        return container
    ref = parse_image(text)
    container = container.model_copy(update=ref.model_dump())
    if not container.built_locally:
        container.flags = image_flags(ref)
    return container


def parse_service(path: str, project: str, service: Any, spec: Any) -> Container | None:
    if not isinstance(spec, dict):
        spec = {}
    container = Container(
        compose_file=path, project=project, service=str(service), built_locally="build" in spec
    )
    image = spec.get("image")
    if isinstance(image, str) and image.strip():
        return with_image(container, image.strip())
    if container.built_locally:
        return container
    return None


def parse_compose(path: str, content: str) -> list[Container]:
    compose, services = load_services(content)
    project = project_name(path, compose)
    containers = []
    for service, spec in services.items():
        container = parse_service(path, project, service, spec)
        if container is not None:
            containers.append(container)
    return containers


class ComposeScan(BaseModel):
    containers: list[Container] = []
    issues: list[ComposeIssue] = []


def parse_files(files: list[ComposeFile]) -> ComposeScan:
    result = ComposeScan()
    seen_paths: set[str] = set()
    for file in files:
        if file.path in seen_paths:
            continue
        seen_paths.add(file.path)
        if file.content is None:
            result.issues.append(ComposeIssue(path=file.path, error=file.error or "Unknown error"))
            continue
        try:
            result.containers.extend(parse_compose(file.path, file.content))
        except ValueError as error:
            result.issues.append(ComposeIssue(path=file.path, error=str(error)))
    return result


async def replace_target_containers(
    database, target_id: str, scan: ComposeScan, scanned_at: datetime
) -> None:
    await database["containers"].delete_many({"target_id": target_id})
    if not scan.containers:
        return
    documents = [
        {"target_id": target_id, **container.model_dump(), "scanned_at": scanned_at}
        for container in scan.containers
    ]
    await database["containers"].insert_many(documents)


class TargetContainer(Container):
    scanned_at: datetime


router = APIRouter(prefix="/api/targets", tags=["containers"])


@router.get("/{target_id}/containers")
async def list_target_containers(target_id: str, request: Request) -> list[TargetContainer]:
    database = db(request)
    await find_target(database, target_id)
    cursor = database["containers"].find({"target_id": target_id})
    cursor = cursor.sort([("project", 1), ("service", 1)])
    return [TargetContainer(**container) async for container in cursor]
