import bz2
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

Condition = bool | dict[str, Any]

KERNEL_PACKAGE = "linux"
PACKAGE_TESTS = {"dpkginfo_test", "rpminfo_test"}
VERSIONS_THAT_MEAN_NOT_FIXED_YET = {"0", "0:0"}
REFERENCES_THAT_ARE_NOT_THE_ADVISORY = {"CVE", "BUGZILLA"}
MODULE_IS_ENABLED = re.compile(r"Module (\S+) is enabled")
TITLE_WITH_ID = re.compile(
    r"\S+(?: --|:) (?P<summary>.*?)(?: \((?:Critical|Important|Moderate|Low)\))?"
)
GUARANTEED_BY_CHOOSING_THE_FEED_OF_THIS_RELEASE = True
UBUNTU_KERNEL_VERSION = re.compile(r"([\d.]+-\d+)[-\w]+")


@dataclass
class Test:
    kind: str
    check: str | None
    check_existence: str | None
    comment: str
    object_id: str | None = None
    state_id: str | None = None


@dataclass
class StateValue:
    operation: str
    text: str


@dataclass
class Definitions:
    tests: dict[str, Test] = field(default_factory=dict)
    object_names: dict[str, str] = field(default_factory=dict)
    object_variables: dict[str, str] = field(default_factory=dict)
    states: dict[str, dict[str, StateValue]] = field(default_factory=dict)
    variables: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class Host:
    packages_by_name: dict[str, list[dict[str, Any]]]
    parse_version: Callable[[str], Any]
    running_kernel: str | None
    enabled_modules: set[str]


@dataclass
class AffectedPackage:
    source_name: str
    installed: str
    fixed: str | None


def tag(element: ElementTree.Element) -> str:
    return element.tag.split("}")[-1]


def children(element: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    return [child for child in element if tag(child) == name]


def descendants(element: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    return [child for child in element.iter() if tag(child) == name]


def first_text(elements: list[ElementTree.Element]) -> str:
    if not elements:
        return ""
    return " ".join((elements[0].text or "").split())


def read_test(element: ElementTree.Element) -> Test:
    test = Test(
        kind=tag(element),
        check=element.get("check"),
        check_existence=element.get("check_existence"),
        comment=element.get("comment", ""),
    )
    for child in children(element, "object"):
        test.object_id = child.get("object_ref")
    for child in children(element, "state"):
        test.state_id = child.get("state_ref")
    return test


def read_state(element: ElementTree.Element) -> dict[str, StateValue]:
    return {
        tag(child): StateValue(child.get("operation", "equals"), (child.text or "").strip())
        for child in element
    }


def collect_object(definitions: Definitions, element: ElementTree.Element) -> None:
    for name in children(element, "name"):
        variable = name.get("var_ref")
        if variable:
            definitions.object_variables[element.get("id", "")] = variable
        else:
            definitions.object_names[element.get("id", "")] = name.text or ""


def top_level_elements(path: Path) -> Iterator[ElementTree.Element]:
    kinds = ("definition", "_test", "_object", "_state", "constant_variable")
    with bz2.open(path) as file:
        for _, element in ElementTree.iterparse(file):
            if element.get("id") and tag(element).endswith(kinds):
                yield element
                element.clear()


def read_definitions(path: Path) -> Definitions:
    definitions = Definitions()
    for element in top_level_elements(path):
        element_id = element.get("id", "")
        kind = tag(element)
        if kind.endswith("_test"):
            definitions.tests[element_id] = read_test(element)
        elif kind.endswith("_state"):
            definitions.states[element_id] = read_state(element)
        elif kind.endswith("_object"):
            collect_object(definitions, element)
        elif kind == "constant_variable":
            values = children(element, "value")
            definitions.variables[element_id] = [value.text or "" for value in values]
    return definitions


def package_names(definitions: Definitions, object_id: str | None) -> list[str]:
    if object_id in definitions.object_variables:
        return definitions.variables.get(definitions.object_variables[object_id], [])
    if object_id in definitions.object_names:
        return [definitions.object_names[object_id]]
    return []


def is_kpatch_test_covered_by_the_kernel_advisory(test: Test) -> bool:
    return test.check_existence == "none_exist"


def fixed_version(state: dict[str, StateValue]) -> str | None:
    version = state.get("evr")
    if version is None or version.operation != "less than":
        return None
    return version.text


def package_condition(
    definitions: Definitions, test: Test, state: dict[str, StateValue]
) -> Condition:
    if is_kpatch_test_covered_by_the_kernel_advisory(test):
        return False
    fixed = fixed_version(state)
    if fixed is None:
        return GUARANTEED_BY_CHOOSING_THE_FEED_OF_THIS_RELEASE
    condition: dict[str, Any] = {
        "older_than": None if fixed in VERSIONS_THAT_MEAN_NOT_FIXED_YET else fixed,
        "packages": package_names(definitions, test.object_id),
    }
    if "arch" in state:
        condition["arch"] = state["arch"].text
    return condition


def test_condition(definitions: Definitions, test_id: str | None) -> Condition:
    test = definitions.tests.get(test_id or "")
    if test is None:
        return False
    state = definitions.states.get(test.state_id or "", {})
    if test.kind in PACKAGE_TESTS:
        return package_condition(definitions, test, state)
    if test.kind == "rpmverifyfile_test":
        return test.check != "none satisfy"
    if test.kind == "uname_test":
        if "os_release" not in state:
            return True
        return {"running_kernel": state["os_release"].text}
    if test.kind == "variable_test" and "value" in state:
        return {"running_kernel_older_than": state["value"].text}
    module = MODULE_IS_ENABLED.fullmatch(test.comment)
    if module:
        return {"module": module.group(1)}
    return test.comment.endswith(" is installed")


def all_of(conditions: list[Condition]) -> Condition:
    if False in conditions:
        return False
    undecided = [condition for condition in conditions if condition is not True]
    if not undecided:
        return True
    return {"all": undecided}


def any_of(conditions: list[Condition]) -> Condition:
    if True in conditions:
        return True
    undecided = [condition for condition in conditions if condition is not False]
    if not undecided:
        return False
    return {"any": undecided}


def criteria_condition(definitions: Definitions, criteria: ElementTree.Element) -> Condition:
    conditions: list[Condition] = []
    for child in criteria:
        match tag(child):
            case "criteria":
                conditions.append(criteria_condition(definitions, child))
            case "criterion":
                conditions.append(test_condition(definitions, child.get("test_ref")))
            case "extend_definition":
                conditions.append(True)
    if criteria.get("operator") == "OR":
        return any_of(conditions)
    return all_of(conditions)


def named_packages(condition: Condition) -> set[str]:
    if isinstance(condition, bool):
        return set()
    if "running_kernel_older_than" in condition:
        return {KERNEL_PACKAGE}
    names = set(condition.get("packages", []))
    for nested in condition.get("all", []) + condition.get("any", []):
        names |= named_packages(nested)
    return names


def advisory_id(title: str, references: list[ElementTree.Element]) -> str:
    for reference in references:
        if reference.get("source") not in REFERENCES_THAT_ARE_NOT_THE_ADVISORY:
            return reference.get("ref_id", "")
    return title.split(" ")[0]


def summary_without_id_and_severity(title: str) -> str:
    title_with_id = TITLE_WITH_ID.fullmatch(title)
    if title_with_id is None:
        return ""
    return title_with_id["summary"]


def to_advisory(
    definition: ElementTree.Element, condition: Condition, ecosystem: str
) -> dict[str, Any]:
    title = first_text(descendants(definition, "title"))
    references = descendants(definition, "reference")
    issued = descendants(definition, "issued")
    return {
        "_id": definition.get("id"),
        "id": advisory_id(title, references),
        "summary": summary_without_id_and_severity(title),
        "details": first_text(descendants(definition, "description")),
        "published": issued[0].get("date") if issued else None,
        "upstream": [
            reference.get("ref_id", "")
            for reference in references
            if reference.get("source") == "CVE"
        ],
        "database_specific": {"severity": first_text(descendants(definition, "severity"))},
        "affected": [
            {"package": {"ecosystem": ecosystem, "name": name}}
            for name in sorted(named_packages(condition))
        ],
        "condition": condition,
    }


def read_advisories(path: Path, ecosystem: str, definition_class: str) -> Iterator[dict[str, Any]]:
    definitions = read_definitions(path)
    for element in top_level_elements(path):
        if tag(element) != "definition" or element.get("class") != definition_class:
            continue
        condition = all_of(
            [
                criteria_condition(definitions, criteria)
                for criteria in children(element, "criteria")
            ]
        )
        if not isinstance(condition, bool):
            yield to_advisory(element, condition, ecosystem)


def is_older(installed: str, fixed: str | None, host: Host) -> bool:
    not_fixed_yet = fixed is None
    return not_fixed_yet or host.parse_version(installed) < host.parse_version(fixed)


def older_packages(condition: dict[str, Any], host: Host) -> list[AffectedPackage]:
    fixed = condition["older_than"]
    arch = condition.get("arch")
    older = []
    for name in condition["packages"]:
        for package in host.packages_by_name.get(name, []):
            if arch and not re.fullmatch(arch, package["arch"]):
                continue
            if is_older(package["version"], fixed, host):
                older.append(AffectedPackage(package["source_name"], package["version"], fixed))
    return older


def older_running_kernel(fixed: str, host: Host) -> list[AffectedPackage]:
    running = UBUNTU_KERNEL_VERSION.fullmatch(host.running_kernel or "")
    if running is None:
        return []
    if host.parse_version(f"0:{running.group(1)}") < host.parse_version(fixed):
        return [AffectedPackage(KERNEL_PACKAGE, host.running_kernel or "", fixed)]
    return []


def evaluate_all(conditions: Iterable[dict], host: Host) -> tuple[bool, list[AffectedPackage]]:
    affected: list[AffectedPackage] = []
    for condition in conditions:
        is_true, packages = evaluate(condition, host)
        if not is_true:
            return False, []
        affected += packages
    return True, affected


def evaluate_any(conditions: Iterable[dict], host: Host) -> tuple[bool, list[AffectedPackage]]:
    any_is_true = False
    affected: list[AffectedPackage] = []
    for condition in conditions:
        is_true, packages = evaluate(condition, host)
        any_is_true = any_is_true or is_true
        affected += packages
    return any_is_true, affected


def evaluate(condition: dict[str, Any], host: Host) -> tuple[bool, list[AffectedPackage]]:
    if "all" in condition:
        return evaluate_all(condition["all"], host)
    if "any" in condition:
        return evaluate_any(condition["any"], host)
    if "module" in condition:
        return condition["module"] in host.enabled_modules, []
    if "running_kernel" in condition:
        is_running = re.search(condition["running_kernel"], host.running_kernel or "")
        return is_running is not None, []
    if "running_kernel_older_than" in condition:
        affected = older_running_kernel(condition["running_kernel_older_than"], host)
    else:
        affected = older_packages(condition, host)
    return bool(affected), affected


def first_affected_package(condition: dict[str, Any], host: Host) -> AffectedPackage | None:
    _, affected = evaluate(condition, host)
    if not affected:
        return None
    return affected[0]
