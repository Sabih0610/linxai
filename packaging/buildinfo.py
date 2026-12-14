"""Facts the release builds share: the project version and the package data the Windows console can reach.

Pure standard library, no PyInstaller import, so the offline tests can load it on any machine.
"""
import ast
import glob
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSOLE_MODULES = ("ui.console", "ui.console_gui", "ui.desktop")


def project_version(root=ROOT):
    """The version in pyproject.toml. Refuses anything that is not plain MAJOR.MINOR.PATCH."""
    version = tomllib.loads((Path(root) / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"pyproject.toml version {version!r} is not MAJOR.MINOR.PATCH")
    return version


def version_tuple(version):
    """(1, 2, 3, 0): the four numbers of a Windows file version."""
    numbers = tuple(int(part) for part in version.split("."))
    if len(numbers) > 4:
        raise ValueError("Too many version parts")
    return numbers + (0,) * (4 - len(numbers))


def _module_file(root, module):
    base = Path(root).joinpath(*module.split("."))
    if (base / "__init__.py").is_file():
        return base / "__init__.py"
    if base.with_suffix(".py").is_file():
        return base.with_suffix(".py")
    return None


def reachable_modules(root=ROOT, entries=CONSOLE_MODULES):
    """First-party modules the entry modules can import, found statically (function-level imports count).

    This over-approximates what runs: ui.desktop imports server modules inside functions the console never
    calls. Over-approximating is the safe side for deciding which data files to ship.
    """
    seen, todo = set(), list(entries)
    while todo:
        module = todo.pop()
        if module in seen:
            continue
        path = _module_file(root, module)
        if path is None:
            continue
        seen.add(module)
        parts = module.split(".")
        todo.extend(".".join(parts[:i]) for i in range(1, len(parts)))
        package = parts if path.name == "__init__.py" else parts[:-1]
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                todo.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = ".".join(package[:len(package) - (node.level - 1)] + ([node.module] if node.module else []))
                else:
                    base = node.module or ""
                todo.append(base)
                todo.extend(f"{base}.{alias.name}" for alias in node.names)
    return seen


def package_data(root=ROOT):
    """{package: [glob, ...]} from [tool.setuptools.package-data]."""
    metadata = tomllib.loads((Path(root) / "pyproject.toml").read_text(encoding="utf-8"))
    return metadata["tool"]["setuptools"]["package-data"]


def reachable_data_files(root=ROOT, entries=CONSOLE_MODULES):
    """Sorted repo-relative paths of package-data files belonging to packages the console can import."""
    packages = {module.split(".")[0] for module in reachable_modules(root, entries)}
    found = set()
    for package, patterns in package_data(root).items():
        if package not in packages:
            continue
        for pattern in patterns:
            for name in glob.glob(str(Path(root) / package / pattern)):
                found.add(Path(name).relative_to(root).as_posix())
    return sorted(found)


def spec_data_files(spec_text, root=ROOT):
    """Repo-relative files the PyInstaller spec's DATA_FILES list ships: [(glob, destination), ...] expanded."""
    tree = ast.parse(spec_text)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "DATA_FILES" for t in node.targets):
            rows = ast.literal_eval(node.value)
            break
    else:
        raise ValueError("The spec has no DATA_FILES list")
    shipped = {}
    for pattern, destination in rows:
        matches = sorted(Path(name).relative_to(root).as_posix() for name in glob.glob(str(Path(root) / pattern)))
        shipped[(pattern, destination)] = matches
    return shipped
