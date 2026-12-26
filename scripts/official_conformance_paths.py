"""Contained, read-only report selection for POSIX synthetic referee fixtures."""

import contextlib
import json
import os
import re
import stat
from pathlib import Path

COMPONENT = re.compile(r"[A-Za-z0-9_.-]{1,255}\Z")
SCENARIO_COMPONENT = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}\Z")
TIMESTAMP_REPORT = re.compile(
    r"([A-Za-z0-9_-]+)-[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z\Z"
)
MAX_FILE_BYTES = 16 * 1024 * 1024


def component(name: str) -> str:
    if name in {".", ".."} or not COMPONENT.fullmatch(name):
        raise ValueError("Unsafe fixture path component")
    return name


@contextlib.contextmanager
def directory(path: Path):
    """Traverse directory components with descriptor-relative no-follow opens."""
    absolute = path.absolute()
    if absolute.anchor != "/" or ".." in absolute.parts:
        raise ValueError("Fixture path must be an absolute contained POSIX path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for name in absolute.parts[1:]:
            next_fd = os.open(component(name), flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def read_checked(path: Path) -> bytes:
    """Only open a single regular, unlinked-from-elsewhere fixture file."""
    with directory(path.parent) as parent:
        fd = os.open(
            component(path.name),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=parent,
        )
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Fixture input is not an independent regular file")
            if info.st_size > MAX_FILE_BYTES:
                raise ValueError("Fixture input exceeds the byte limit")
            data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("Fixture input exceeds the byte limit")
    return data


def write_new(path: Path, data: bytes) -> None:
    """Exclusively create a regular file below a previously selected directory."""
    with directory(path.parent) as parent:
        fd = os.open(
            component(path.name),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode=0o600,
            dir_fd=parent,
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)


def ensure_directory(path: Path, *, exclusive: bool = False) -> None:
    with directory(path.parent) as parent:
        try:
            os.mkdir(component(path.name), mode=0o700, dir_fd=parent)
        except FileExistsError:
            if exclusive:
                raise
    # Existing entries must also be genuine directories, never symlinks.
    with directory(path):
        pass


def expected_parts(name: str) -> tuple[str, ...]:
    parts = tuple(name.split("/"))
    if len(parts) not in {1, 2} or any(
        not SCENARIO_COMPONENT.fullmatch(part) for part in parts
    ):
        raise ValueError("Invalid pinned referee scenario name")
    return parts


def index_reports(
    root: Path, expected: set[str], *, server: bool
) -> tuple[dict[str, list[Path]], list[str]]:
    """Enumerate exact timestamped report directories, never scenario globs.

    Only the finite pinned scenario keys and their known group dirs can be
    selected. Any unexpected entry, missing checks file, or symlink fails
    closed. Unknown filename contents are not echoed in diagnostics.
    """
    index: dict[str, list[Path]] = {name: [] for name in expected}
    groups = {p[0] for p in map(expected_parts, expected) if len(p) == 2}
    unexpected: list[str] = []

    def visit(path: Path, group: str | None = None) -> None:
        with directory(path) as fd:
            for entry in sorted(os.listdir(fd)):
                try:
                    component(entry)
                except ValueError:
                    unexpected.append("invalid-report-name")
                    continue
                info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode):
                    unexpected.append("non-directory-report-entry")
                    continue
                if group is None and not server and entry in groups:
                    visit(path / entry, entry)
                    continue
                match = TIMESTAMP_REPORT.fullmatch(entry)
                if not match:
                    unexpected.append("invalid-report-timestamp")
                    continue
                name = match.group(1)
                if server:
                    if not name.startswith("server-"):
                        unexpected.append("invalid-server-report-prefix")
                        continue
                    name = name.removeprefix("server-")
                if group is not None:
                    name = f"{group}/{name}"
                if name not in index:
                    unexpected.append("unknown-referee-scenario")
                    continue
                checks = path / entry / "checks.json"
                # Verify directory and checks.json type now, and again when
                # opening. No symlink is followed, including during a race.
                try:
                    with directory(checks.parent) as report_fd:
                        info = os.stat(
                            "checks.json", dir_fd=report_fd, follow_symlinks=False
                        )
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                            raise ValueError("Unsafe checks file")
                except (OSError, ValueError):
                    unexpected.append("missing-or-unsafe-checks-file")
                    continue
                index[name].append(checks)

    visit(root)
    return index, unexpected


def retain_checked(source: Path, report_root: Path, target_root: Path, data: bytes) -> None:
    """Retain only independently checked raw JSON bytes below a fresh root."""
    relative = source.relative_to(report_root)
    if relative.name != "checks.json" or len(relative.parts) not in {2, 3}:
        raise ValueError("Unexpected retained report path")
    destination = target_root
    for name in relative.parts[:-1]:
        destination = destination / component(name)
        ensure_directory(destination)
    write_new(destination / "checks.json", data)


def parse_checks(data: bytes) -> list[dict[str, str]]:
    checks = json.loads(data)
    if not isinstance(checks, list):
        raise ValueError("Referee checks must be a list")
    for check in checks:
        if (
            not isinstance(check, dict)
            or not isinstance(check.get("id"), str)
            or not isinstance(check.get("status"), str)
        ):
            raise ValueError("Invalid referee check row")
    return checks


def pinned_sha256(label: str) -> str:
    """Read a reviewed standard SHA256 data manifest, not a secret."""
    import hashlib

    # Validate data separately; values do not construct filesystem paths.
    manifest = Path(__file__).with_name("official-conformance-source.sha256")
    values = {}
    for line in read_checked(manifest).decode("ascii").splitlines():
        digest, name = line.split("  ", 1)
        if len(digest) != hashlib.sha256().digest_size * 2 or not re.fullmatch("[0-9a-f]+", digest):
            raise ValueError("Invalid fixture digest manifest")
        if name in values:
            raise ValueError("Duplicate fixture digest manifest entry")
        values[name] = digest
    return values[label]
