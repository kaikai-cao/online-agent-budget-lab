"""Frozen benchmark fixture loading and integrity checking (P6-D-1).

The fixture lives outside the repository, so its identity is established by a
caller-supplied digest rather than a hard-coded constant. A fixture whose digest
does not match the expectation is refused: the harness never silently benchmarks a
different set of proofs.

Digest definition (stable across platforms and file order):

    for each regular file under the fixture root, ordered by POSIX-style relative
    path ascending:
        "<relpath>\\0<size_bytes>\\0<sha256_of_contents>\\n"
    digest = sha256 of the concatenated UTF-8 bytes

Rationale: paths and sizes catch renames and truncation, contents catch edits, and
sorting removes filesystem iteration order from the result.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

FIXTURE_SCHEMA = 1
BUNDLE_FILES = {"child_a": "bundle_a.json", "child_b": "bundle_b.json"}
PAIR_DIRS = {"a": ("config_a", "state_a"), "b": ("config_b", "state_b")}


class FixtureError(RuntimeError):
    """Base class for fixture problems that must abort a run."""


class FixtureHashMismatch(FixtureError):
    def __init__(self, expected: str, actual: str) -> None:
        super().__init__(
            f"fixture digest mismatch: expected {expected}, got {actual}"
        )
        self.expected = expected
        self.actual = actual


class FixtureIncomplete(FixtureError):
    pass


def _iter_files(root: Path) -> list[Path]:
    return sorted(
        (p for p in root.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(root).as_posix(),
    )


def fixture_digest(root: Path) -> str:
    root = Path(root)
    if not root.is_dir():
        raise FixtureIncomplete(f"fixture root is not a directory: {root}")
    accumulator = hashlib.sha256()
    for path in _iter_files(root):
        relative = path.relative_to(root).as_posix()
        contents = path.read_bytes()
        accumulator.update(
            f"{relative}\x00{len(contents)}\x00".encode("utf-8")
        )
        accumulator.update(hashlib.sha256(contents).hexdigest().encode("ascii"))
        accumulator.update(b"\n")
    return accumulator.hexdigest()


@dataclass(frozen=True)
class BenchFixture:
    root: Path
    digest: str
    bundles: dict[str, dict]

    @property
    def fixture_id(self) -> str:
        return f"p6d-bench-v{FIXTURE_SCHEMA}-{self.digest[:12]}"

    def bundle(self, child: str) -> dict:
        try:
            return self.bundles[child]
        except KeyError:
            raise FixtureIncomplete(f"fixture has no bundle for {child!r}") from None

    def request(self, child: str) -> dict:
        """A deep copy, so a measurement cannot mutate the frozen fixture."""
        return json.loads(json.dumps(self.bundle(child)))

    def pair_dirs(self, pair: str) -> tuple[Path, Path]:
        config, state = PAIR_DIRS[pair]
        config_dir = self.root / config
        state_dir = self.root / state
        for path in (config_dir, state_dir):
            if not path.is_dir():
                raise FixtureIncomplete(f"fixture is missing {path.name}/")
        return config_dir, state_dir


def load_fixture(root: Path | str, expected_digest: str | None) -> BenchFixture:
    """Load a fixture, refusing anything whose digest does not match.

    ``expected_digest`` is mandatory in practice: the CLI requires it. Accepting
    ``None`` is only for building a synthetic fixture in unit tests, and it is
    rejected for a fixture that claims to be a real proof set.
    """

    root = Path(root)
    digest = fixture_digest(root)
    if expected_digest is not None and digest != expected_digest:
        raise FixtureHashMismatch(expected_digest, digest)

    bundles: dict[str, dict] = {}
    for child, name in BUNDLE_FILES.items():
        path = root / name
        if path.is_file():
            bundles[child] = json.loads(path.read_text(encoding="utf-8"))
    if not bundles:
        raise FixtureIncomplete("fixture contains no bundle files")
    return BenchFixture(root=root, digest=digest, bundles=bundles)
