from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Dependency:
    name: str
    ecosystem: str  # OSV ecosystem name: "npm" or "PyPI"
    version: str | None  # resolved/pinned version, None if unpinned
    spec: str  # the raw requirement as written in the manifest
    manifest: str  # path relative to the repo root
    dev: bool = False


@dataclass
class Advisory:
    id: str
    summary: str
    severity: str  # CRITICAL | HIGH | MODERATE | LOW | UNKNOWN
    aliases: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    url: str | None = None
    details: str = ""  # advisory text, trimmed; often names the vulnerable function


@dataclass
class Finding:
    dependency: Dependency
    latest: str | None = None
    advisories: list[Advisory] = field(default_factory=list)
    usage: dict | None = None  # reachability.Reachability.to_dict(), for vulnerable deps

    @property
    def outdated(self) -> bool:
        return bool(self.latest and self.dependency.version and self.latest != self.dependency.version)

    @property
    def needs_triage(self) -> bool:
        return self.outdated or bool(self.advisories)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["outdated"] = self.outdated
        return d


@dataclass
class Decision:
    package: str
    ecosystem: str
    current_version: str | None
    risk: str  # critical | high | medium | low | none
    action: str  # upgrade_now | upgrade_soon | schedule | monitor | ignore
    target_version: str | None
    rationale: str
    # reachable | likely_reachable | unlikely | not_used | unknown
    reachability: str = "unknown"
    evidence: list[str] = field(default_factory=list)  # "path:line: why it matters"

    def to_dict(self) -> dict:
        return asdict(self)
