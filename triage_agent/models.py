from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class Dependency:
    name: str
    ecosystem: str  # OSV ecosystem name: "npm" or "PyPI"
    version: str | None  # version checked against OSV; None if the spec gives no usable version
    spec: str  # the raw requirement as written in the manifest
    manifest: str  # path relative to the repo root
    dev: bool = False
    # "pinned" (exact version) or "range_min" (lowest version the range allows; no lockfile is read)
    version_source: str | None = None


@dataclass
class Advisory:
    id: str
    summary: str
    severity: str  # CRITICAL | HIGH | MODERATE | LOW | UNKNOWN (OSV's database_specific label)
    aliases: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    url: str | None = None
    details: str = ""  # advisory text, trimmed; often names the vulnerable function
    cvss: float | None = None  # CVSS v3 base score computed from OSV's vector, if it has one
    cvss_vector: str | None = None


@dataclass
class Finding:
    dependency: Dependency
    latest: str | None = None
    advisories: list[Advisory] = field(default_factory=list)
    usage: dict | None = None  # reachability.Reachability.to_dict(), for vulnerable deps
    requires: list[str] = field(default_factory=list)  # what the package's latest release depends on

    @property
    def outdated(self) -> bool:
        return bool(self.latest and self.dependency.version and self.latest != self.dependency.version)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["outdated"] = self.outdated
        return d


@dataclass
class Ranked:
    """One vulnerable package, scored by rank.py. Nothing here comes from the LLM except fix_note."""
    rank: int
    package: str
    ecosystem: str
    version: str | None
    version_source: str | None
    manifests: list[str]
    dev: bool
    severity: float  # 0-10: highest CVSS among the package's advisories (or a stand-in from the label)
    severity_source: str  # "cvss" | "label" | "unknown"
    usage: str  # "imported" | "unknown" | "not_imported"
    usage_detail: str  # e.g. "3 files", "only in tests", "mentioned in package.json scripts"
    score: float  # severity x usage weight x dev factor
    risk: str  # critical | high | medium | low, from the score
    fixed_version: str | None  # smallest version that fixes every advisory
    advisories: list[dict]
    evidence: list[str] = field(default_factory=list)  # "path:line: code"
    calls_advisory_function: bool = False
    fix_note: str | None = None  # written by Claude after ranking; None with --no-llm

    def to_dict(self) -> dict:
        return asdict(self)
