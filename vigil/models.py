"""Data models shared by the engine, API and CLI."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

Ecosystem = Literal["npm", "pypi"]


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Stage(str, Enum):
    """Kill-chain stage a finding belongs to."""

    delivery = "delivery"  # how the package reaches you: typosquat, confusion, hijack
    execution = "execution"  # code that runs automatically: hooks, .pth, import side effects
    evasion = "evasion"  # obfuscation, hidden payloads
    collection = "collection"  # reading secrets, env, host recon
    exfiltration = "exfiltration"  # sending data out
    persistence = "persistence"  # surviving: shell rc, cron, workflows
    impact = "impact"  # destructive / miner / remote shell
    trust = "trust"  # provenance, reputation, metadata


class Finding(BaseModel):
    rule: str
    title: str
    severity: Severity
    stage: Stage
    category: str
    confidence: float = 0.7
    description: str = ""
    file: str | None = None
    line: int | None = None
    snippet: str | None = None
    context: str | None = None  # install | startup | import | runtime | metadata | sandbox
    evidence: dict[str, Any] = Field(default_factory=dict)
    source: str = "static"  # static | dynamic | intel | name | provenance | reputation

    def key(self) -> tuple:
        return (self.rule, self.file, self.line, self.evidence.get("target"))


class Artifact(BaseModel):
    filename: str
    kind: str  # npm-tarball | sdist | wheel | upload
    url: str | None = None
    size: int = 0
    sha256: str = ""
    sha512: str = ""
    hash_verified: bool | None = None
    file_count: int = 0
    unpacked_size: int = 0
    skipped: list[str] = Field(default_factory=list)


class Maintainer(BaseModel):
    name: str | None = None
    email: str | None = None


class PackageMeta(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    description: str = ""
    license: str | None = None
    homepage: str | None = None
    repository: str | None = None
    author: str | None = None
    maintainers: list[Maintainer] = Field(default_factory=list)
    publisher: str | None = None  # npm _npmUser of this version
    previous_version: str | None = None
    previous_publisher: str | None = None
    published_at: datetime | None = None
    created_at: datetime | None = None
    versions_count: int = 0
    latest_version: str | None = None
    dependencies: dict[str, str] = Field(default_factory=dict)
    dev_dependencies: dict[str, str] = Field(default_factory=dict)
    scripts: dict[str, str] = Field(default_factory=dict)
    downloads_last_month: int | None = None
    deprecated: str | None = None
    yanked: bool = False
    has_provenance_flag: bool = False  # registry says attestations exist
    previous_had_provenance: bool | None = None
    keywords: list[str] = Field(default_factory=list)
    registry_url: str | None = None
    timeline: list[dict[str, Any]] = Field(default_factory=list)  # [{version, time}]


class Lookalike(BaseModel):
    target: str
    technique: str
    distance: int = 0
    target_downloads: int | None = None
    score: float = 0.0


class NameAnalysis(BaseModel):
    is_popular: bool = False
    popularity_rank: int | None = None
    lookalikes: list[Lookalike] = Field(default_factory=list)
    suggestion: str | None = None
    internal_match: str | None = None


class ProvenanceResult(BaseModel):
    status: Literal["verified", "failed", "absent", "unsupported", "error"] = "absent"
    summary: str = ""
    slsa_level: int = 0
    builder: str | None = None
    source_repo: str | None = None
    source_commit: str | None = None
    source_ref: str | None = None
    workflow: str | None = None
    issuer: str | None = None
    identity: str | None = None
    rekor_log_index: int | None = None
    rekor_url: str | None = None
    repo_matches_metadata: bool | None = None
    predicate_type: str | None = None
    subject_digest_match: bool | None = None
    details: list[str] = Field(default_factory=list)


class Vulnerability(BaseModel):
    id: str
    summary: str = ""
    severity: str | None = None
    aliases: list[str] = Field(default_factory=list)
    malicious: bool = False
    package: str | None = None
    version: str | None = None
    fixed: str | None = None
    url: str | None = None


class DynamicReport(BaseModel):
    status: Literal["completed", "unavailable", "error", "skipped", "timeout"] = "skipped"
    backend: str | None = None
    message: str = ""
    duration_s: float | None = None
    processes: list[dict[str, Any]] = Field(default_factory=list)
    network: list[dict[str, Any]] = Field(default_factory=list)
    dns: list[dict[str, Any]] = Field(default_factory=list)
    http: list[dict[str, Any]] = Field(default_factory=list)
    file_reads: list[dict[str, Any]] = Field(default_factory=list)
    file_writes: list[dict[str, Any]] = Field(default_factory=list)
    honeytoken_hits: list[dict[str, Any]] = Field(default_factory=list)
    phases: list[dict[str, Any]] = Field(default_factory=list)


class DecodedPayload(BaseModel):
    file: str
    line: int | None = None
    encoding: str
    preview: str
    size: int


class DepNode(BaseModel):
    name: str
    version: str | None = None
    spec: str | None = None
    depth: int = 1
    parent: str | None = None
    flags: list[str] = Field(default_factory=list)
    license: str | None = None


class ScanResult(BaseModel):
    id: str
    kind: Literal["package"] = "package"
    created_at: datetime
    duration_s: float = 0.0
    ecosystem: Ecosystem
    name: str
    version: str
    score: int = 0
    verdict: Literal["clean", "low", "suspicious", "malicious"] = "clean"
    headline: str = ""
    story: list[str] = Field(default_factory=list)
    recommendation: str = ""
    meta: PackageMeta | None = None
    artifacts: list[Artifact] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    name_analysis: NameAnalysis = Field(default_factory=NameAnalysis)
    provenance: ProvenanceResult = Field(default_factory=ProvenanceResult)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    dynamic: DynamicReport = Field(default_factory=DynamicReport)
    decoded_payloads: list[DecodedPayload] = Field(default_factory=list)
    dependencies: list[DepNode] = Field(default_factory=list)
    files: list[dict[str, Any]] = Field(default_factory=list)  # [{path,size,flagged,context}]
    stage_scores: dict[str, int] = Field(default_factory=dict)
    timings: dict[str, float] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
