"""Persona bundle schema (P2).

Implements the persona bundle described in
``docs/design/persona_redesign_research_and_plan.md`` §3.3, plus the
``flavour`` concept from ``docs/design/decision_log_v1.md`` D4.

Design split (plan §3.2 "LLM writes content, code writes structure"):
    - ``PersonaBundle``   -- one validated deployment persona (the thing P3 will
                             generate and P4 will load read-only).
    - ``TypeCatalog``     -- per server-type structure (distro, kernel, packages,
                             services → ports → processes → configs, folder hints).
                             Structure ONLY; never content.
    - ``FlavourCatalog``  -- content theming only (names, honeytoken kinds). A
                             flavour must NOT carry services/ports/packages, so the
                             model forbids unknown keys (decision_log_v1 D4).

This module validates *shape* (pydantic). Cross-artifact coherence
(referential integrity, time ordering, secret safety, …) lives in
``persona/validator.py`` so that ``schema`` failures and ``coherence`` failures
stay cleanly separable.

Nothing here imports from ``honeypot`` — the bundle is standalone (CLAUDE.md:
"FakeFS must be importable and usable independently").
"""
from __future__ import annotations

import hashlib
import json
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

PERSONA_VERSION = 1

_CATALOG_DIR = Path(__file__).resolve().parent / "catalog"
_TYPES_DIR = _CATALOG_DIR / "types"
_FLAVOURS_DIR = _CATALOG_DIR / "flavours"


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class ServerType(str, Enum):
    """The four server types approved in decision_log_v1 D4."""
    WEB_SERVER = "web_server"
    DB_SERVER = "db_server"
    DEV_WORKSTATION = "dev_workstation"
    FILE_SERVER = "file_server"


class Flavour(str, Enum):
    """Content flavour (decision_log_v1 D4). ``finance`` is a theme, not a type."""
    NONE = "none"
    FINANCE = "finance"


# Decision_log_v1 D4: "Finance is a flavour ... It can be applied to web and DB
# servers; applying it to file/backup is optional". For P2 we allow finance only
# on web_server and db_server ("for now", per the P2 brief).
FINANCE_ALLOWED_TYPES = {ServerType.WEB_SERVER, ServerType.DB_SERVER}


class FileKind(str, Enum):
    FILE = "file"
    DIR = "dir"


# ---------------------------------------------------------------------------
# Bundle sub-models (plan §3.3)
# ---------------------------------------------------------------------------

class Identity(BaseModel):
    """Immutable machine identity (plan §3.3 "IMMUTABLE", LLM-SSHH's M).

    Frozen so that nothing can mutate it after the bundle is built — the whole
    point of the redesign is a frozen identity.
    """
    model_config = ConfigDict(frozen=True, extra="forbid")

    hostname: str
    fqdn: str
    distro: str
    distro_version: str
    kernel: str
    arch: str
    cpu_model: str
    cores: int = Field(ge=1)
    mem_mb: int = Field(ge=1)
    disk_gb: int = Field(ge=1)
    timezone: str


class TimeModel(BaseModel):
    """Freeze identity, not the clock (plan §3.6). Epochs are UTC seconds."""
    model_config = ConfigDict(extra="forbid")

    install_epoch: int = Field(ge=0)
    last_boot_epoch: int = Field(ge=0)
    clock_skew_s: int = 0


class User(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    uid: int = Field(ge=0)
    gid: int = Field(ge=0)
    home: str
    shell: str
    groups: List[str] = Field(default_factory=list)
    sudo: bool = False
    created_epoch: int = Field(ge=0)


class Interface(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    ip: str
    netmask: Optional[str] = None
    mac: Optional[str] = None


class ListeningPort(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: int = Field(ge=1, le=65535)
    proto: str
    service: str


class Network(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interfaces: List[Interface] = Field(default_factory=list)
    listening: List[ListeningPort] = Field(default_factory=list)
    routes: List[str] = Field(default_factory=list)
    dns: List[str] = Field(default_factory=list)


class Package(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: str


class Service(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    unit: str
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    process_cmdline: str
    user: str
    config_paths: List[str] = Field(default_factory=list)


class Process(BaseModel):
    """Runtime shape (plan §3.3: "pids assigned at runtime")."""
    model_config = ConfigDict(extra="forbid")

    pid_class: str
    user: str
    cmdline: str
    cpu_profile: str = "idle"


class CronEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user: str
    schedule: str
    command: str


class FileNode(BaseModel):
    """A path in the bundle (plan §3.3: path → {mode, owner, mtime, size,
    content}).

    Interpretation (reported): the plan's ``files`` map does not distinguish
    files from directories, but referential integrity ("every user has a home
    *folder*") needs that distinction, so a ``kind`` field is added; it defaults
    to ``file`` so existing-style entries stay valid. The plan's optional
    ``content_ref`` indirection was dropped (P5 step 0): the generator always
    emits inline ``content``, so a ref field was dead weight.
    """
    model_config = ConfigDict(extra="forbid")

    kind: FileKind = FileKind.FILE
    mode: str
    owner: str
    mtime: int = Field(ge=0)
    size: Optional[int] = None
    content: Optional[str] = None


class Honeytoken(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    kind: str
    template: str


class Provenance(BaseModel):
    """Where this bundle came from (plan §3.3). Fields the generator fills in P3."""
    model_config = ConfigDict(extra="forbid")

    generator_model: Optional[str] = None
    prompt_hash: Optional[str] = None
    validator_version: str
    repair_rounds: int = 0
    fallback_used: bool = False
    # P3 (G5): the validator errors seen at the end of each repair round, as
    # "rule_class/rule_id @ path" strings. Round 0 is the first-pass result.
    repair_errors: List[List[str]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# The bundle
# ---------------------------------------------------------------------------

class PersonaBundle(BaseModel):
    """One validated deployment persona (plan §3.3)."""
    model_config = ConfigDict(extra="forbid")

    persona_version: int = PERSONA_VERSION
    seed: int
    server_type: ServerType
    flavour: Flavour = Flavour.NONE

    identity: Identity
    time_model: TimeModel
    users: List[User]
    network: Network
    packages: List[Package] = Field(default_factory=list)
    services: List[Service] = Field(default_factory=list)
    processes: List[Process] = Field(default_factory=list)
    cron: List[CronEntry] = Field(default_factory=list)
    files: Dict[str, FileNode] = Field(default_factory=dict)
    honeytokens: List[Honeytoken] = Field(default_factory=list)

    provenance: Provenance
    content_hash: str

    @model_validator(mode="after")
    def _flavour_type_compatibility(self) -> "PersonaBundle":
        # decision_log_v1 D4 + P2 brief: finance only on web_server/db_server.
        if self.flavour == Flavour.FINANCE and self.server_type not in FINANCE_ALLOWED_TYPES:
            allowed = ", ".join(sorted(t.value for t in FINANCE_ALLOWED_TYPES))
            raise ValueError(
                f"flavour 'finance' is only allowed on server types [{allowed}], "
                f"not '{self.server_type.value}'"
            )
        return self


# ---------------------------------------------------------------------------
# Catalog models (plan §3.2: catalog carries STRUCTURE only)
# ---------------------------------------------------------------------------

class ServiceTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    unit: str
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    process_cmdline: str
    user: str
    config_paths: List[str] = Field(default_factory=list)


class TypeCatalog(BaseModel):
    """Per server-type structure. Distro/kernel/packages/services are fixed by
    the type and never by a flavour (plan §3.2, decision_log_v1 D4)."""
    model_config = ConfigDict(extra="forbid")

    server_type: ServerType
    distro: str
    distro_version: str
    kernel: str
    arch: str
    packages: List[Package] = Field(default_factory=list)
    services: List[ServiceTemplate] = Field(default_factory=list)
    folder_layout: List[str] = Field(default_factory=list)


class FlavourCatalog(BaseModel):
    """Content theming ONLY.

    ``extra="forbid"`` is the enforcement for decision_log_v1 D4: "A flavour only
    fills in content. It never changes structure: services, ports and packages
    always come from the type." Any structural key (services/ports/packages/…)
    is an unknown field and is rejected at load time.
    """
    model_config = ConfigDict(extra="forbid")

    name: str
    applies_to: List[ServerType] = Field(default_factory=list)
    content_themes: List[str] = Field(default_factory=list)
    db_names: List[str] = Field(default_factory=list)
    folder_names: List[str] = Field(default_factory=list)
    honeytoken_kinds: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Content hash helper (plan §3.3 content_hash)
# ---------------------------------------------------------------------------

def compute_content_hash(bundle: PersonaBundle) -> str:
    """Deterministic sha256 over everything except the hash field itself.

    Not enforced by the validator (the plan lists no hash rule class); provided
    so P3 can fill ``content_hash`` and freeze (plan §3.4 G6).
    """
    data = bundle.model_dump(mode="json", exclude={"content_hash"})
    blob = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# Catalog loaders (needed by the validator/tests; no generation here)
# ---------------------------------------------------------------------------

def load_type_catalog(server_type: str | ServerType) -> TypeCatalog:
    """Load and validate ``persona/catalog/types/<server_type>.yaml``."""
    import yaml  # local import keeps PyYAML optional for pure-schema users

    name = server_type.value if isinstance(server_type, ServerType) else server_type
    path = _TYPES_DIR / f"{name}.yaml"
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return TypeCatalog.model_validate(raw)


def load_flavour_catalog(name: str) -> FlavourCatalog:
    """Load and validate ``persona/catalog/flavours/<name>.yaml``."""
    import yaml

    path = _FLAVOURS_DIR / f"{name}.yaml"
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return FlavourCatalog.model_validate(raw)
