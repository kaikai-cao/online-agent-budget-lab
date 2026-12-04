"""部署方管理的可信 Allocation Authority 配置。

信任边界：
- 配置由部署方通过 Coordinator 的 --config 文件管理，不是调用方提交的数据。
- 本模块只做结构校验与规范化快照计算，不声称配置具有独立数字签名，
  也不实现远程 Resource Owner 注册协议。
- Gateway envelope 签名只证明请求来源，不能替代本配置中的资源授权关系。
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Mapping

from .canonical import sha256_hex

AUTHORITY_VERSION = 1


def _nonempty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


@dataclass(frozen=True)
class ResourceRootConfig:
    resource_root_id: str
    resource_owner_id: str


@dataclass(frozen=True)
class AllocationScopeConfig:
    scope_id: str
    resource_root_id: str
    capacity: int


@dataclass(frozen=True)
class TrustedAllocationAuthority:
    resource_owners: tuple[str, ...]
    resource_roots: tuple[ResourceRootConfig, ...]
    scopes: tuple[AllocationScopeConfig, ...]
    config_snapshot_id: str

    def root(self, resource_root_id: str) -> ResourceRootConfig | None:
        for row in self.resource_roots:
            if row.resource_root_id == resource_root_id:
                return row
        return None

    def scope(self, scope_id: str) -> AllocationScopeConfig | None:
        for row in self.scopes:
            if row.scope_id == scope_id:
                return row
        return None


def _compute_snapshot(
    owners: tuple[str, ...],
    roots: tuple[ResourceRootConfig, ...],
    scopes: tuple[AllocationScopeConfig, ...],
) -> str:
    payload = {
        "version": AUTHORITY_VERSION,
        "resource_owners": sorted(owners),
        "resource_roots": sorted(
            ({"resource_root_id": r.resource_root_id, "resource_owner_id": r.resource_owner_id} for r in roots),
            key=lambda row: row["resource_root_id"],
        ),
        "scopes": sorted(
            ({"scope_id": s.scope_id, "resource_root_id": s.resource_root_id, "capacity": s.capacity} for s in scopes),
            key=lambda row: row["scope_id"],
        ),
    }
    return "sha256:" + sha256_hex(payload)


def authority_from_mapping(mapping: Mapping[str, Any]) -> TrustedAllocationAuthority:
    """严格校验部署方配置并生成不可歧义快照；任何歧义都 fail closed。"""
    if not isinstance(mapping, Mapping):
        raise ValueError("allocation authority config must be a mapping")

    version = mapping.get("version", AUTHORITY_VERSION)
    if version != AUTHORITY_VERSION:
        raise ValueError(f"unsupported allocation authority config version: {version!r}")

    raw_owners = mapping.get("resource_owners")
    if not isinstance(raw_owners, list) or not raw_owners:
        raise ValueError("resource_owners must be a non-empty list")
    owners = tuple(_nonempty_str(v, "resource_owners[]") for v in raw_owners)
    if len(set(owners)) != len(owners):
        raise ValueError("duplicate resource_owner_id in allocation authority config")

    raw_roots = mapping.get("resource_roots")
    if not isinstance(raw_roots, list) or not raw_roots:
        raise ValueError("resource_roots must be a non-empty list")
    roots = []
    seen_roots: set[str] = set()
    for row in raw_roots:
        if not isinstance(row, Mapping):
            raise ValueError("resource_roots[] must be a mapping")
        root_id = _nonempty_str(row.get("resource_root_id"), "resource_root_id")
        owner_id = _nonempty_str(row.get("resource_owner_id"), "resource_owner_id")
        if root_id in seen_roots:
            raise ValueError(f"duplicate resource_root_id: {root_id}")
        if owner_id not in owners:
            raise ValueError(f"resource_root {root_id} references unregistered owner {owner_id}")
        seen_roots.add(root_id)
        roots.append(ResourceRootConfig(root_id, owner_id))

    raw_scopes = mapping.get("scopes")
    if not isinstance(raw_scopes, list) or not raw_scopes:
        raise ValueError("scopes must be a non-empty list")
    scopes = []
    seen_scopes: set[str] = set()
    for row in raw_scopes:
        if not isinstance(row, Mapping):
            raise ValueError("scopes[] must be a mapping")
        scope_id = _nonempty_str(row.get("scope_id"), "scope_id")
        root_id = _nonempty_str(row.get("resource_root_id"), "resource_root_id")
        capacity = _positive_int(row.get("capacity"), f"capacity of scope {scope_id}")
        if scope_id in seen_scopes:
            raise ValueError(f"duplicate scope_id: {scope_id}")
        if root_id not in seen_roots:
            raise ValueError(f"scope {scope_id} references unregistered resource_root {root_id}")
        seen_scopes.add(scope_id)
        scopes.append(AllocationScopeConfig(scope_id, root_id, capacity))

    snapshot = _compute_snapshot(owners, tuple(roots), tuple(scopes))
    declared = mapping.get("config_snapshot_id")
    if declared is not None and declared != snapshot:
        raise ValueError("declared config_snapshot_id does not match authority content")

    return TrustedAllocationAuthority(
        resource_owners=owners,
        resource_roots=tuple(roots),
        scopes=tuple(scopes),
        config_snapshot_id=snapshot,
    )


def load_allocation_authority(path: str | Path) -> TrustedAllocationAuthority:
    """从部署方管理的 JSON 文件加载；文件缺失或损坏均 fail closed。"""
    config_path = Path(path)
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    return authority_from_mapping(raw)
