import datetime
import logging
import random
import socket
import threading
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Union

import paramiko

from teuthology import misc, provision
from teuthology.config import config

log = logging.getLogger(__name__)

_PROVISIONER_SECTIONS = ("openshift", "maas", "fog", "pelagos")


@dataclass
class RunnerNode:
    """Represents a node managed by the standalone runner."""

    name: str
    locked: bool = False
    locked_by: Optional[str] = None
    locked_since: Optional[str] = None
    description: Optional[str] = None
    is_vm: bool = False
    machine_type: str = ""
    mac_address: Optional[str] = None
    ssh_pub_key: str = ""
    up: bool = True
    os_type: str = "ubuntu"
    os_version: str = "22.04"
    arch: str = "x86_64"

    def to_dict(self) -> dict:
        """Convert to dictionary matching lock server response format."""
        data = asdict(self)
        if self.locked and not self.locked_since:
            data["locked_since"] = datetime.datetime.now(
                datetime.timezone.utc
            ).isoformat()
        return data


def get_ssh_pub_key(name: str) -> str:
    """Retrieve the SSH host public key for a node over port 22.

    :param name: Node name
    :returns: SSH public key string, or empty string on failure.
    """
    hostname = misc.canonicalize_hostname(name, user=None)
    timeout = 5.0
    try:
        log.debug(f"Fetching SSH public key for {hostname}")
        with socket.create_connection((hostname, 22), timeout) as sock:
            transport = paramiko.Transport(sock)
            try:
                transport.start_client(timeout=timeout)
                key = transport.get_remote_server_key()
                if key is None:
                    log.info(f"No host key retrieved for {hostname}")
                    return ""
                return f"{key.get_name()} {key.get_base64()}"
            finally:
                transport.close()
    except Exception as exc:
        log.error("Could not fetch SSH public key for %s: %s", hostname, exc)
        return ""


def _parse_node_entry(
    entry: Any,
    machine_type: str,
    name_override: Optional[str] = None,
) -> RunnerNode:
    """Build a RunnerNode from a string or mapping config entry."""
    if isinstance(entry, str):
        if name_override is not None:
            return RunnerNode(
                name=name_override,
                machine_type=machine_type,
                mac_address=entry or None,
            )
        return RunnerNode(name=entry, machine_type=machine_type)

    if isinstance(entry, dict):
        name = name_override or entry.get("name")
        if not name:
            raise ValueError(
                f"Node entry for machine_type '{machine_type}' is missing 'name'"
            )
        return RunnerNode(
            name=name,
            machine_type=entry.get("machine_type", machine_type),
            mac_address=entry.get("mac_address"),
            arch=entry.get("arch", "x86_64"),
            is_vm=bool(entry.get("is_vm", False)),
            os_type=entry.get("os_type", "ubuntu"),
            os_version=entry.get("os_version", "22.04"),
        )

    raise ValueError(
        f"Unsupported node entry {entry!r} for machine_type '{machine_type}'"
    )


def _iter_section_nodes(section_conf: Dict[str, Any]) -> List[RunnerNode]:
    """Extract RunnerNode entries from a config section's ``nodes`` mapping."""
    nodes_map = section_conf.get("nodes") or {}
    if not isinstance(nodes_map, dict):
        return []

    parsed: List[RunnerNode] = []
    for mtype, entries in nodes_map.items():
        if isinstance(entries, list):
            for entry in entries:
                parsed.append(_parse_node_entry(entry, mtype))
        elif isinstance(entries, dict):
            for node_name, attrs in entries.items():
                parsed.append(
                    _parse_node_entry(attrs, mtype, name_override=node_name)
                )
    return parsed


def load_nodes_from_config(machine_type: str = "") -> Dict[str, RunnerNode]:
    """Load configured nodes across ``runner`` and all provisioner sections.

    :param machine_type: Optional machine_type filter.
    :returns: Mapping of node name to :class:`RunnerNode`.
    """
    nodes: Dict[str, RunnerNode] = {}
    sections = ("runner",) + _PROVISIONER_SECTIONS
    for section in sections:
        section_conf = config.get(section) or {}
        if not isinstance(section_conf, dict):
            continue
        for node in _iter_section_nodes(section_conf):
            if machine_type and node.machine_type != machine_type:
                continue
            nodes[node.name] = node
    return nodes


class Provisioner:
    """In-memory node pool backed by the common ``teuthology.provision`` layer."""

    def __init__(self, machine_type: str = "") -> None:
        self.machine_type = machine_type
        self._lock = threading.Lock()
        self.nodes: Dict[str, RunnerNode] = load_nodes_from_config(machine_type)
        log.info(
            "Initialized Provisioner with %d nodes (machine_type=%r).",
            len(self.nodes),
            machine_type,
        )

    def list_nodes(
        self,
        keyed_by_name: bool = False,
        **kwargs,
    ) -> Union[List[dict], Dict[str, dict]]:
        """List nodes, optionally filtered by criteria."""
        with self._lock:
            results = list(self.nodes.values())
            for key, value in kwargs.items():
                if key in ("locked", "is_vm", "up"):
                    flag = bool(int(value)) if isinstance(value, str) else bool(value)
                    results = [n for n in results if getattr(n, key) == flag]
                elif key in ("locked_by", "os_type", "machine_type", "arch"):
                    if value:
                        results = [n for n in results if getattr(n, key) == value]

            result_dicts = [node.to_dict() for node in results]

        if keyed_by_name:
            return {node["name"]: node for node in result_dicts}
        return result_dicts

    def lock_node(self, name: str, owner: str = "", description: str = "") -> bool:
        """Lock a node in memory."""
        with self._lock:
            node = self.nodes.get(name)
            if not node:
                log.error(f"Node '{name}' not found.")
                return False
            if node.locked:
                log.error(f"Node '{name}' is already locked.")
                return False
            node.locked = True
            if owner:
                node.locked_by = owner
            if description:
                node.description = description
            log.info(f"Node '{name}' locked by '{owner}'.")
            return True

    def unlock_node(self, name: str) -> bool:
        """Unlock a node in memory."""
        with self._lock:
            node = self.nodes.get(name)
            if not node:
                log.error(f"Node '{name}' not found.")
                return False
            if not node.locked:
                log.error(f"Node '{name}' is not locked.")
                return False
            node.locked = False
            node.locked_by = None
            node.description = None
            node.locked_since = None
            log.info(f"Node '{name}' unlocked.")
            return True

    def lock_many_nodes(
        self,
        count: int,
        owner: str = "",
        description: str = "",
        **kwargs,
    ) -> List[str]:
        """Lock ``count`` available nodes matching criteria."""
        available_nodes = self.list_nodes(locked=False, **kwargs)
        if len(available_nodes) < count:
            log.error(
                "Not enough available nodes to lock. Requested: %d, Available: %d",
                count,
                len(available_nodes),
            )
            return []

        to_lock = random.sample(available_nodes, count)
        locked_names: List[str] = []
        for entry in to_lock:
            name = entry["name"]
            if self.lock_node(name, owner, description):
                locked_names.append(name)
        return locked_names

    def reimage_node(self, name: str, os_type: str, os_version: str) -> bool:
        """Provision/reimage a node via ``teuthology.provision``."""
        node = self.nodes.get(name)
        if not node:
            log.error(f"Node '{name}' not found.")
            return False
        if not node.locked:
            log.error(f"Node '{name}' is not locked; cannot reimage.")
            return False

        reimage_types = provision.get_reimage_types()
        if node.machine_type not in reimage_types:
            log.warning(
                "Machine type '%s' is not in reimage_types %s; skipping reimage for '%s'.",
                node.machine_type,
                reimage_types,
                name,
            )
            node.ssh_pub_key = get_ssh_pub_key(name)
            return True

        prov = provision.get_provisioner_object(
            node.machine_type,
            name,
            os_type,
            os_version,
        )
        if node.mac_address and hasattr(prov, "mac_address"):
            prov.mac_address = node.mac_address

        try:
            prov.create()
            node.up = True
            node.os_type = os_type
            node.os_version = os_version
            node.ssh_pub_key = get_ssh_pub_key(name)
            return True
        except Exception:
            node.up = False
            log.exception(f"Failed to reimage node '{name}'.")
            raise

    def release_node(self, name: str) -> bool:
        """Release/destroy a provisioned node via ``teuthology.provision``."""
        node = self.nodes.get(name)
        if not node:
            log.error(f"Node '{name}' not found.")
            return False

        if node.machine_type not in provision.get_reimage_types():
            return True

        prov = provision.get_provisioner_object(node.machine_type, name)
        if hasattr(prov, "release"):
            prov.release()
        return True

    def get_node_public_key(self, name: str) -> str:
        """Get the cached SSH host public key for a node."""
        node = self.nodes.get(name)
        if not node:
            log.error(f"Node '{name}' not found.")
            return ""
        return node.ssh_pub_key

    def get_canonicalize_hostname(self, name: str) -> str:
        """Get the canonical hostname for a node."""
        return misc.canonicalize_hostname(name, user=None)
