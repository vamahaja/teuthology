import copy
import datetime
import logging
import os
import sys
from typing import Any, Dict, List, Optional

import yaml

from teuthology import parallel, run, suite
from teuthology.config import config
from teuthology.misc import get_user
from .provisioner import Provisioner

log = logging.getLogger(__name__)


def create_config_file(data: Dict[str, Any], name: str, archive_dir: str) -> str:
    """Write a YAML config dictionary to ``<archive_dir>/<name>``.

    :param data: YAML config data.
    :param name: Target filename.
    :param archive_dir: Directory where the file will be created.
    :returns: Path to the written config file.
    """
    config_path = os.path.join(archive_dir, name)
    with open(config_path, "w") as handle:
        yaml.safe_dump(data, handle, default_flow_style=False)
    return config_path


def create_archive_path(name: str, archive_dir: str, job_id: int) -> str:
    """Create and return ``<archive_dir>/teuthology-<timestamp>-<name>/<job_id>``."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H:%M:%S")
    suite_dir = f"teuthology-{timestamp}-{name}"
    archive_path = os.path.join(archive_dir, suite_dir, str(job_id))
    os.makedirs(archive_path, exist_ok=True)
    return archive_path


def _normalize_suite_args(args: Dict[str, Any], owner: str) -> Dict[str, Any]:
    """Ensure all keys expected by ``teuthology.suite.process_args`` exist."""
    suite_args = copy.deepcopy(args)
    suite_args.pop("--archive", None)
    suite_args.pop("--no-cleanup", None)
    suite_args.setdefault("--seed", -1)
    suite_args.setdefault("--limit", 0)
    suite_args.setdefault("--newest", 0)
    suite_args.setdefault("--priority", 1000)
    suite_args.setdefault("--num", 1)
    suite_args.setdefault("--job-threshold", config.job_threshold or 0)
    suite_args.setdefault("--force-priority", True)
    suite_args.setdefault("--throttle", 0)
    suite_args.setdefault("--wait", False)
    suite_args.setdefault("--owner", owner)
    suite_args.setdefault("--rerun", None)
    suite_args.setdefault("--rerun-statuses", None)
    suite_args.setdefault("--email", None)
    suite_args.setdefault("--archive-upload", None)
    suite_args.setdefault("--archive-upload-url", None)
    suite_args.setdefault("--timeout", None)
    suite_args.setdefault("--timestamp", None)
    suite_args.setdefault("--expire", None)
    suite_args.setdefault("--sleep-before-teardown", 0)
    suite_args.setdefault("--queue-backend", None)
    return suite_args


def _build_run_args(
    args: Dict[str, Any],
    job_config: Dict[str, Any],
    config_path: str,
    archive_path: str,
    owner: str,
) -> Dict[str, Any]:
    """Build the argument dictionary expected by ``teuthology.run.main``."""
    return {
        "verbose": bool(args.get("--verbose")),
        "archive": archive_path,
        "owner": job_config.get("owner") or owner,
        "config": [config_path],
        "name": job_config.get("name", ""),
        "description": job_config.get("description", ""),
        "machine_type": job_config.get("machine_type") or args.get("--machine-type"),
        "block": False,
        "lock": False,
        "suite_path": None,
        "os_type": job_config.get("os_type") or args.get("--distro"),
        "os_version": job_config.get("os_version") or args.get("--distro-version"),
        "interactive_on_error": False,
    }


def _provision_job_nodes(
    prov: Provisioner,
    job_config: Dict[str, Any],
    owner: str,
) -> List[str]:
    """Lock and reimage nodes required by ``job_config``."""
    roles = job_config.get("roles") or []
    machine_type = job_config.get("machine_type", "")
    if not roles:
        return []

    nodes = prov.lock_many_nodes(
        len(roles),
        owner=owner,
        description=job_config.get("description", ""),
        machine_type=machine_type,
    )
    if not nodes:
        raise RuntimeError(
            f"No available nodes to schedule job '{job_config.get('name')}' "
            f"(requested {len(roles)} of machine_type '{machine_type}')"
        )

    os_type = job_config.get("os_type", "ubuntu")
    os_version = job_config.get("os_version", "22.04")
    try:
        with parallel.parallel() as pool:
            for node in nodes:
                log.info("Reimaging node: %s (%s %s)", node, os_type, os_version)
                pool.spawn(prov.reimage_node, node, os_type, os_version)
            for status in pool:
                if not status:
                    raise RuntimeError(
                        f"Failed to reimage nodes for job '{job_config.get('name')}'"
                    )
    except Exception:
        _cleanup_job_nodes(prov, nodes, release=True)
        raise

    targets = {}
    for node in nodes:
        hostname = prov.get_canonicalize_hostname(node)
        targets[hostname] = prov.get_node_public_key(node)
    job_config["targets"] = targets
    return nodes


def _cleanup_job_nodes(
    prov: Provisioner,
    nodes: List[str],
    release: bool = True,
) -> None:
    """Release and unlock nodes after job completion or failure."""
    for node in nodes:
        if release:
            try:
                prov.release_node(node)
            except Exception:
                log.exception("Failed to release node '%s'", node)
        try:
            prov.unlock_node(node)
        except Exception:
            log.exception("Failed to unlock node '%s'", node)


def main(args: Dict[str, Any]) -> None:
    """Run a teuthology suite end-to-end using the common provisioner."""
    owner = f"scheduled_{get_user()}"
    archive_dir = args.get("--archive") or "/tmp"
    dry_run = bool(args.get("--dry-run"))
    cleanup = not bool(args.get("--no-cleanup"))

    prov = Provisioner()
    suite_args = _normalize_suite_args(args, owner=owner)

    if not suite_args.get("--arch") and not config.lock_server:
        machine_type = suite_args.get("--machine-type") or config.default_machine_type
        matching = prov.list_nodes(machine_type=machine_type)
        if matching:
            suite_args["--arch"] = matching[0].get("arch")

    collected_jobs: List[Dict[str, Any]] = []

    def collect_job(
        job_config: Dict[str, Any],
        num: int = 1,
        report_status: bool = True,
    ) -> None:
        if job_config.get("first_in_suite") or job_config.get("last_in_suite"):
            return
        for _ in range(int(num)):
            collected_jobs.append(copy.deepcopy(job_config))

    suite.main(suite_args, queue_backend=collect_job)

    if dry_run:
        log.info("Dry-run complete; %d job(s) generated.", len(collected_jobs))
        return

    failures: List[str] = []
    for idx, job_config in enumerate(collected_jobs, start=1):
        job_config["job_id"] = str(idx)
        job_config["check-locks"] = False
        archive_path = create_archive_path(job_config["name"], archive_dir, idx)
        job_config["archive_path"] = archive_path
        create_config_file(job_config, "config.yaml", archive_path)

        nodes: List[str] = []
        try:
            nodes = _provision_job_nodes(prov, job_config, owner=owner)
            orig_config_path = create_config_file(
                job_config, "orig.config.yaml", archive_path
            )
            run_args = _build_run_args(
                args, job_config, orig_config_path, archive_path, owner
            )
            log.info(
                "Running teuthology.run.main for job %s (archive: %s)",
                idx,
                archive_path,
            )
            try:
                run.main(run_args)
            except SystemExit as exc:
                if exc.code not in (0, None):
                    failures.append(f"job {idx} ({job_config.get('name')})")
        except Exception:
            log.exception("Job %s failed", idx)
            failures.append(f"job {idx} ({job_config.get('name')})")
        finally:
            if nodes:
                _cleanup_job_nodes(prov, nodes, release=cleanup)

    if failures:
        log.error("Failed jobs: %s", ", ".join(failures))
        sys.exit(1)
