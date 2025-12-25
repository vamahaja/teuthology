from unittest.mock import MagicMock, patch

import docopt
import pytest

import scripts.runner as runner_cli
from teuthology import runner, schedule
from teuthology.config import config


def test_schedule_queue_job_callable_backend():
    collected = []

    def collector(job_config, num=1, report_status=True):
        collected.append((job_config, num, report_status))

    cfg = {"name": "test-job"}
    schedule.queue_job(cfg, collector, num=2, report_status=False)
    assert collected == [(cfg, 2, False)]


def test_runner_cli_parses_standard_args():
    args = docopt.docopt(
        runner_cli.doc,
        argv=["--suite", "rados/smoke", "-m", "ocpvirt", "--dry-run", "--no-cleanup"],
    )
    assert args["--suite"] == "rados/smoke"
    assert args["--machine-type"] == "ocpvirt"
    assert args["--dry-run"] is True
    assert args["--no-cleanup"] is True


def test_runner_main_end_to_end_without_mocks_on_framework(tmp_path):
    orig_openshift = config.get("openshift")
    orig_lock_server = config.get("lock_server")
    config._conf["openshift"] = {
        "nodes": {
            "ocpvirt": {
                "ocpvirt001.example.com": {"mac_address": "52:54:00:14:c2:01"}
            }
        }
    }
    config._conf["lock_server"] = None

    try:
        fake_job = {
            "name": "suite-run",
            "machine_type": "ocpvirt",
            "roles": [["mon.a", "osd.0"]],
            "os_type": "ubuntu",
            "os_version": "24.04",
            "description": "test-desc",
        }
        mock_ocp = MagicMock()

        def fake_suite_main(suite_args, queue_backend=None):
            assert callable(queue_backend)
            # First/last jobs should be ignored by runner collector
            queue_backend({"name": "suite-run", "first_in_suite": True})
            queue_backend(fake_job)
            queue_backend({"name": "suite-run", "last_in_suite": True})

        seen_run_args = []

        def fake_run_main(run_args):
            seen_run_args.append(run_args)

        with (
            patch("teuthology.runner.suite.main", side_effect=fake_suite_main),
            patch("teuthology.runner.run.main", side_effect=fake_run_main),
            patch(
                "teuthology.runner.provisioner.provision.get_reimage_types",
                return_value=["ocpvirt"],
            ),
            patch(
                "teuthology.runner.provisioner.provision.get_provisioner_object",
                return_value=mock_ocp,
            ),
            patch(
                "teuthology.runner.provisioner.get_ssh_pub_key",
                return_value="ssh-ed25519 AAAA",
            ),
        ):
            args = docopt.docopt(
                runner_cli.doc,
                argv=[
                    "--suite",
                    "rados/smoke",
                    "-m",
                    "ocpvirt",
                    "-a",
                    str(tmp_path),
                ],
            )
            runner.main(args)

        assert len(seen_run_args) == 1
        run_args = seen_run_args[0]
        assert run_args["machine_type"] == "ocpvirt"
        assert run_args["lock"] is False
        assert run_args["block"] is False
        assert run_args["config"][0].endswith("orig.config.yaml")
        mock_ocp.create.assert_called_once_with()
        mock_ocp.release.assert_called_once_with()
    finally:
        if orig_openshift is None:
            config._conf.pop("openshift", None)
        else:
            config._conf["openshift"] = orig_openshift
        config._conf["lock_server"] = orig_lock_server


def test_runner_main_continues_on_job_failure_and_exits_nonzero(tmp_path):
    orig_openshift = config.get("openshift")
    config._conf["openshift"] = {
        "nodes": {"ocpvirt": ["ocpvirt001.example.com"]}
    }
    try:
        mock_ocp = MagicMock()

        def fake_suite_main(suite_args, queue_backend=None):
            for i in range(2):
                queue_backend(
                    {
                        "name": f"job-{i}",
                        "machine_type": "ocpvirt",
                        "roles": [["mon.a"]],
                    }
                )

        calls = []

        def fake_run_main(run_args):
            calls.append(run_args["name"])
            if len(calls) == 1:
                raise SystemExit(1)

        with (
            patch("teuthology.runner.suite.main", side_effect=fake_suite_main),
            patch("teuthology.runner.run.main", side_effect=fake_run_main),
            patch(
                "teuthology.runner.provisioner.provision.get_reimage_types",
                return_value=["ocpvirt"],
            ),
            patch(
                "teuthology.runner.provisioner.provision.get_provisioner_object",
                return_value=mock_ocp,
            ),
            patch(
                "teuthology.runner.provisioner.get_ssh_pub_key",
                return_value="ssh-ed25519 AAAA",
            ),
        ):
            args = docopt.docopt(
                runner_cli.doc,
                argv=["--suite", "rados/smoke", "-m", "ocpvirt", "-a", str(tmp_path)],
            )
            with pytest.raises(SystemExit) as exc:
                runner.main(args)
            assert exc.value.code == 1
        assert calls == ["job-0", "job-1"]
        assert mock_ocp.release.call_count == 2
    finally:
        if orig_openshift is None:
            config._conf.pop("openshift", None)
        else:
            config._conf["openshift"] = orig_openshift
