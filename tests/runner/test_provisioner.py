from unittest.mock import MagicMock, patch

import pytest

from teuthology.config import config
from teuthology.runner.provisioner import Provisioner, load_nodes_from_config


@pytest.fixture(autouse=True)
def _restore_config():
    orig_openshift = config.get("openshift")
    orig_maas = config.get("maas")
    orig_fog = config.get("fog")
    orig_runner = config.get("runner")
    yield
    for key, val in (
        ("openshift", orig_openshift),
        ("maas", orig_maas),
        ("fog", orig_fog),
        ("runner", orig_runner),
    ):
        if val is None:
            config._conf.pop(key, None)
        else:
            config._conf[key] = val


def test_load_nodes_across_multiple_provisioners():
    config._conf["openshift"] = {
        "nodes": {
            "ocpvirt": {
                "ocpvirt001": {"mac_address": "52:54:00:14:c2:01", "arch": "x86_64"},
                "ocpvirt002": "52:54:00:14:c2:02",
            }
        }
    }
    config._conf["maas"] = {
        "nodes": {
            "smithi": ["smithi001", "smithi002"],
        }
    }

    all_nodes = load_nodes_from_config()
    assert set(all_nodes.keys()) == {
        "ocpvirt001",
        "ocpvirt002",
        "smithi001",
        "smithi002",
    }
    assert all_nodes["ocpvirt001"].mac_address == "52:54:00:14:c2:01"
    assert all_nodes["ocpvirt002"].mac_address == "52:54:00:14:c2:02"
    assert all_nodes["smithi001"].machine_type == "smithi"

    ocp_only = load_nodes_from_config("ocpvirt")
    assert set(ocp_only.keys()) == {"ocpvirt001", "ocpvirt002"}


def test_lock_and_unlock_many_nodes():
    config._conf["openshift"] = {
        "nodes": {"ocpvirt": ["ocp01", "ocp02", "ocp03"]}
    }
    prov = Provisioner("ocpvirt")
    locked = prov.lock_many_nodes(2, owner="alice", machine_type="ocpvirt")
    assert len(locked) == 2
    assert len(prov.list_nodes(locked=True)) == 2
    assert len(prov.list_nodes(locked=False)) == 1

    # Not enough nodes left for another 2
    assert prov.lock_many_nodes(2, owner="bob", machine_type="ocpvirt") == []

    for name in locked:
        assert prov.unlock_node(name) is True
    assert len(prov.list_nodes(locked=False)) == 3


def test_reimage_and_release_uses_common_provisioner():
    config._conf["openshift"] = {
        "nodes": {
            "ocpvirt": {
                "ocpvirt001": {"mac_address": "52:54:00:14:c2:01"},
            }
        }
    }
    prov = Provisioner("ocpvirt")
    assert prov.lock_node("ocpvirt001", owner="alice") is True

    mock_ocp = MagicMock()
    with (
        patch(
            "teuthology.runner.provisioner.provision.get_reimage_types",
            return_value=["ocpvirt", "smithi"],
        ),
        patch(
            "teuthology.runner.provisioner.provision.get_provisioner_object",
            return_value=mock_ocp,
        ) as m_get_prov,
        patch(
            "teuthology.runner.provisioner.get_ssh_pub_key",
            return_value="ssh-ed25519 AAAA",
        ),
    ):
        assert prov.reimage_node("ocpvirt001", "ubuntu", "24.04") is True
        m_get_prov.assert_called_once_with(
            "ocpvirt", "ocpvirt001", "ubuntu", "24.04"
        )
        assert mock_ocp.mac_address == "52:54:00:14:c2:01"
        mock_ocp.create.assert_called_once_with()
        assert prov.get_node_public_key("ocpvirt001") == "ssh-ed25519 AAAA"

        assert prov.release_node("ocpvirt001") is True
        mock_ocp.release.assert_called_once_with()
