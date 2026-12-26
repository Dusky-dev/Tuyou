import json

from tuyou.__main__ import read_import


def load(tmp_path, content):
    path = tmp_path / "file.json"
    path.write_text(json.dumps(content))
    return read_import(str(path))


def test_tinytuya_leaves_out_empty_fields(tmp_path):
    """An empty value would overwrite something the server already knows."""
    devices, _ = load(tmp_path, [{"id": "a", "name": "lamp", "key": "k" * 16, "uuid": ""}])
    assert devices == [{"id": "a", "name": "lamp", "local_key": "k" * 16}]


def test_cloudcutter_config_and_profile(tmp_path):
    devices, _ = load(tmp_path, {"uuid": "u", "auth_key": "a" * 16, "device_id": "d",
                                 "psk": "", "chip_family": "BK7231N"})
    assert devices == [{"id": "d", "uuid": "u", "auth_key": "a" * 16}]
    _, schemas = load(tmp_path, {"key": "prod", "schemas": {"0001": [{"id": 1}]}})
    assert schemas == [{"product_key": "prod", "schema_id": "0001", "schema": [{"id": 1}]}]
