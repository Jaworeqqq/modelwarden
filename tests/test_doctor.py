import builtins
import json
import platform

import pytest

from modelwarden import __version__, cli
from modelwarden.core.registry import Registry


def test_doctor_console(monkeypatch, capsys):
    monkeypatch.setattr(cli.importlib.util, "find_spec", lambda name: None)
    assert cli.main(["doctor"]) == 0
    text = capsys.readouterr().out
    assert platform.python_version() in text
    assert f"modelwarden {__version__}" in text
    assert "scanners" in text and "rules" in text
    assert "RAG (optional, onnxruntime): unavailable" in text
    assert "Status: OK" in text


@pytest.mark.parametrize("available", [False, True])
def test_doctor_json(monkeypatch, capsys, available):
    registry = Registry.default()
    original_import = builtins.__import__

    def checked_import(name, *args, **kwargs):
        if name.partition(".")[0] in {"onnxruntime", "numpy"}:
            pytest.fail(f"Unexpected import: {name}")
        return original_import(name, *args, **kwargs)

    def find_spec(name):
        assert name == "onnxruntime"
        return object() if available else None

    with monkeypatch.context() as patch:
        patch.setattr(builtins, "__import__", checked_import)
        patch.setattr(cli.importlib.util, "find_spec", find_spec)
        assert cli.main(["doctor", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["python"]["version"] == platform.python_version()
    assert report["package"]["version"] == __version__
    assert report["registry"]["scanners"] == len(registry.scanners)
    assert report["registry"]["rules"] == len(registry.rules)
    assert report["rag"]["available"] is available


def test_doctor_registry_error(monkeypatch, capsys):
    def broken_registry():
        raise ValueError("format conflict")

    monkeypatch.setattr(Registry, "default", staticmethod(broken_registry))
    assert cli.main(["doctor", "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert "format conflict" in report["registry"]["error"]
