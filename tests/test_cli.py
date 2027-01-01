import json
import os
import subprocess
import sys

import pytest

from sshlens.cli import main

CONFIG = """
Host bastion
    HostName bastion.example.com
    User ops

Host prod-web
    HostName 203.0.113.10
    User deploy
    Port 2222
    ProxyJump bastion
    LocalForward 8080 db.internal:5432
    ForwardAgent yes

Host *
    ServerAliveInterval 60
"""


@pytest.fixture()
def config_file(tmp_path):
    path = tmp_path / "config"
    path.write_text(CONFIG)
    return str(path)


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_explain_bare_host(config_file, capsys):
    code, out, _ = run(capsys, "-F", config_file, "prod-web",
                       "--no-file-check")
    assert code == 0
    assert "prod-web  →  deploy@203.0.113.10:2222" in out
    assert "via: bastion (ops@bastion.example.com:22)" in out
    assert "8080 -> db.internal:5432" in out
    assert "ForwardAgent" in out


def test_explain_unknown_host_uses_defaults(config_file, capsys):
    code, out, _ = run(capsys, "-F", config_file, "newbox",
                       "--no-file-check", "--local-user", "alice")
    assert code == 0
    assert "newbox  →  alice@newbox:22" in out
    assert "matched: Host *" in out  # only the wildcard block applies


def test_list(config_file, capsys):
    code, out, _ = run(capsys, "-F", config_file, "list",
                       "--no-file-check")
    assert code == 0
    assert "bastion" in out and "ops@bastion.example.com:22" in out
    assert "prod-web" in out and "via bastion" in out


def test_brief(config_file, capsys):
    code, out, _ = run(capsys, "-F", config_file, "prod-web", "--brief",
                       "--no-file-check")
    assert code == 0
    assert out.strip().startswith("prod-web → deploy@203.0.113.10:2222")
    assert "1 forward" in out and "1 warning" in out


def test_json(config_file, capsys):
    code, out, _ = run(capsys, "-F", config_file, "prod-web", "--json",
                       "--no-file-check")
    assert code == 0
    data = json.loads(out)
    assert data["target"] == "deploy@203.0.113.10:2222"
    assert data["options"]["Port"]["value"] == "2222"
    assert data["jump_chain"][0]["hostname"] == "bastion.example.com"
    assert data["forwards"][0]["target"] == "db.internal:5432"
    assert any("ForwardAgent" in f["message"] for f in data["findings"])


def test_check_gate_exit_codes(config_file, capsys):
    code, out, _ = run(capsys, "-F", config_file, "check", "--no-file-check")
    assert code == 1  # ForwardAgent warning
    assert "ForwardAgent" in out
    code, _, _ = run(capsys, "-F", config_file, "prod-web", "--check",
                     "--no-file-check")
    assert code == 1
    code, _, _ = run(capsys, "-F", config_file, "bastion", "--check",
                     "--no-file-check")
    assert code == 0


def test_check_clean_config(tmp_path, capsys):
    path = tmp_path / "config"
    path.write_text("Host web\n    HostName web.example.com\n")
    code, out, _ = run(capsys, "-F", str(path), "check", "--no-file-check")
    assert code == 0
    assert "clean" in out


def test_missing_file_exit_2(capsys):
    code, _, err = run(capsys, "-F", "/nonexistent/config", "web")
    assert code == 2
    assert "cannot read" in err


def test_user_flag_affects_match(tmp_path, capsys):
    path = tmp_path / "config"
    path.write_text("Host web\n    HostName web.example.com\n"
                    "Match user deploy\n    Port 2222\n")
    code, out, _ = run(capsys, "-F", str(path), "web", "--brief",
                       "--user", "deploy", "--no-file-check")
    assert code == 0
    assert ":2222" in out


def test_subprocess_entrypoint(config_file):
    env = dict(os.environ)
    src = os.path.join(os.path.dirname(__file__), "..", "src")
    env["PYTHONPATH"] = os.path.abspath(src)
    proc = subprocess.run(
        [sys.executable, "-m", "sshlens", "-F", config_file, "list",
         "--no-file-check"],
        capture_output=True, text=True, env=env, timeout=30)
    assert proc.returncode == 0
    assert "prod-web" in proc.stdout
