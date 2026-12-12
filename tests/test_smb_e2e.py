"""Real SMB2 round trip against impacket's SMB server (NTLM password + NT hash auth)."""
import json
import os
import socket
import subprocess
import sys
import time

import pytest

impacket = pytest.importorskip("impacket")

from sharesift.cli import main


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture()
def smb_server(corpus_dir):
    port = _free_port()
    helper = os.path.join(os.path.dirname(__file__), "smbserver_helper.py")
    proc = subprocess.Popen([sys.executable, helper, corpus_dir, str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2.5)  # no readiness probe: a connect-and-close wedges impacket's accept loop
    yield port
    proc.kill()
    proc.wait()


def test_password_auth_and_scan(smb_server, tmp_path):
    out = tmp_path / "o"
    rc = main(["-t", "127.0.0.1", "--port", str(smb_server), "-u", "jdoe", "-d", "CORP", "-p", "Summer2024!", "-o", str(out), "-q"])
    assert rc == 0
    rep = json.loads((out / "report.json").read_text())
    assert any(f["rule_id"] == "ad.gpp-cpassword" and f["share"] == "CORP" and f["host"] == "127.0.0.1" for f in rep["findings"])
    assert any(s["share"] == "CORP" and s["readable"] for s in rep["shares"])


def test_nt_hash_auth(smb_server, tmp_path):
    from impacket.ntlm import compute_nthash

    out = tmp_path / "o"
    rc = main(["-t", "127.0.0.1", "--port", str(smb_server), "-u", "jdoe", "-d", "CORP", "-H", compute_nthash("Summer2024!").hex(), "-o", str(out), "-q", "--mode", "quick"])
    assert rc == 0
    assert json.loads((out / "report.json").read_text())["findings"]


def test_wrong_password_stops_after_one_attempt(smb_server, tmp_path):
    out = tmp_path / "o"
    rc = main(["-t", "127.0.0.1", "--port", str(smb_server), "-u", "jdoe", "-d", "CORP", "-p", "nope", "-o", str(out), "-q"])
    assert rc == 2
    assert json.loads((out / "report.json").read_text())["findings"] == []
