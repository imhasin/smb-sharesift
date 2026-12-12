"""--creds-file: parsing the shared 'smb:' creds-file format, CLI/file precedence,
and that a malformed or hostile file fails closed (never crashes, never silently
authenticates with the wrong thing)."""

import json
import os
import stat

import pytest
import yaml

from sharesift.credsfile import CredsFileError, FileCreds, load_creds_file, merge


def _write(tmp_path, text, name="creds.yml", mode=0o600):
    p = tmp_path / name
    p.write_text(text)
    os.chmod(p, mode)
    return str(p)


def test_valid_file_parses_smb_section(tmp_path):
    p = _write(tmp_path, "smb:\n  username: alice\n  domain: corp.local\n  password: Summer2024!\n")
    fc = load_creds_file(p)
    assert fc.username == "alice"
    assert fc.domain == "corp.local"
    assert fc.password == "Summer2024!"
    assert fc.hash == "" and fc.kerberos is False and fc.aes_key == ""


def test_hash_kerberos_and_aes_key_fields(tmp_path):
    p = _write(tmp_path, "smb:\n  username: svc\n  hash: 8846f7eaee8fb117ad06bdd830b7586c\n  kerberos: true\n  aes_key: deadbeef\n")
    fc = load_creds_file(p)
    assert fc.hash == "8846f7eaee8fb117ad06bdd830b7586c"
    assert fc.kerberos is True
    assert fc.aes_key == "deadbeef"
    assert fc.password is None  # not set in the file -> not forced to ""


def test_other_tools_top_level_sections_are_ignored(tmp_path):
    """The shared file format lets several tools read the same file; a top-level
    'snmp:' section (another tool's data) must not break sharesift's parse."""
    p = _write(tmp_path, "smb:\n  username: alice\nsnmp:\n  community: public\n")
    fc = load_creds_file(p)
    assert fc.username == "alice"


def test_missing_smb_section_is_not_an_error(tmp_path):
    p = _write(tmp_path, "snmp:\n  community: public\n")
    fc = load_creds_file(p)
    assert fc == FileCreds()


def test_empty_file_is_not_an_error(tmp_path):
    p = _write(tmp_path, "")
    assert load_creds_file(p) == FileCreds()


def test_missing_file_raises(tmp_path):
    with pytest.raises(CredsFileError):
        load_creds_file(str(tmp_path / "nope.yml"))


def test_directory_path_raises(tmp_path):
    d = tmp_path / "adir"
    d.mkdir()
    with pytest.raises(CredsFileError):
        load_creds_file(str(d))


@pytest.mark.parametrize("bad", [
    "smb: [this, is, a, list]\n",
    "smb: \"just a string\"\n",
    "not even a mapping at top level\n",
    "- just\n- a\n- list\n",
])
def test_malformed_shapes_raise_cleanly(tmp_path, bad):
    p = _write(tmp_path, bad)
    with pytest.raises(CredsFileError):
        load_creds_file(p)


def test_invalid_yaml_raises_cleanly(tmp_path):
    p = _write(tmp_path, "smb:\n  username: [unterminated\n")
    with pytest.raises(CredsFileError):
        load_creds_file(p)


def test_unknown_key_is_rejected(tmp_path):
    p = _write(tmp_path, "smb:\n  username: alice\n  not_a_real_field: x\n")
    with pytest.raises(CredsFileError) as ei:
        load_creds_file(p)
    assert "not_a_real_field" in str(ei.value)


def test_uses_yaml_safe_load_never_arbitrary_tags(tmp_path):
    """A file using a Python-object YAML tag must not deserialize to anything but
    a plain mapping - this is exactly what yaml.safe_load (not yaml.load) buys us."""
    p = _write(tmp_path, "smb: !!python/object:os.system ['id']\n")
    with pytest.raises(CredsFileError):
        load_creds_file(p)


def test_world_readable_file_warns_but_still_loads(tmp_path):
    p = _write(tmp_path, "smb:\n  username: alice\n  password: x\n", mode=0o644)
    warnings = []
    fc = load_creds_file(p, warn=warnings.append)
    assert fc.username == "alice"
    assert warnings and "0o644" in warnings[0] or "644" in warnings[0]
    assert "world" in warnings[0] or "group" in warnings[0]


def test_owner_only_file_does_not_warn(tmp_path):
    p = _write(tmp_path, "smb:\n  username: alice\n", mode=0o600)
    warnings = []
    load_creds_file(p, warn=warnings.append)
    assert warnings == []


def test_password_and_secrets_never_appear_in_repr_of_error(tmp_path):
    """A parse error must not echo the secret value back (e.g. in an unknown-key message)."""
    p = _write(tmp_path, "smb:\n  username: alice\n  password: TopSecretValue123\n  bogus_field: TopSecretValue123\n")
    with pytest.raises(CredsFileError) as ei:
        load_creds_file(p)
    assert "TopSecretValue123" not in str(ei.value)


# ---- merge() precedence: CLI values win over the file, file fills the rest ----

def test_merge_cli_wins_when_both_given():
    fc = FileCreds(username="filealice", domain="file.local", hash="aaaa", kerberos=True, aes_key="ff")
    merged = merge(fc, username="clibob", domain="cli.local", hash_="bbbb", kerberos=False, aes_key="ee")
    assert merged == {"username": "clibob", "domain": "cli.local", "hash": "bbbb", "kerberos": True, "aes_key": "ee"}
    # kerberos is OR'd (a store_true CLI flag can't be "unset" to override a file that enables it)


def test_merge_falls_back_to_file_when_cli_empty():
    fc = FileCreds(username="filealice", domain="file.local", hash="aaaa", kerberos=True, aes_key="ff")
    merged = merge(fc, username="", domain="", hash_="", kerberos=False, aes_key="")
    assert merged == {"username": "filealice", "domain": "file.local", "hash": "aaaa", "kerberos": True, "aes_key": "ff"}


def test_merge_with_no_file_is_just_the_cli_values():
    merged = merge(None, username="bob", domain="corp.local", hash_="", kerberos=False, aes_key="")
    assert merged == {"username": "bob", "domain": "corp.local", "hash": "", "kerberos": False, "aes_key": ""}


# ---- CLI integration: --creds-file errors are reported and exit before any network I/O ----

def test_cli_reports_malformed_creds_file_and_exits_2(tmp_path):
    from sharesift.cli import main

    bad = _write(tmp_path, "smb: [bad]\n")
    rc = main(["-t", "198.51.100.1", "--creds-file", bad, "-o", str(tmp_path / "out"), "-q", "--no-port-check"])
    assert rc == 2
    assert not (tmp_path / "out").exists()


def test_cli_uses_creds_file_username_without_minus_u(tmp_path, monkeypatch):
    """-u is normally required; a creds file supplying 'username' must satisfy that
    without the user passing -u, and must not prompt for a password when the file
    has one."""
    from sharesift.cli import main

    good = _write(tmp_path, "smb:\n  username: alice\n  domain: corp.local\n  password: Summer2024!\n")
    called = {"prompted": False}

    def fake_getpass(prompt=""):
        called["prompted"] = True
        return "should-not-be-used"

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    out = tmp_path / "out"
    rc = main(["-t", "198.51.100.254", "--creds-file", good, "-o", str(out), "-q", "--timeout", "1"])
    assert rc == 0  # host unreachable but that's fine: the point is auth was resolved without -u/-p
    assert called["prompted"] is False
    rep = json.loads((out / "report.json").read_text())
    assert rep["meta"]["account"] == "corp.local\\alice"
