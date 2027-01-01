import os
import stat

import pytest

from sshlens.core import (
    lint, parse_config, parse_config_text, parse_match_criteria,
    parse_proxy_jump, pattern_list_match, pattern_match, resolve,
)


def cfg(text):
    return parse_config_text(text, name="config")


def eff(text, host, **kw):
    kw.setdefault("local_user", "alice")
    kw.setdefault("check_files", False)
    return resolve(cfg(text), host, **kw)


def messages(findings):
    return [f.message for f in findings]


# -- patterns ---------------------------------------------------------------

def test_pattern_match_wildcards():
    assert pattern_match("*.example.com", "web.example.com")
    assert pattern_match("web-?", "web-1")
    assert not pattern_match("web-?", "web-12")
    assert pattern_match("WEB", "web")  # case-insensitive
    assert not pattern_match("a.c", "abc")  # dot is literal, not regex


def test_pattern_list_negation_vetoes():
    pats = ["*.internal", "!secret.internal"]
    assert pattern_list_match(pats, "db.internal")
    assert not pattern_list_match(pats, "secret.internal")
    assert not pattern_list_match(pats, "example.com")


# -- parsing ----------------------------------------------------------------

def test_equals_sign_and_case_and_comments():
    e = eff("""
        # a comment
        host Web
            hostname=web.example.com
            PORT = 2222
            User deploy   # trailing comment
    """, "web")
    assert e.hostname == "web.example.com"
    assert e.port == 2222
    assert e.user == "deploy"


def test_global_options_apply_to_everyone():
    e = eff("""
        ServerAliveInterval 30
        Host web
            HostName web.example.com
    """, "web")
    assert e.get("serveraliveinterval") == "30"
    e2 = eff("ServerAliveInterval 30\n", "anything")
    assert e2.get("serveraliveinterval") == "30"
    assert e2.hostname == "anything"  # defaults: hostname = typed name
    assert e2.port == 22
    assert e2.user == "alice"


def test_quoted_value():
    e = eff('Host web\n    IdentityFile "~/.ssh/my key"\n', "web")
    assert e.identity_files()[0].value == "~/.ssh/my key"


def test_proxycommand_keeps_hash():
    e = eff("Host web\n    ProxyCommand nc -x proxy:1080 %h %p # via socks\n",
            "web")
    assert e.get("proxycommand").endswith("# via socks")


def test_include_glob_and_relative(tmp_path):
    (tmp_path / "config.d").mkdir()
    (tmp_path / "config.d" / "10-web.conf").write_text(
        "Host web\n    HostName web.example.com\n")
    (tmp_path / "config.d" / "20-db.conf").write_text(
        "Host db\n    HostName db.example.com\n")
    main = tmp_path / "config"
    main.write_text("Include config.d/*.conf\n")
    config = parse_config([str(main)])
    assert config.aliases() == ["web", "db"]
    assert resolve(config, "db", local_user="alice",
                   check_files=False).hostname == "db.example.com"


def test_include_cycle_is_a_warning_not_a_hang(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.write_text("Include %s\nHost web\n    User deploy\n" % b)
    b.write_text("Include %s\n" % a)
    config = parse_config([str(a)])
    assert any("cycle" in m for m in messages(config.findings))
    assert resolve(config, "web", local_user="alice",
                   check_files=False).user == "deploy"


def test_include_inside_host_block_is_conditional(tmp_path):
    extra = tmp_path / "extra"
    extra.write_text("User deploy\nPort 2222\n")
    main = tmp_path / "config"
    main.write_text("Host web\n    Include %s\nHost db\n    User admin\n"
                    % extra)
    config = parse_config([str(main)])
    web = resolve(config, "web", local_user="alice", check_files=False)
    db = resolve(config, "db", local_user="alice", check_files=False)
    assert (web.user, web.port) == ("deploy", 2222)
    assert (db.user, db.port) == ("admin", 22)


def test_include_missing_is_a_note(tmp_path):
    main = tmp_path / "config"
    main.write_text("Include nope/*.conf\nHost web\n    User deploy\n")
    config = parse_config([str(main)])
    assert any(f.severity == "note" and "matched no files" in f.message
               for f in config.findings)


# -- first value wins --------------------------------------------------------

def test_first_value_wins_and_shadowed_reported():
    e = eff("""
        Host *
            Port 2200
        Host web
            Port 2222
    """, "web")
    assert e.port == 2200  # NOT 2222: first obtained value wins
    assert len(e.shadowed) == 1
    assert any("FIRST value wins" in m for m in messages(e.findings))


def test_specific_first_then_wildcard_fills_gaps():
    e = eff("""
        Host web
            Port 2222
        Host *
            Port 2200
            ServerAliveInterval 60
    """, "web")
    assert e.port == 2222
    assert e.get("serveraliveinterval") == "60"


def test_identity_files_accumulate():
    e = eff("""
        Host web
            IdentityFile ~/.ssh/a
        Host *
            IdentityFile ~/.ssh/b
    """, "web")
    assert [i.value for i in e.identity_files()] == ["~/.ssh/a", "~/.ssh/b"]


def test_same_value_shadowed_is_not_a_warning():
    e = eff("Host *\n    Port 22\nHost web\n    Port 22\n", "web")
    assert not any("ignored" in m for m in messages(e.findings))


# -- Match -------------------------------------------------------------------

def test_parse_match_criteria():
    assert parse_match_criteria("user alice,bob host *.example.com") == [
        ("user", "alice,bob", False), ("host", "*.example.com", False)]
    assert parse_match_criteria("all") == [("all", None, False)]
    assert parse_match_criteria('exec "test -f ~/.flag"') == [
        ("exec", "test -f ~/.flag", False)]
    assert parse_match_criteria("!user root final") == [
        ("user", "root", True), ("final", None, False)]


def test_match_user_and_originalhost():
    text = """
        Host web
            HostName web.example.com
        Match user deploy
            Port 2222
        Match originalhost db
            Port 2200
    """
    assert eff(text, "web", user="deploy").port == 2222
    assert eff(text, "web", user="root").port == 22
    assert eff(text, "db").port == 2200


def test_match_host_uses_resolved_hostname():
    text = """
        Host web
            HostName web.example.com
        Match host *.example.com
            User deploy
    """
    assert eff(text, "web").user == "deploy"
    assert eff(text, "other").user == "alice"


def test_match_exec_is_conditional_never_applied():
    e = eff("""
        Host web
            User deploy
        Match exec "true"
            Port 9999
    """, "web")
    assert e.port == 22
    assert [c.keyword for c in e.conditional] == ["port"]
    assert any("does not evaluate" in m for m in messages(e.findings))


def test_match_final_applies():
    e = eff("Match final\n    ServerAliveInterval 45\n", "web")
    assert e.get("serveraliveinterval") == "45"


def test_match_canonical_needs_canonicalization():
    text = "Match canonical\n    User deploy\n"
    assert eff(text, "web").user == "alice"
    text2 = "CanonicalizeHostname yes\n" + text
    assert eff(text2, "web").user == "deploy"


# -- ProxyJump ---------------------------------------------------------------

def test_parse_proxy_jump():
    hops = parse_proxy_jump("ops@bastion:2222, jump2, none")
    assert [(h.user, h.host, h.port) for h in hops] == [
        ("ops", "bastion", 2222), (None, "jump2", None)]
    assert parse_proxy_jump("none") == []


def test_jump_chain_resolved_recursively():
    e = eff("""
        Host bastion
            HostName bastion.example.com
            User ops
        Host prod
            HostName 203.0.113.10
            ProxyJump bastion
    """, "prod")
    assert len(e.jump_chain) == 1
    assert e.jump_chain[0].target == "ops@bastion.example.com:22"


def test_jump_cycle_detected():
    e = eff("""
        Host a
            ProxyJump b
        Host b
            ProxyJump a
    """, "a")
    all_msgs = messages(e.findings) + messages(e.jump_chain[0].findings)
    assert any("cycle" in m for m in all_msgs)


def test_proxyjump_vs_proxycommand_first_wins():
    e = eff("""
        Host web
            ProxyCommand nc %h %p
            ProxyJump bastion
    """, "web")
    assert e.jump_chain == []  # ProxyCommand was first
    assert any("first" in m and "ProxyCommand" in m
               for m in messages(e.findings))


# -- forwards ----------------------------------------------------------------

def test_forwards_parsed_and_explained():
    e = eff("""
        Host web
            LocalForward 8080 db.internal:5432
            RemoteForward 9000 localhost:3000
            DynamicForward 127.0.0.1:1080
    """, "web")
    kinds = [(f.kind, f.listen_port, f.target) for f in e.forwards]
    assert kinds == [("local", 8080, "db.internal:5432"),
                     ("remote", 9000, "localhost:3000"),
                     ("dynamic", 1080, None)]
    assert "SOCKS" in e.forwards[2].describe()


def test_exposed_forward_warns():
    e = eff("Host web\n    LocalForward 0.0.0.0:8080 db:5432\n", "web")
    assert any("anyone on your network" in m for m in messages(e.findings))


def test_unparseable_forward_is_error():
    e = eff("Host web\n    LocalForward 8080\n", "web")
    assert any(f.severity == "error" and "cannot parse" in f.message
               for f in e.findings)


# -- warnings ----------------------------------------------------------------

def test_strict_host_key_checking_no_warns():
    e = eff("Host web\n    StrictHostKeyChecking no\n"
            "    UserKnownHostsFile /dev/null\n", "web")
    msgs = messages(e.findings)
    assert any("man-in-the-middle" in m for m in msgs)
    assert any("/dev/null" in m for m in msgs)


def test_forward_agent_and_x11_warn():
    e = eff("Host web\n    ForwardAgent yes\n    ForwardX11Trusted yes\n",
            "web")
    msgs = messages(e.findings)
    assert any("ForwardAgent" in m for m in msgs)
    assert any("ForwardX11Trusted" in m for m in msgs)


def test_unknown_keyword_is_error_and_ignoreunknown_silences():
    e = eff("Host web\n    Frobnicate yes\n", "web")
    assert any(f.severity == "error" and "Bad configuration option"
               in f.message for f in e.findings)
    e2 = eff("IgnoreUnknown Frobnicate,UseKeychain\n"
             "Host web\n    Frobnicate yes\n", "web")
    assert not any("Frobnicate" in m for m in messages(e2.findings))


def test_removed_keyword_is_error():
    e = eff("Host web\n    Protocol 2\n", "web")
    assert any("removed from OpenSSH" in m for m in messages(e.findings))


def test_invalid_values_are_errors():
    e = eff("Host web\n    Port 99999\n    Compression maybe\n", "web")
    msgs = messages(e.findings)
    assert any("Port expects" in m for m in msgs)
    assert any("Compression expects yes/no" in m for m in msgs)


def test_weak_algorithms_flagged():
    e = eff("Host web\n    Ciphers aes256-ctr,arcfour\n"
            "    KexAlgorithms diffie-hellman-group1-sha1\n", "web")
    msgs = messages(e.findings)
    assert any("arcfour" in m for m in msgs)
    assert any("group1" in m for m in msgs)


def test_identities_only_without_keys_warns():
    e = eff("Host web\n    IdentitiesOnly yes\n", "web")
    assert any("IdentitiesOnly" in m for m in messages(e.findings))


def test_missing_and_open_identity_file(tmp_path):
    key = tmp_path / "id_test"
    key.write_text("not a real key")
    os.chmod(key, 0o644)
    text = "Host web\n    IdentityFile %s\n    IdentityFile %s\n" % (
        key, tmp_path / "missing")
    e = resolve(cfg(text), "web", local_user="alice", check_files=True)
    msgs = messages(e.findings)
    assert any("does not exist" in m for m in msgs)
    if os.name == "posix":
        assert any("readable by group/other" in m for m in msgs)
    os.chmod(key, 0o600)
    e2 = resolve(cfg("Host web\n    IdentityFile %s\n" % key), "web",
                 local_user="alice", check_files=True)
    assert e2.findings == []


def test_permit_local_command_warns():
    e = eff("Host web\n    PermitLocalCommand yes\n"
            "    LocalCommand echo connected\n", "web")
    assert any("LocalCommand" in m for m in messages(e.findings))


def test_hostname_token_expansion():
    e = eff("Host web\n    HostName %h.example.com\n", "web")
    assert e.hostname == "web.example.com"


# -- lint / aliases ------------------------------------------------------------

def test_aliases_skip_patterns_and_negations():
    config = cfg("""
        Host web db
            User deploy
        Host *.internal !secret.internal
            User admin
        Host *
            ServerAliveInterval 60
    """)
    assert config.aliases() == ["web", "db"]


def test_lint_host_star_not_last_and_duplicate_alias():
    config = cfg("""
        Host *
            Port 2200
        Host web
            Port 2222
        Host web
            User deploy
    """)
    msgs = messages(lint(config, local_user="alice", check_files=False))
    assert any("Host * is not last" in m for m in msgs)
    assert any("defined again" in m for m in msgs)


def test_lint_clean_config_has_no_warnings():
    config = cfg("""
        Host web
            HostName web.example.com
            User deploy
        Host *
            ServerAliveInterval 60
    """)
    findings = lint(config, local_user="alice", check_files=False)
    assert [f for f in findings if f.severity != "note"] == []
