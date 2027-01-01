"""Command-line interface for sshlens."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, Sequence

from . import __version__
from .core import (
    Config, Effective, Entry, Finding, expand_tokens, lint,
    parse_config, resolve,
)

SEVERITY_MARK = {"error": "✗", "warning": "⚠", "note": "·"}

# keyword -> section heading, in display order
SECTIONS = [
    ("Connection", ["hostname", "user", "port", "proxyjump", "proxycommand",
                    "connecttimeout", "connectionattempts", "addressfamily",
                    "bindaddress", "bindinterface", "canonicalizehostname",
                    "hostkeyalias", "tcpkeepalive", "ipqos"]),
    ("Authentication", ["identityfile", "certificatefile", "identitiesonly",
                        "identityagent", "addkeystoagent",
                        "preferredauthentications", "pubkeyauthentication",
                        "passwordauthentication",
                        "kbdinteractiveauthentication",
                        "hostbasedauthentication", "gssapiauthentication",
                        "batchmode", "numberofpasswordprompts",
                        "pkcs11provider", "usekeychain"]),
    ("Forwarding", ["localforward", "remoteforward", "dynamicforward",
                    "forwardagent", "forwardx11", "forwardx11trusted",
                    "forwardx11timeout", "gatewayports",
                    "clearallforwardings", "exitonforwardfailure",
                    "permitremoteopen", "tunnel", "tunneldevice"]),
    ("Host-key checking", ["stricthostkeychecking", "userknownhostsfile",
                           "globalknownhostsfile", "hashknownhosts",
                           "checkhostip", "updatehostkeys",
                           "verifyhostkeydns", "visualhostkey",
                           "fingerprinthash",
                           "hostkeyalgorithms", "knownhostscommand"]),
    ("Session", ["requesttty", "remotecommand", "sessiontype", "escapechar",
                 "compression", "serveraliveinterval",
                 "serveralivecountmax", "controlmaster", "controlpath",
                 "controlpersist", "sendenv", "setenv", "loglevel",
                 "permitlocalcommand", "localcommand", "tag",
                 "enableescapecommandline", "forkafterauthentication",
                 "rekeylimit", "ciphers", "macs", "kexalgorithms",
                 "pubkeyacceptedalgorithms", "casignaturealgorithms",
                 "requiredrsasize"]),
]
_SECTION_OF = {}
for _title, _keywords in SECTIONS:
    for _kw in _keywords:
        _SECTION_OF[_kw] = _title


def _describe(entry: Entry, eff: Effective) -> Optional[str]:
    kw, value = entry.keyword, entry.value.strip()
    low = value.lower()
    if kw == "hostname":
        return "connect to %s (the name you type is just an alias)" % eff.hostname \
            if eff.hostname != eff.host else None
    if kw == "proxyjump":
        hops = " → ".join(h.spec for h in eff.jump_hops)
        return "hop through %s first" % hops if hops else None
    if kw == "proxycommand":
        return "run this local command and speak SSH over its stdio"
    if kw == "identitiesonly":
        return ("only the IdentityFile keys below are offered"
                if low in ("yes", "true", "on")
                else "agent and default keys are offered too")
    if kw == "stricthostkeychecking":
        return {
            "yes": "unknown or changed host keys are refused",
            "ask": "you are asked before trusting a new host key",
            "accept-new": "new host keys are trusted automatically, "
                          "changed keys are refused",
            "no": "any host key is accepted without asking",
            "off": "any host key is accepted without asking",
        }.get(low)
    if kw == "forwardagent":
        return ("your local ssh-agent is available on the server"
                if low in ("yes", "true", "on")
                else "agent is not forwarded")
    if kw == "compression":
        return "traffic is compressed" if low in ("yes", "true", "on") \
            else None
    if kw == "controlmaster":
        return "connections are multiplexed over one master connection" \
            if low in ("yes", "true", "on", "auto", "autoask") else None
    if kw == "serveraliveinterval":
        return "send a keepalive every %ss of silence" % value
    if kw == "connecttimeout":
        return "give up connecting after %ss" % value
    if kw == "requesttty":
        return {"yes": "always allocate a terminal",
                "force": "always allocate a terminal, even without a "
                         "local tty",
                "no": "never allocate a terminal",
                "auto": "allocate a terminal when you have one"}.get(low)
    if kw == "batchmode":
        return "never prompt for passwords/passphrases" \
            if low in ("yes", "true", "on") else None
    if kw == "addkeystoagent":
        return "keys are added to your agent after first use" \
            if low in ("yes", "true", "on", "confirm", "ask") else None
    if kw == "hashknownhosts":
        return "hostnames in known_hosts are hashed" \
            if low in ("yes", "true", "on") else None
    if kw == "gatewayports":
        return "remote forwards bind on all interfaces" \
            if low in ("yes", "true", "on") else None
    if kw == "clearallforwardings":
        return "all forwards are dropped (typical for jump hosts)" \
            if low in ("yes", "true", "on") else None
    if kw == "exitonforwardfailure":
        return "abort if a requested forward cannot be set up" \
            if low in ("yes", "true", "on") else None
    if kw == "escapechar":
        return "escape character is %s (e.g. %s. disconnects)" % (value, value)
    if kw == "updatehostkeys":
        return "server may announce replacement host keys" \
            if low in ("yes", "true", "on", "ask") else None
    return None


def _option_lines(eff: Effective) -> List[str]:
    lines: List[str] = []
    shown = set()

    def emit(entry: Entry) -> None:
        desc = _describe(entry, eff)
        line = "  %-26s %s" % (entry.name, entry.value)
        if desc:
            line += "  — " + desc
        line += "  (%s)" % entry.source
        lines.append(line)
        shown.add(entry.keyword)

    by_section = {}
    for keyword, entry in eff.options.items():
        by_section.setdefault(_SECTION_OF.get(keyword, "Other options"),
                              []).append(entry)
    for keyword, entries in eff.accumulated.items():
        if keyword in ("include", "ignoreunknown"):
            continue
        by_section.setdefault(_SECTION_OF.get(keyword, "Other options"),
                              []).extend(entries)

    order = [title for title, _ in SECTIONS] + ["Other options"]
    for title in order:
        entries = by_section.get(title)
        if not entries:
            continue
        # Keep config order inside a section.
        entries = sorted(entries, key=lambda e: e.order)
        lines.append(title + ":")
        for entry in entries:
            if entry.keyword in ("localforward", "remoteforward",
                                 "dynamicforward"):
                continue  # rendered from parsed forwards below
            emit(entry)
        if title == "Forwarding":
            for fwd in eff.forwards:
                lines.append("  %-26s %s  — %s  (%s)" % (
                    fwd.entry.name, fwd.entry.value, fwd.describe(),
                    fwd.entry.source))
        if title == "Authentication" and not eff.identity_files():
            lines.append(
                "  (no IdentityFile configured — ssh tries your agent "
                "and the default key files ~/.ssh/id_ed25519, id_rsa, …)")
    return lines


def render_explain(eff: Effective) -> str:
    lines = ["%s  →  %s" % (eff.host, eff.target)]
    if eff.jump_chain:
        chain = " → ".join("%s (%s)" % (hop.host, hop.target)
                            for hop in eff.jump_chain)
        lines.append("via: %s → %s" % (chain, eff.hostname))
    if eff.matched_blocks:
        lines.append("matched: " + ", ".join(
            cond.describe() for cond in eff.matched_blocks))
    else:
        lines.append("matched: no Host block — ssh would use defaults "
                     "plus any global options")
    lines.append("")
    option_lines = _option_lines(eff)
    if option_lines:
        lines.extend(option_lines)
    else:
        lines.append("(no options set — pure ssh defaults)")
    if eff.shadowed:
        lines.append("")
        lines.append("Shadowed (set in a matching block, but an earlier "
                     "value already won):")
        for ignored, winner in eff.shadowed:
            lines.append("  %-26s %s  (%s)  — ignored, %s from %s won"
                         % (ignored.name, ignored.value, ignored.source,
                            winner.value, winner.source))
    if eff.conditional:
        lines.append("")
        lines.append("Conditional (behind a Match sshlens cannot decide "
                     "offline — may also apply):")
        for entry in eff.conditional:
            conds = ", ".join(c.describe() for c in entry.conditions)
            lines.append("  %-26s %s  (%s)  [%s]"
                         % (entry.name, entry.value, entry.source, conds))
    if eff.findings:
        lines.append("")
        lines.append("Findings:")
        lines.extend(render_findings(eff.findings))
    return "\n".join(lines)


def render_findings(findings: Sequence[Finding]) -> List[str]:
    lines = []
    for finding in findings:
        line = "  %s %s" % (SEVERITY_MARK[finding.severity], finding.message)
        if finding.source:
            line += "  (%s)" % finding.source
        lines.append(line)
    return lines


def render_brief(eff: Effective) -> str:
    warnings = sum(1 for f in eff.findings
                   if f.severity in ("error", "warning"))
    parts = ["%s → %s" % (eff.host, eff.target)]
    if eff.jump_hops:
        parts.append("via " + " → ".join(h.spec for h in eff.jump_hops))
    keys = len(eff.identity_files())
    if keys:
        parts.append("%d key%s" % (keys, "s" if keys != 1 else ""))
    if eff.forwards:
        parts.append("%d forward%s" % (len(eff.forwards),
                                        "s" if len(eff.forwards) != 1
                                        else ""))
    if warnings:
        parts.append("⚠ %d warning%s" % (warnings,
                                          "s" if warnings != 1 else ""))
    return ", ".join(parts)


def effective_to_dict(eff: Effective) -> dict:
    return {
        "host": eff.host,
        "hostname": eff.hostname,
        "user": eff.user,
        "port": eff.port,
        "target": eff.target,
        "matched_blocks": [c.describe() for c in eff.matched_blocks],
        "options": {
            entry.name: {"value": entry.value, "source": str(entry.source)}
            for entry in sorted(eff.options.values(),
                                key=lambda e: e.order)
        },
        "accumulated": {
            entries[0].name: [
                {"value": e.value, "source": str(e.source)}
                for e in entries]
            for entries in eff.accumulated.values()
            if entries and entries[0].keyword not in ("include",
                                                      "ignoreunknown")
        },
        "shadowed": [
            {"keyword": ignored.name, "value": ignored.value,
             "source": str(ignored.source), "winner_value": winner.value,
             "winner_source": str(winner.source)}
            for ignored, winner in eff.shadowed
        ],
        "conditional": [
            {"keyword": e.name, "value": e.value, "source": str(e.source)}
            for e in eff.conditional
        ],
        "forwards": [f.to_dict() for f in eff.forwards],
        "jump_chain": [effective_to_dict(hop) for hop in eff.jump_chain],
        "findings": [f.to_dict() for f in eff.findings],
    }


def _load_config(args) -> Optional[Config]:
    files = list(args.file or [])
    if not files:
        default = os.path.expanduser("~/.ssh/config")
        if not os.path.exists(default):
            print("sshlens: no config at ~/.ssh/config "
                  "(use -F FILE to point at one)", file=sys.stderr)
            return None
        files = [default]
    if args.system and os.path.exists("/etc/ssh/ssh_config"):
        files.append("/etc/ssh/ssh_config")
    config = parse_config(files)
    errors = [f for f in config.findings if f.severity == "error"
              and f.message.startswith("cannot read")]
    if errors:
        for finding in errors:
            print("sshlens: %s" % finding.message, file=sys.stderr)
        return None
    return config


def _gate(findings: Sequence[Finding]) -> int:
    return 1 if any(f.severity in ("error", "warning")
                    for f in findings) else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sshlens",
        description="Explain what ssh will actually do for a host: the "
                    "effective config after Host/Match/Include resolution, "
                    "shadowed options, jump chains, forwards and "
                    "security footguns. The config is read, never run.")
    parser.add_argument("command", nargs="?", metavar="HOST|list|check",
                        help="host alias to explain, or the list/check "
                             "subcommand (default: list)")
    parser.add_argument("host", nargs="?", metavar="HOST",
                        help="host for the check/explain subcommand")
    parser.add_argument("-F", "--file", action="append", metavar="FILE",
                        help="config file (repeatable; default "
                             "~/.ssh/config, '-' for stdin)")
    parser.add_argument("--system", action="store_true",
                        help="also read /etc/ssh/ssh_config (lower "
                             "precedence, like ssh)")
    parser.add_argument("--user", metavar="USER",
                        help="remote user, as in ssh -l USER "
                             "(affects Match user)")
    parser.add_argument("--local-user", metavar="USER",
                        help="local user for Match localuser / %%u "
                             "(default: current user)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--brief", action="store_true",
                        help="one-line summary per host")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if any warning/error is found "
                             "(CI gate)")
    parser.add_argument("--no-file-check", action="store_true",
                        help="do not check that IdentityFile paths exist "
                             "or their permissions")
    parser.add_argument("--version", action="version",
                        version="sshlens " + __version__)
    args = parser.parse_args(argv)

    command = args.command
    host = args.host
    if command is None:
        command = "list"
    elif command not in ("list", "check", "explain"):
        if host is not None:
            parser.error("unexpected argument %r" % host)
        host, command = command, "explain"
    if command == "explain" and not host:
        parser.error("explain needs a HOST")
    if command == "list" and host:
        parser.error("list takes no HOST")

    config = _load_config(args)
    if config is None:
        return 2
    check_files = not args.no_file_check

    if command == "list":
        aliases = config.aliases()
        effs = [resolve(config, alias, user=args.user,
                        local_user=args.local_user,
                        check_files=check_files) for alias in aliases]
        if args.json:
            print(json.dumps([effective_to_dict(e) for e in effs],
                             indent=2))
        elif not aliases:
            print("no literal Host aliases found "
                  "(only wildcard patterns or an empty config)")
        elif args.brief:
            for eff in effs:
                print(render_brief(eff))
        else:
            width = max(len(a) for a in aliases)
            for eff in effs:
                print("%-*s  %s" % (width, eff.host,
                                    render_brief(eff).split("→ ", 1)[1]))
        if args.check:
            return _gate(lint(config, local_user=args.local_user,
                              check_files=check_files))
        return 0

    if command == "check" and not host:
        findings = lint(config, local_user=args.local_user,
                        check_files=check_files)
        if args.json:
            print(json.dumps([f.to_dict() for f in findings], indent=2))
        elif findings:
            print("\n".join(render_findings(findings)))
        else:
            print("no findings — config looks clean")
        return _gate(findings)

    # explain, or check for one host
    eff = resolve(config, host, user=args.user,
                  local_user=args.local_user, check_files=check_files)
    if command == "check":
        if args.json:
            print(json.dumps([f.to_dict() for f in eff.findings],
                             indent=2))
        elif eff.findings:
            print("\n".join(render_findings(eff.findings)))
        else:
            print("no findings for %s" % host)
        return _gate(eff.findings)
    if args.json:
        print(json.dumps(effective_to_dict(eff), indent=2))
    elif args.brief:
        print(render_brief(eff))
    else:
        print(render_explain(eff))
    if args.check:
        return _gate(eff.findings)
    return 0


if __name__ == "__main__":
    sys.exit(main())
