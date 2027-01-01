"""Core parsing and resolution for sshlens.

Implements the parts of ssh_config(5) semantics that decide what ssh will
actually do for a given host:

* keywords are case-insensitive, separated from the value by whitespace
  and/or ``=``;
* ``Host`` blocks match on ``*``/``?`` patterns with ``!`` negation;
* ``Match`` blocks are evaluated for the criteria that can be decided
  offline (``all``, ``user``, ``localuser``, ``host``, ``originalhost``,
  ``final``, ``canonical``).  ``exec`` and friends are *never* run or
  guessed: options behind them are reported as conditional;
* ``Include`` directives are followed (globs, ``~``, relative paths),
  including includes nested inside ``Host``/``Match`` blocks, with cycle
  detection;
* for almost every keyword the **first** obtained value wins -- the exact
  opposite of most config formats -- so later values in matching blocks are
  collected as "shadowed" instead of silently dropped.  The accumulating
  keywords (``IdentityFile``, forwards, ``SendEnv`` ...) collect every
  value, as OpenSSH does.
"""

from __future__ import annotations

import fnmatch
import getpass
import glob
import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------
# Keyword knowledge
# --------------------------------------------------------------------------

#: Keywords whose values accumulate instead of first-one-wins.
ACCUMULATING = {
    "identityfile",
    "certificatefile",
    "localforward",
    "remoteforward",
    "dynamicforward",
    "sendenv",
    "setenv",
    "permitopen",
    "include",
    "ignoreunknown",
}

#: Canonical spelling for every keyword current OpenSSH understands.
KNOWN_KEYWORDS = {
    k.lower(): k
    for k in [
        "AddKeysToAgent", "AddressFamily", "BatchMode", "BindAddress",
        "BindInterface", "CanonicalDomains", "CanonicalizeFallbackLocal",
        "CanonicalizeHostname", "CanonicalizeMaxCNAMEs",
        "CanonicalizePermittedCNAMEs", "CASignatureAlgorithms",
        "CertificateFile", "ChallengeResponseAuthentication", "CheckHostIP",
        "Ciphers", "ClearAllForwardings", "Compression",
        "ConnectionAttempts", "ConnectTimeout", "ControlMaster",
        "ControlPath", "ControlPersist", "DynamicForward",
        "EnableEscapeCommandline", "EscapeChar", "ExitOnForwardFailure",
        "FingerprintHash", "ForkAfterAuthentication", "ForwardAgent",
        "ForwardX11", "ForwardX11Timeout", "ForwardX11Trusted",
        "GatewayPorts", "GlobalKnownHostsFile", "GSSAPIAuthentication",
        "GSSAPIClientIdentity", "GSSAPIDelegateCredentials",
        "GSSAPIKeyExchange", "GSSAPIRenewalForcesRekey",
        "GSSAPIServerIdentity", "GSSAPITrustDns", "HashKnownHosts",
        "Host", "HostbasedAcceptedAlgorithms", "HostbasedAuthentication",
        "HostKeyAlgorithms", "HostKeyAlias", "HostName", "IdentitiesOnly",
        "IdentityAgent", "IdentityFile", "IgnoreUnknown", "Include",
        "IPQoS", "KbdInteractiveAuthentication", "KbdInteractiveDevices",
        "KexAlgorithms",
        "KnownHostsCommand", "LocalCommand", "LocalForward", "LogLevel",
        "LogVerbose", "MACs", "Match", "NoHostAuthenticationForLocalhost",
        "NumberOfPasswordPrompts", "PasswordAuthentication",
        "PermitLocalCommand", "PermitRemoteOpen", "PKCS11Provider",
        "Port", "PreferredAuthentications", "ProxyCommand", "ProxyJump",
        "ProxyUseFdpass", "PubkeyAcceptedAlgorithms",
        "PubkeyAuthentication", "RekeyLimit", "RemoteCommand",
        "RemoteForward", "RequestTTY", "RequiredRSASize", "SendEnv",
        "ServerAliveCountMax", "ServerAliveInterval", "SessionType",
        "SetEnv", "StreamLocalBindMask", "StreamLocalBindUnlink",
        "StrictHostKeyChecking", "SyslogFacility", "TCPKeepAlive", "Tag",
        "Tunnel", "TunnelDevice", "UpdateHostKeys", "UseKeychain",
        "User", "UserKnownHostsFile", "VerifyHostKeyDNS", "VisualHostKey",
        "XAuthLocation",
    ]
}

#: Keywords removed from OpenSSH; modern ssh rejects them as bad options.
REMOVED_KEYWORDS = {
    "protocol", "rsaauthentication", "rhostsauthentication",
    "rhostsrsaauthentication", "fallbacktorsh", "usersh",
    "useprivilegedport", "cipher", "smartcarddevice", "keepalive",
    "globalknownhostsfile2", "userknownhostsfile2", "afstokenpassing",
}

BOOL_KEYWORDS = {
    "batchmode", "canonicalizefallbacklocal", "checkhostip",
    "clearallforwardings", "compression", "enableescapecommandline",
    "exitonforwardfailure", "forkafterauthentication", "forwardx11",
    "forwardx11trusted", "gssapiauthentication", "gssapidelegatecredentials",
    "gssapikeyexchange", "gssapirenewalforcesrekey", "gssapitrustdns",
    "hashknownhosts", "hostbasedauthentication", "identitiesonly",
    "kbdinteractiveauthentication", "nohostauthenticationforlocalhost",
    "passwordauthentication", "permitlocalcommand",
    "proxyusefdpass", "pubkeyauthentication", "streamlocalbindunlink",
    "tcpkeepalive", "usekeychain", "visualhostkey",
    "challengeresponseauthentication",
}

BOOL_VALUES = {"yes", "no", "true", "false", "on", "off"}

INT_KEYWORDS = {  # keyword -> (min, max or None)
    "port": (1, 65535),
    "connecttimeout": (0, None),
    "connectionattempts": (1, None),
    "serveraliveinterval": (0, None),
    "serveralivecountmax": (0, None),
    "numberofpasswordprompts": (1, None),
    "forwardx11timeout": (0, None),
    "canonicalizemaxcnames": (0, None),
    "requiredrsasize": (0, None),
}

ALGO_KEYWORDS = {
    "ciphers", "macs", "kexalgorithms", "hostkeyalgorithms",
    "pubkeyacceptedalgorithms", "casignaturealgorithms",
    "hostbasedacceptedalgorithms",
}

#: Algorithm names/substrings that should not appear in a modern config.
WEAK_ALGORITHMS = [
    ("arcfour", "RC4 is broken"),
    ("3des", "3DES is slow and weak (64-bit block)"),
    ("des-cbc", "single DES is trivially brute-forced"),
    ("blowfish", "Blowfish has a 64-bit block"),
    ("cast128", "CAST-128 has a 64-bit block"),
    ("hmac-md5", "MD5-based MAC"),
    ("diffie-hellman-group1", "1024-bit DH group (Logjam)"),
    ("diffie-hellman-group14-sha1", "SHA-1 DH exchange"),
    ("ssh-dss", "DSA host keys are disabled by default in OpenSSH"),
    ("none", "no encryption/MAC at all"),
]

DEFAULT_IDENTITY_FILES = [
    "~/.ssh/id_rsa", "~/.ssh/id_ecdsa", "~/.ssh/id_ecdsa_sk",
    "~/.ssh/id_ed25519", "~/.ssh/id_ed25519_sk", "~/.ssh/id_xmss",
    "~/.ssh/id_dsa",
]

# Values are taken verbatim for these; a " #..." is part of the command.
_COMMAND_KEYWORDS = {"proxycommand", "localcommand", "remotecommand",
                     "knownhostscommand"}


def canonical_keyword(keyword: str) -> str:
    return KNOWN_KEYWORDS.get(keyword.lower(), keyword)


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class Source:
    path: str
    line: int

    def __str__(self) -> str:
        return "%s:%d" % (self.path, self.line)


@dataclass
class Finding:
    severity: str  # "error" | "warning" | "note"
    message: str
    source: Optional[Source] = None

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "message": self.message,
            "source": str(self.source) if self.source else None,
        }


@dataclass
class Condition:
    """One enclosing Host/Match block (an entry may sit under several,
    e.g. an Include inside a Host block)."""

    kind: str  # "host" | "match"
    argument: str
    source: Source

    def describe(self) -> str:
        return "%s %s (%s)" % (
            "Host" if self.kind == "host" else "Match",
            self.argument, self.source)


@dataclass
class Entry:
    keyword: str          # lower-case
    value: str
    source: Source
    conditions: Tuple[Condition, ...] = ()
    order: int = 0

    @property
    def name(self) -> str:
        return canonical_keyword(self.keyword)


@dataclass
class HostBlock:
    patterns: List[str]
    source: Source
    order: int


@dataclass
class Config:
    entries: List[Entry] = field(default_factory=list)
    host_blocks: List[HostBlock] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)  # parse-level
    files: List[str] = field(default_factory=list)

    def aliases(self) -> List[str]:
        """Literal (non-pattern) Host aliases, in first-seen order."""
        seen: List[str] = []
        for block in self.host_blocks:
            for pat in block.patterns:
                if pat.startswith("!") or "*" in pat or "?" in pat:
                    continue
                if pat not in seen:
                    seen.append(pat)
        return seen


# --------------------------------------------------------------------------
# Pattern matching (ssh_config patterns: only * and ?, case-insensitive)
# --------------------------------------------------------------------------

def pattern_match(pattern: str, value: str) -> bool:
    regex = "".join(
        ".*" if ch == "*" else "." if ch == "?" else re.escape(ch)
        for ch in pattern
    )
    return re.fullmatch(regex, value, re.IGNORECASE) is not None


def pattern_list_match(patterns: Sequence[str], value: str) -> bool:
    """ssh pattern-list semantics: a negated match vetoes the whole list,
    otherwise at least one positive pattern must match."""
    matched = False
    for pat in patterns:
        if pat.startswith("!"):
            if pattern_match(pat[1:], value):
                return False
        elif pattern_match(pat, value):
            matched = True
    return matched


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

_LINE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)\s*(?:=\s*)?(.*?)\s*$")


def _strip_comment(keyword: str, value: str) -> str:
    if keyword in _COMMAND_KEYWORDS:
        return value
    # A " #..." outside quotes starts a trailing comment for ordinary
    # options (OpenSSH ignores the rest for single-argument keywords;
    # configs in the wild rely on this).
    in_quotes = False
    for i, ch in enumerate(value):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "#" and not in_quotes and i > 0 and value[i - 1] in " \t":
            return value[:i].rstrip()
    return value


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            parts = shlex.split(value)
            if len(parts) == 1:
                return parts[0]
        except ValueError:
            pass
        return value[1:-1]
    return value


class _Parser:
    def __init__(self) -> None:
        self.config = Config()
        self._order = 0

    def _next_order(self) -> int:
        self._order += 1
        return self._order

    def parse_file(self, path: str,
                   inherited: Tuple[Condition, ...] = (),
                   stack: Tuple[str, ...] = ()) -> None:
        display = path
        if path == "-":
            import sys
            text = sys.stdin.read()
            self._parse_text(text, "<stdin>", inherited, stack, base_dir=".")
            return
        real = os.path.realpath(os.path.expanduser(path))
        if real in stack:
            self.config.findings.append(Finding(
                "warning",
                "Include cycle: %s includes itself (skipped)" % display))
            return
        try:
            with open(os.path.expanduser(path), "r",
                      encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            self.config.findings.append(Finding(
                "error", "cannot read %s: %s" % (display, exc.strerror or exc)))
            return
        if display not in self.config.files:
            self.config.files.append(display)
        self._parse_text(text, display, inherited, stack + (real,),
                         base_dir=os.path.dirname(os.path.expanduser(path)))

    def _parse_text(self, text: str, display: str,
                    inherited: Tuple[Condition, ...],
                    stack: Tuple[str, ...], base_dir: str) -> None:
        conditions: Tuple[Condition, ...] = inherited
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = _LINE_RE.match(raw)
            if not m:
                self.config.findings.append(Finding(
                    "error", "cannot parse line: %r" % line,
                    Source(display, lineno)))
                continue
            keyword = m.group(1).lower()
            value = _strip_comment(keyword, m.group(2).strip())
            source = Source(display, lineno)

            if keyword == "host":
                patterns = value.split()
                if not patterns:
                    self.config.findings.append(Finding(
                        "error", "Host with no patterns", source))
                    continue
                self.config.host_blocks.append(
                    HostBlock(patterns, source, self._next_order()))
                conditions = inherited + (Condition("host", value, source),)
                continue
            if keyword == "match":
                if not value:
                    self.config.findings.append(Finding(
                        "error", "Match with no criteria", source))
                    continue
                conditions = inherited + (Condition("match", value, source),)
                continue
            if keyword == "include":
                self._include(value, source, conditions, stack, base_dir)
                # Record the directive itself too (for lint/explain).
                self.config.entries.append(Entry(
                    keyword, value, source, conditions, self._next_order()))
                continue
            self.config.entries.append(Entry(
                keyword, _unquote(value), source, conditions,
                self._next_order()))

    def _include(self, value: str, source: Source,
                 conditions: Tuple[Condition, ...],
                 stack: Tuple[str, ...], base_dir: str) -> None:
        try:
            patterns = shlex.split(value)
        except ValueError:
            patterns = value.split()
        for pat in patterns:
            expanded = os.path.expanduser(pat)
            if not os.path.isabs(expanded):
                # ssh_config(5): relative Include paths are taken relative
                # to ~/.ssh (user config) or /etc/ssh (system config).
                ssh_dir = os.path.expanduser("~/.ssh")
                if base_dir and os.path.abspath(base_dir).startswith(
                        os.path.abspath(ssh_dir)):
                    expanded = os.path.join(ssh_dir, expanded)
                elif base_dir:
                    expanded = os.path.join(base_dir, expanded)
            matches = sorted(glob.glob(expanded))
            if not matches:
                self.config.findings.append(Finding(
                    "note",
                    "Include %s matched no files (ssh ignores this)" % pat,
                    source))
                continue
            for match in matches:
                if os.path.isdir(match):
                    continue
                self.parse_file(match, inherited=conditions, stack=stack)


def parse_config(paths: Sequence[str]) -> Config:
    """Parse one or more config files (later files = lower precedence,
    exactly like ~/.ssh/config followed by /etc/ssh/ssh_config)."""
    parser = _Parser()
    for path in paths:
        parser.parse_file(path)
    return parser.config


def parse_config_text(text: str, name: str = "<config>") -> Config:
    parser = _Parser()
    parser.config.files.append(name)
    parser._parse_text(text, name, (), (), base_dir=".")
    return parser.config


# --------------------------------------------------------------------------
# Match criteria
# --------------------------------------------------------------------------

_NO_ARG_CRITERIA = {"all", "canonical", "final"}


def parse_match_criteria(argument: str) -> List[Tuple[str, Optional[str], bool]]:
    """Return [(criterion, argument-or-None, negated), ...]."""
    criteria: List[Tuple[str, Optional[str], bool]] = []
    rest = argument.strip()
    while rest:
        m = re.match(r"(!?)([A-Za-z]+)\s*", rest)
        if not m:
            break
        negated = m.group(1) == "!"
        name = m.group(2).lower()
        rest = rest[m.end():]
        if name in _NO_ARG_CRITERIA:
            criteria.append((name, None, negated))
            continue
        if name == "exec":
            # The command is the rest of the line.
            criteria.append((name, _unquote(rest.strip()), negated))
            break
        # One argument token (possibly quoted).
        if rest.startswith('"'):
            end = rest.find('"', 1)
            if end == -1:
                arg, rest = rest[1:], ""
            else:
                arg, rest = rest[1:end], rest[end + 1:].strip()
        else:
            parts = rest.split(None, 1)
            arg = parts[0] if parts else ""
            rest = parts[1].strip() if len(parts) > 1 else ""
        criteria.append((name, arg, negated))
    return criteria


@dataclass
class _Context:
    host: str                 # as typed on the command line
    hostname: str             # after HostName substitution (best effort)
    remote_user: str
    local_user: str
    canonicalize: bool


def _eval_condition(cond: Condition, ctx: _Context) -> Optional[bool]:
    """True / False / None (cannot decide offline, e.g. Match exec)."""
    if cond.kind == "host":
        return pattern_list_match(cond.argument.split(), ctx.host)
    result: Optional[bool] = True
    for name, arg, negated in parse_match_criteria(cond.argument):
        if name == "all":
            value: Optional[bool] = True
        elif name == "final":
            value = True  # second pass always happens
        elif name == "canonical":
            value = ctx.canonicalize
        elif name == "user":
            value = pattern_list_match((arg or "").split(","), ctx.remote_user)
        elif name == "localuser":
            value = pattern_list_match((arg or "").split(","), ctx.local_user)
        elif name == "host":
            value = pattern_list_match((arg or "").split(","), ctx.hostname)
        elif name == "originalhost":
            value = pattern_list_match((arg or "").split(","), ctx.host)
        else:
            # exec, tagged, command, sessiontype, localnetwork, unknown:
            # never guessed.
            value = None
        if negated and value is not None:
            value = not value
        if value is False:
            return False
        if value is None:
            result = None
    return result


def _eval_conditions(conditions: Tuple[Condition, ...],
                     ctx: _Context) -> Optional[bool]:
    result: Optional[bool] = True
    for cond in conditions:
        value = _eval_condition(cond, ctx)
        if value is False:
            return False
        if value is None:
            result = None
    return result


# --------------------------------------------------------------------------
# Token expansion (%h, %n, %r, %p, %u, %d, %%)
# --------------------------------------------------------------------------

def expand_tokens(value: str, *, host: str, hostname: str, remote_user: str,
                  port: int, local_user: str) -> str:
    tokens = {
        "h": hostname, "n": host, "r": remote_user, "p": str(port),
        "u": local_user, "d": os.path.expanduser("~"), "%": "%",
    }
    out = []
    i = 0
    while i < len(value):
        if value[i] == "%" and i + 1 < len(value) and value[i + 1] in tokens:
            out.append(tokens[value[i + 1]])
            i += 2
        else:
            out.append(value[i])
            i += 1
    return os.path.expanduser("".join(out))


# --------------------------------------------------------------------------
# Forwards and jump hops
# --------------------------------------------------------------------------

@dataclass
class Forward:
    kind: str                 # local | remote | dynamic
    listen: str               # as written, e.g. "8080" or "127.0.0.1:8080"
    bind: Optional[str]
    listen_port: Optional[int]
    target: Optional[str]     # "host:port" for local/remote
    entry: Entry

    @property
    def exposed(self) -> bool:
        return self.bind in ("0.0.0.0", "*", "::", "[::]")

    def describe(self) -> str:
        if self.kind == "dynamic":
            return "SOCKS proxy on %s" % self.listen
        if self.kind == "local":
            return "%s -> %s (through the server)" % (self.listen, self.target)
        return "server:%s -> %s (back to you)" % (self.listen, self.target)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "listen": self.listen, "bind": self.bind,
                "listen_port": self.listen_port, "target": self.target,
                "source": str(self.entry.source)}


def _split_host_port(spec: str) -> Tuple[Optional[str], Optional[str]]:
    """Split '[bind:]port' / '[::1]:8080' / 'host:port' into (host, port)."""
    spec = spec.strip()
    if spec.startswith("["):
        end = spec.find("]")
        if end != -1 and spec[end + 1:end + 2] == ":":
            return spec[:end + 1], spec[end + 2:]
        return spec, None
    if ":" in spec:
        host, _, port = spec.rpartition(":")
        return host or None, port
    return None, spec


def parse_forward(kind: str, entry: Entry) -> Optional[Forward]:
    parts = entry.value.split()
    if kind == "dynamic":
        if len(parts) != 1:
            return None
        bind, port = _split_host_port(parts[0])
        return Forward(kind, parts[0], bind,
                       int(port) if port and port.isdigit() else None,
                       None, entry)
    if len(parts) != 2:
        return None
    bind, port = _split_host_port(parts[0])
    return Forward(kind, parts[0], bind,
                   int(port) if port and port.isdigit() else None,
                   parts[1], entry)


@dataclass
class JumpHop:
    spec: str
    user: Optional[str]
    host: str
    port: Optional[int]


def parse_proxy_jump(value: str) -> List[JumpHop]:
    hops = []
    for spec in value.split(","):
        spec = spec.strip()
        if not spec or spec.lower() == "none":
            continue
        user = None
        rest = spec
        if "@" in rest:
            user, _, rest = rest.rpartition("@")
        host, port = _split_host_port(rest)
        if host is None:
            host, port = rest, None
        hops.append(JumpHop(spec, user or None, host.strip("[]"),
                            int(port) if port and port.isdigit() else None))
    return hops


# --------------------------------------------------------------------------
# Resolution
# --------------------------------------------------------------------------

@dataclass
class Effective:
    host: str
    hostname: str
    user: str
    port: int
    options: Dict[str, Entry]                 # first-wins winners
    accumulated: Dict[str, List[Entry]]       # IdentityFile, forwards...
    shadowed: List[Tuple[Entry, Entry]]      # (ignored, winner)
    conditional: List[Entry]                  # behind undecidable Match
    matched_blocks: List[Condition]
    findings: List[Finding]
    forwards: List[Forward]
    jump_chain: List["Effective"] = field(default_factory=list)
    jump_hops: List[JumpHop] = field(default_factory=list)

    def get(self, keyword: str) -> Optional[str]:
        entry = self.options.get(keyword)
        return entry.value if entry else None

    def is_yes(self, keyword: str, default: bool = False) -> bool:
        value = self.get(keyword)
        if value is None:
            return default
        return value.strip().lower() in ("yes", "true", "on")

    @property
    def target(self) -> str:
        return "%s@%s:%d" % (self.user, self.hostname, self.port)

    def identity_files(self) -> List[Entry]:
        return self.accumulated.get("identityfile", [])


def _first_value(config: Config, keyword: str, ctx: _Context) -> Optional[str]:
    for entry in config.entries:
        if entry.keyword == keyword and _eval_conditions(
                entry.conditions, ctx) is True:
            return entry.value
    return None


def resolve(config: Config, host: str, *, user: Optional[str] = None,
            local_user: Optional[str] = None, check_files: bool = True,
            _visited: Tuple[str, ...] = ()) -> Effective:
    local = local_user or _safe_local_user()
    # Bootstrap context for Match user/host: values from global + Host
    # blocks only (Match blocks cannot bootstrap themselves).
    boot = _Context(host=host, hostname=host,
                    remote_user=user or local, local_user=local,
                    canonicalize=False)
    hostname0 = _first_value(config, "hostname", boot)
    if hostname0:
        boot.hostname = expand_tokens(
            hostname0, host=host, hostname=host,
            remote_user=boot.remote_user, port=22, local_user=local)
    if user is None:
        configured_user = _first_value(config, "user", boot)
        if configured_user:
            boot.remote_user = configured_user
    canon = _first_value(config, "canonicalizehostname", boot)
    boot.canonicalize = bool(canon and canon.strip().lower()
                             in ("yes", "true", "always"))
    ctx = boot

    options: Dict[str, Entry] = {}
    accumulated: Dict[str, List[Entry]] = {}
    shadowed: List[Tuple[Entry, Entry]] = []
    conditional: List[Entry] = []
    matched: List[Condition] = []
    matched_keys = set()

    for entry in config.entries:
        verdict = _eval_conditions(entry.conditions, ctx)
        if verdict is False:
            continue
        if verdict is None:
            conditional.append(entry)
            continue
        for cond in entry.conditions:
            key = (cond.kind, cond.argument, str(cond.source))
            if key not in matched_keys:
                matched_keys.add(key)
                matched.append(cond)
        if entry.keyword in ACCUMULATING:
            accumulated.setdefault(entry.keyword, []).append(entry)
        elif entry.keyword in options:
            shadowed.append((entry, options[entry.keyword]))
        else:
            options[entry.keyword] = entry

    port = 22
    port_entry = options.get("port")
    if port_entry and port_entry.value.strip().isdigit():
        port = int(port_entry.value.strip())
    remote_user = user or (options["user"].value if "user" in options
                           else local)
    hostname = host
    if "hostname" in options:
        hostname = expand_tokens(
            options["hostname"].value, host=host, hostname=host,
            remote_user=remote_user, port=port, local_user=local)

    forwards: List[Forward] = []
    for keyword, kind in (("localforward", "local"),
                          ("remoteforward", "remote"),
                          ("dynamicforward", "dynamic")):
        for entry in accumulated.get(keyword, []):
            fwd = parse_forward(kind, entry)
            if fwd is not None:
                forwards.append(fwd)

    eff = Effective(
        host=host, hostname=hostname, user=remote_user, port=port,
        options=options, accumulated=accumulated, shadowed=shadowed,
        conditional=conditional, matched_blocks=matched, findings=[],
        forwards=forwards)
    eff.findings = _findings_for(config, eff, local_user=local,
                                 check_files=check_files)

    # ProxyJump vs ProxyCommand: whichever ssh saw first wins.
    jump_entry = options.get("proxyjump")
    cmd_entry = options.get("proxycommand")
    if jump_entry and cmd_entry:
        winner = "ProxyJump" if jump_entry.order < cmd_entry.order \
            else "ProxyCommand"
        eff.findings.append(Finding(
            "note",
            "both ProxyJump and ProxyCommand are set; ssh uses the first "
            "one it saw (%s) and ignores the other" % winner,
            (cmd_entry if winner == "ProxyJump" else jump_entry).source))
        if winner == "ProxyCommand":
            jump_entry = None
    if jump_entry:
        eff.jump_hops = parse_proxy_jump(jump_entry.value)
        for hop in eff.jump_hops:
            if hop.host in _visited or hop.host == host:
                eff.findings.append(Finding(
                    "error",
                    "ProxyJump cycle: %s jumps through itself" % hop.host,
                    jump_entry.source))
                continue
            eff.jump_chain.append(resolve(
                config, hop.host, user=hop.user, local_user=local,
                check_files=check_files, _visited=_visited + (host,)))
    return eff


def _safe_local_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER", "user")


# --------------------------------------------------------------------------
# Findings (warnings)
# --------------------------------------------------------------------------

def _expand_path(eff: Effective, value: str, local_user: str) -> str:
    return expand_tokens(value, host=eff.host, hostname=eff.hostname,
                         remote_user=eff.user, port=eff.port,
                         local_user=local_user)


def _entry_findings(entry: Entry, ignore_patterns: List[str]) -> List[Finding]:
    """Findings that depend only on one entry (unknown keyword, bad value)."""
    out: List[Finding] = []
    kw = entry.keyword
    if kw in REMOVED_KEYWORDS:
        out.append(Finding(
            "error",
            "%s was removed from OpenSSH; modern ssh rejects the whole "
            "config over it" % entry.name, entry.source))
        return out
    if kw not in KNOWN_KEYWORDS:
        if not any(fnmatch.fnmatch(kw, pat.lower())
                   for pat in ignore_patterns):
            out.append(Finding(
                "error",
                "unknown keyword %r -- ssh aborts with \"Bad configuration "
                "option\" (add IgnoreUnknown if it is for another client)"
                % entry.name, entry.source))
        return out
    value = entry.value.strip()
    if kw in BOOL_KEYWORDS and value.lower() not in BOOL_VALUES:
        out.append(Finding(
            "error", "%s expects yes/no, got %r" % (entry.name, value),
            entry.source))
    if kw in INT_KEYWORDS:
        lo, hi = INT_KEYWORDS[kw]
        if not value.isdigit() or int(value) < lo or (hi and int(value) > hi):
            out.append(Finding(
                "error",
                "%s expects a number %s, got %r" % (
                    entry.name,
                    "between %d and %d" % (lo, hi) if hi else ">= %d" % lo,
                    value),
                entry.source))
    if kw == "stricthostkeychecking" and value.lower() not in (
            "yes", "no", "ask", "accept-new", "off", "true", "false"):
        out.append(Finding(
            "error",
            "StrictHostKeyChecking expects yes/no/ask/accept-new, got %r"
            % value, entry.source))
    if kw in ALGO_KEYWORDS:
        for algo in value.lstrip("+-^").split(","):
            algo = algo.strip().lower()
            for weak, why in WEAK_ALGORITHMS:
                if weak == "none":
                    hit = algo == "none"
                elif weak == "des-cbc":
                    hit = algo.startswith("des-") or algo == "des"
                else:
                    hit = weak in algo
                if hit:
                    out.append(Finding(
                        "warning",
                        "%s includes %s -- %s" % (entry.name, algo, why),
                        entry.source))
            if algo == "ssh-rsa":
                out.append(Finding(
                    "note",
                    "%s enables ssh-rsa (SHA-1 signatures); prefer "
                    "rsa-sha2-256/512" % entry.name, entry.source))
    return out


def _ignore_patterns(config: Config) -> List[str]:
    patterns: List[str] = []
    for entry in config.entries:
        if entry.keyword == "ignoreunknown":
            patterns.extend(p.strip() for p in entry.value.split(",")
                            if p.strip())
    return patterns


def _findings_for(config: Config, eff: Effective, *, local_user: str,
                  check_files: bool) -> List[Finding]:
    out: List[Finding] = []
    ignore = _ignore_patterns(config)

    seen_entries = list(eff.options.values())
    for entries in eff.accumulated.values():
        seen_entries.extend(entries)
    for entry in seen_entries:
        out.extend(_entry_findings(entry, ignore))

    def src(keyword: str) -> Optional[Source]:
        entry = eff.options.get(keyword)
        return entry.source if entry else None

    # Host-key checking.
    strict = (eff.get("stricthostkeychecking") or "").strip().lower()
    if strict in ("no", "off", "false"):
        out.append(Finding(
            "warning",
            "StrictHostKeyChecking %s: ssh accepts any host key, so a "
            "man-in-the-middle is undetectable" % strict,
            src("stricthostkeychecking")))
    elif strict == "accept-new":
        out.append(Finding(
            "note",
            "StrictHostKeyChecking accept-new: first connection trusts "
            "whatever key answers (changed keys are still rejected)",
            src("stricthostkeychecking")))
    known_hosts = eff.get("userknownhostsfile") or ""
    if "/dev/null" in known_hosts.split():
        out.append(Finding(
            "warning",
            "UserKnownHostsFile /dev/null: host keys are never saved, so "
            "every connection looks like the first one",
            src("userknownhostsfile")))

    # Agent / X11 forwarding.
    fwd_agent = (eff.get("forwardagent") or "").strip().lower()
    if fwd_agent in ("yes", "true", "on"):
        out.append(Finding(
            "warning",
            "ForwardAgent yes: anyone with root on %s can use your local "
            "agent to log in elsewhere as you" % eff.hostname,
            src("forwardagent")))
    if eff.is_yes("forwardx11trusted"):
        out.append(Finding(
            "warning",
            "ForwardX11Trusted yes: remote X11 clients get full access to "
            "your display (keylogging, screenshots)",
            src("forwardx11trusted")))
    elif eff.is_yes("forwardx11"):
        out.append(Finding(
            "note", "ForwardX11 yes: remote programs can open windows on "
            "your display", src("forwardx11")))

    # Local command execution.
    if eff.get("proxycommand"):
        out.append(Finding(
            "note",
            "ProxyCommand runs a local command on every connect: %s"
            % eff.get("proxycommand"), src("proxycommand")))
    if eff.is_yes("permitlocalcommand") and eff.get("localcommand"):
        out.append(Finding(
            "warning",
            "PermitLocalCommand + LocalCommand: connecting runs this "
            "local command: %s" % eff.get("localcommand"),
            src("localcommand")))

    # Identity files.
    identities = eff.identity_files()
    if eff.is_yes("identitiesonly") and not identities:
        out.append(Finding(
            "warning",
            "IdentitiesOnly yes but no IdentityFile is configured: ssh "
            "will offer no keys from your agent or default files",
            src("identitiesonly")))
    if check_files:
        for entry in identities:
            path = _expand_path(eff, entry.value.strip(), local_user)
            if "%" in path:
                continue
            if not os.path.exists(path):
                out.append(Finding(
                    "warning",
                    "IdentityFile %s does not exist" % entry.value.strip(),
                    entry.source))
            elif os.name == "posix":
                mode = os.stat(path).st_mode
                if mode & 0o077:
                    out.append(Finding(
                        "warning",
                        "IdentityFile %s is readable by group/other "
                        "(mode %o); ssh refuses keys with open permissions"
                        % (entry.value.strip(), mode & 0o777),
                        entry.source))

    # Forwards.
    for fwd in eff.forwards:
        if fwd.exposed:
            out.append(Finding(
                "warning",
                "%sForward listens on %s: anyone on your network can use "
                "this tunnel, not just you"
                % (fwd.kind.capitalize(), fwd.listen), fwd.entry.source))
        if fwd.listen_port is not None and fwd.listen_port == 0 \
                and fwd.kind != "remote":
            out.append(Finding(
                "note", "%sForward port 0: ssh picks a free port and "
                "prints it" % fwd.kind.capitalize(), fwd.entry.source))
    for keyword, kind in (("localforward", "local"),
                          ("remoteforward", "remote"),
                          ("dynamicforward", "dynamic")):
        for entry in eff.accumulated.get(keyword, []):
            if parse_forward(kind, entry) is None:
                out.append(Finding(
                    "error",
                    "cannot parse %s value %r" % (entry.name, entry.value),
                    entry.source))

    # Shadowed options: the classic ssh_config trap.
    for ignored, winner in eff.shadowed:
        if ignored.value.strip() == winner.value.strip():
            continue
        out.append(Finding(
            "warning",
            "%s %s here is ignored: %s %s earlier (%s) already won -- in "
            "ssh_config the FIRST value wins, not the last"
            % (ignored.name, ignored.value, winner.name, winner.value,
               winner.source),
            ignored.source))

    # ControlPath socket length (~104 chars on Linux, 108 hard limit).
    control_path = eff.get("controlpath")
    if control_path:
        expanded = _expand_path(eff, control_path, local_user)
        if "%" not in expanded and len(expanded) > 100:
            out.append(Finding(
                "warning",
                "ControlPath expands to %d characters; Unix socket paths "
                "fail around 104 -- use %%C to shorten it" % len(expanded),
                src("controlpath")))

    if eff.conditional:
        blocks = []
        for entry in eff.conditional:
            for cond in entry.conditions:
                if cond.describe() not in blocks:
                    blocks.append(cond.describe())
        out.append(Finding(
            "note",
            "%d option(s) sit behind %s, which sshlens does not evaluate "
            "(exec is never run); they may also apply"
            % (len(eff.conditional), "; ".join(blocks))))
    return out


def lint(config: Config, *, local_user: Optional[str] = None,
         check_files: bool = True) -> List[Finding]:
    """Whole-file lint: parse findings, per-entry problems, structural
    traps, plus every alias's resolution findings (deduplicated)."""
    out: List[Finding] = list(config.findings)
    ignore = _ignore_patterns(config)
    for entry in config.entries:
        out.extend(_entry_findings(entry, ignore))

    # Host * before specific blocks shadows them (first value wins).
    blocks = config.host_blocks
    for i, block in enumerate(blocks):
        if block.patterns == ["*"] and i < len(blocks) - 1:
            later = [b for b in blocks[i + 1:] if b.patterns != ["*"]]
            if later:
                out.append(Finding(
                    "warning",
                    "Host * is not last: options here win over the %d "
                    "specific block(s) below it (first value wins in "
                    "ssh_config) -- move Host * to the end" % len(later),
                    block.source))

    # Duplicate literal aliases merge silently.
    seen: Dict[str, Source] = {}
    for block in blocks:
        for pat in block.patterns:
            if pat.startswith("!") or "*" in pat or "?" in pat:
                continue
            if pat in seen:
                out.append(Finding(
                    "note",
                    "Host %s is defined again (first at %s); ssh merges "
                    "both blocks, first value wins" % (pat, seen[pat]),
                    block.source))
            else:
                seen[pat] = block.source

    # Per-alias findings, deduplicated against what we already have.
    keys = {(f.severity, f.message, str(f.source)) for f in out}
    for alias in config.aliases():
        eff = resolve(config, alias, local_user=local_user,
                      check_files=check_files)
        for finding in eff.findings:
            key = (finding.severity, finding.message, str(finding.source))
            if key not in keys:
                keys.add(key)
                out.append(finding)
    return out


def worst_severity(findings: Sequence[Finding]) -> Optional[str]:
    for severity in ("error", "warning", "note"):
        if any(f.severity == severity for f in findings):
            return severity
    return None
