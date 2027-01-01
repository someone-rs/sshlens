# sshlens

[![tests](https://github.com/someone-rs/sshlens/actions/workflows/test.yml/badge.svg)](https://github.com/someone-rs/sshlens/actions/workflows/test.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Explain what `ssh` will actually do for a host** — the effective config
after `Host` / `Match` / `Include` resolution, the options that were
silently *shadowed*, the jump chain, the forwards, and the security
footguns. The config is read, never run: `Match exec` is reported, not
executed.

Everyone who maintains an `~/.ssh/config` has been bitten by its one
bizarre rule: **the first obtained value wins**, the exact opposite of
almost every other config format. Put `Host *` at the top with a `Port`,
and the `Port 2222` in your specific block below is dead text — `ssh`
connects to the wrong port and tells you nothing. `sshlens` shows you
that, with file and line numbers for every value.

## Quickstart

```console
$ pip install sshlens        # or: pipx install sshlens
$ sshlens prod-web           # explain one host (default file ~/.ssh/config)
$ sshlens list               # every alias, resolved
$ sshlens check              # lint the whole config; exit 1 on warnings
```

No dependencies, Python 3.9+, works offline.

## Example

Given this config ([`demo/config`](demo/config) in this repo):

```console
$ sshlens -F demo/config list
bastion   ops@bastion.example.com:22, 1 key
prod-web  deploy@203.0.113.10:2222, via bastion, 1 key, 1 forward, ⚠ 1 warning
prod-api  deploy@203.0.113.10:2222, via bastion, 1 key, 1 forward, ⚠ 1 warning

$ sshlens -F demo/config prod-web
prod-web  →  deploy@203.0.113.10:2222
via: bastion (ops@bastion.example.com:22) → 203.0.113.10
matched: Host prod-web prod-api (demo/config:8), Host * (demo/config:22)

Connection:
  HostName                   203.0.113.10  — connect to 203.0.113.10 (the name you type is just an alias)  (demo/config:9)
  User                       deploy  (demo/config:10)
  Port                       2222  (demo/config:11)
  ProxyJump                  bastion  — hop through bastion first  (demo/config:12)
  ConnectTimeout             10  — give up connecting after 10s  (demo/config:24)
Authentication:
  IdentityFile               ~/.ssh/prod_key  (demo/config:13)
  IdentitiesOnly             yes  — only the IdentityFile keys below are offered  (demo/config:14)
Forwarding:
  ForwardAgent               yes  — your local ssh-agent is available on the server  (demo/config:16)
  LocalForward               8080 db.internal:5432  — 8080 -> db.internal:5432 (through the server)  (demo/config:15)
Session:
  ServerAliveInterval        60  — send a keepalive every 60s of silence  (demo/config:23)

Findings:
  ⚠ ForwardAgent yes: anyone with root on 203.0.113.10 can use your local agent to log in elsewhere as you  (demo/config:16)
```

And the classic trap, caught:

```console
$ cat config
Host *
    Port 2200
Host web
    HostName web.example.com
    Port 2222
$ sshlens -F config web --brief --check --local-user you
web → you@web.example.com:2200, ⚠ 1 warning     # not 2222!
$ sshlens -F config check
  ⚠ Host * is not last: options here win over the 1 specific block(s) below it (first value wins in ssh_config) -- move Host * to the end  (config:1)
  ⚠ Port 2222 here is ignored: Port 2200 earlier (config:2) already won -- in ssh_config the FIRST value wins, not the last  (config:5)
```

(Resolution is cross-checked against `ssh -G` in development — same
effective values, plus the *why*.)

## What it checks

- **Shadowed options** — values in matching blocks that lost to an
  earlier value, and `Host *` blocks that aren't last.
- **Host-key checking** — `StrictHostKeyChecking no`, `accept-new`,
  `UserKnownHostsFile /dev/null`.
- **Forwarding risks** — `ForwardAgent yes`, `ForwardX11Trusted`,
  forwards bound to `0.0.0.0` (anyone on your network can use the tunnel).
- **Local command execution** — `ProxyCommand`,
  `PermitLocalCommand` + `LocalCommand`.
- **Identity files** — configured keys that don't exist, or whose
  permissions are too open for ssh to accept; `IdentitiesOnly yes` with
  no key configured.
- **Broken configs** — unknown keywords (ssh aborts with
  *"Bad configuration option"*; `IgnoreUnknown` is honoured), removed
  keywords like `Protocol`, invalid ports/booleans, unparseable
  forwards, `ProxyJump` cycles, over-long `ControlPath` sockets.
- **Weak algorithms** — `arcfour`, `3des`, `hmac-md5`,
  `diffie-hellman-group1`, `ssh-dss`, … in `Ciphers`/`MACs`/
  `KexAlgorithms` and friends.
- **Duplicate aliases** that silently merge, `Include` cycles and
  includes that match nothing.

## How resolution works

- `Host` patterns (`*`, `?`, `!negation`, multiple aliases per block),
  global options before the first block, case-insensitive keywords,
  `Keyword=value` and `Keyword value`, quoted values, trailing comments.
- `Include` with globs, `~`, relative paths — including includes nested
  inside `Host`/`Match` blocks, which stay conditional.
- `Match` criteria that can be decided offline: `all`, `user`,
  `localuser`, `host`, `originalhost`, `final`, `canonical` (with
  `CanonicalizeHostname`). `exec`, `tagged`, `command`, `sessiontype`
  and `localnetwork` are **never guessed** — options behind them are
  listed as conditional.
- First-value-wins, with the accumulating exceptions OpenSSH has:
  `IdentityFile`, `CertificateFile`, `LocalForward`, `RemoteForward`,
  `DynamicForward`, `SendEnv`, `SetEnv`, `PermitOpen`.
- `ProxyJump` chains are resolved hop by hop through the same config
  (with cycle detection); if both `ProxyJump` and `ProxyCommand` are
  set, the first one ssh saw is the one reported as active.
- Token expansion (`%h`, `%n`, `%r`, `%p`, `%u`, `%d`, `%%`) where it
  matters for paths and hostnames.

## Usage

```
sshlens [HOST]            explain a host (bare name = explain)
sshlens list              every literal Host alias, resolved
sshlens check [HOST]      lint the whole config, or one host
```

| Flag | Meaning |
|---|---|
| `-F, --file FILE` | config file, repeatable (default `~/.ssh/config`; `-` = stdin) |
| `--system` | also read `/etc/ssh/ssh_config` at lower precedence, like ssh |
| `--user USER` | remote user, as in `ssh -l USER` (affects `Match user`) |
| `--local-user USER` | local user for `Match localuser` / `%u` |
| `--brief` | one-line summary per host |
| `--json` | machine-readable output (options, shadowed, forwards, jump chain, findings) |
| `--check` | exit 1 if any warning/error — CI gate for a dotfiles repo |
| `--no-file-check` | don't stat `IdentityFile` paths |

Exit codes: `0` ok, `1` warnings found under `--check`/`check`,
`2` usage or unreadable config.

Gate your dotfiles repo on it:

```yaml
- run: pipx run sshlens -F .ssh/config check --no-file-check
```

## Library use

```python
from sshlens import parse_config, resolve, lint

config = parse_config(["~/.ssh/config"])
eff = resolve(config, "prod-web")
print(eff.target)                       # deploy@203.0.113.10:2222
print(eff.get("proxyjump"))             # bastion
print([f.message for f in eff.findings])
print(config.aliases())                 # ['bastion', 'prod-web', ...]
```

## Limitations

- `Match host` is evaluated against the `HostName` from global/`Host`
  blocks (canonicalization via DNS is not performed), and `Match user`
  against `--user`, else the configured `User`, else your local user —
  the same inputs ssh starts from, minus DNS.
- `CanonicalizeHostname` CNAME chasing, `KnownHostsCommand` output and
  agent contents are out of scope: this explains the *config*, it does
  not connect to anything.

## Development

```console
$ pip install pytest
$ python -m pytest -q     # 50 tests
$ sh demo/demo.sh         # the example above, live
```

MIT licensed. Issues and PRs welcome.
