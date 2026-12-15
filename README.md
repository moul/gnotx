# gnotx

A drop-in for `gnokey maketx` that fills in what the command left out: measured gas, the chain id, the key, and a working RPC endpoint.

> [!WARNING]
> **Personal tool, not audited.** Use it if and only if you know it is good for you.

gnotx never sees a private key. It measures, composes, and then runs `gnokey`, which signs with its usual password prompt.

## Install

```sh
go install github.com/moul/gnotx@latest
```

`gnokey` must be on your `PATH` (v1.7.1 or newer for chains running gno v1.7.1+, such as `onyx-1`).

## Drop-in usage

Replace `gnokey` by `gnotx` in a `maketx` command:

```sh
gnokey maketx call -pkgpath gno.land/r/demo/foo -func Bar -args 1 \
  -gas-wanted 2000000 -gas-fee 2000ugnot -broadcast \
  -chainid onyx-1 -remote https://rpc.onyx.testnets.gno.land:443 mykey

gnotx  maketx call -pkgpath gno.land/r/demo/foo -func Bar -args 1 \
  -gas-wanted 2000000 -gas-fee 2000ugnot -broadcast \
  -chainid onyx-1 -remote https://rpc.onyx.testnets.gno.land:443 mykey
```

Every `gnokey maketx call|send|addpkg|run` flag keeps its name and meaning, and an unknown flag goes to gnokey untouched. When nothing needs fixing, gnokey receives the command exactly as typed. Or drop what you would rather not type:

```sh
gnotx maketx call -pkgpath gno.land/r/demo/foo -func Bar -args 1 -broadcast -chainid onyx-1 mykey
gnotx gno.land/r/demo/foo.Bar -args 1 -broadcast -chainid onyx-1   # same, key from $GNOTX_KEY
```

Add `-print` to see the resolved gnokey command without running it, or `-n` to measure and stop.

## What it fills in

| | |
|---|---|
| **Gas, measured** | Absent `-gas-wanted` / `-gas-fee` come from a simulation of the transaction (150% of gas used; fee at 10x the ante floor, as a ratio of gas wanted). An explicit `-gas-wanted` below what the simulation used is replaced with a warning; `-keep-gas` keeps yours. `addpkg` and `run` carry code, so they are measured by a signed `-simulate only` pass that is never broadcast. |
| **Chain id, inferred** | From the built-in table when `-remote` is a known endpoint, else from the node's `/status`. |
| **Key by g1 address** | The key may be a name or a g1 address; an address found in your keybase is replaced by its name. With no key at all: `$GNOTX_KEY`, then the config, then the only key in the keybase. |
| **RPC fallback, per chain** | `-remote` is the preferred endpoint, not the only one. On 429, 403, 5xx or a dead connection gnotx backs off (1s, 2s, 4s, max 8s) and moves to the next endpoint for that chain. A gnokey run is retried elsewhere only when nothing can have landed; an ambiguous broadcast failure stops and says so. |
| **Config and env** | Endpoints come from the built-in table, then the config file, then the environment, each layer replacing the one below. |

Built-in endpoints:

| chain | endpoints |
|---|---|
| `gnoland-1` | `https://rpc.gno.land:443`, `https://rpc.onbloc.xyz:443` |
| `onyx-1` | `https://rpc.onyx.testnets.gno.land:443`, `https://onyx.rpc.onbloc.xyz:443` |

**Private tier.** The table also lists the owner's own nodes, on tailnet addresses nobody else can route. With no `-remote`, no `GNOTX_RPCS_<CHAINID>` and no config list, gnotx asks each one for `/status` in parallel, 300 ms for the whole round, once per run.
One is used, ahead of the public endpoints, only if it serves the expected chain id, is not catching up, and its latest block is under 2 minutes old; `-n` names any it skipped and why.
Off the tailnet that costs at most 300 ms; `GNOTX_PRIVATE=0` skips the probe entirely.

```toml
# $XDG_CONFIG_HOME/gnotx/config.toml (or $GNOTX_CONFIG)
key     = "mykey"   # signer when the command names none
chainid = "onyx-1"  # chain when the command names neither -chainid nor -remote
[rpcs]
"onyx-1" = ["https://rpc.onyx.testnets.gno.land:443", "https://onyx.rpc.onbloc.xyz:443"]
```

```sh
GNOTX_KEY=mykey GNOTX_CHAINID=onyx-1 GNOTX_RPCS_ONYX_1=https://a:443,https://b:443 gnotx maketx ...
```

## Short verbs

**Short verbs always broadcast, and without -chain, GNOTX_CHAINID or a config they target mainnet (gnoland-1).** Pass -chain onyx to stay on the testnet, or -n to only print.

```sh
gnotx send   -to g1... -amount 5 -chain onyx                       # 5 GNOT, or 5000000ugnot
gnotx call   -pkgpath gno.land/r/demo/foo -func Bar -args 1 -chain onyx
gnotx addpkg -pkgpath gno.land/r/demo/thing -pkgdir ./thing -chain onyx
```

A lone first argument is read by its shape: a realm path is a `call`, a g1 address a `send`, a `.gno` file a `run`, a directory an `addpkg`.

Shared flags: `-key`, `-chain`, `-home` (another keybase), `-password-file` (fed to gnokey on stdin, never argv), `-margin`, `-fee-pct`, `-print`, `-n`. After an `addpkg` on a chain whose `code_submission_policy` is `inert`, gnotx says the package is parked and watches until an approver enables it.

`gnotx -h` and `gnotx maketx -h` list everything.

## License

Apache-2.0
