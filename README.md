# btcx

Shared Rust wallet stack for **BTCX (Bitcoin PoCX)** applications — extracted
from [satchel](https://github.com/PoC-Consortium/satchel)'s `libswap` so that
Satchel, Phoenix (desktop + mobile), and headless tools maintain one wallet
implementation. Companion workspace to
[pocx](https://github.com/PoC-Consortium/pocx), which bundles the coin-agnostic
consensus-framework crates the same way.

Naming: bare *PoCX* names the consensus framework (`pocx_miner`,
`pocx_plotter`, …); the `-btcx` suffix marks Bitcoin-family infrastructure for
the BTCX chain, like [electrs-btcx](https://github.com/PoC-Consortium/electrs-btcx)
and [bindex-btcx](https://github.com/PoC-Consortium/bindex-btcx). Those two
stay separate repos (they track upstream romanz remotes); this workspace is
greenfield crates only.

## Crates

Two groups, in one workspace so a single revision pins both.

**The wallet stack** — mechanisms for any Bitcoin-family chain. These crates
define no coin and know nothing about swaps; they work on whatever
`ChainParams` they are handed.

| Crate | Contents |
|---|---|
| `chain-params` | The `ChainParams` type, block-header layouts and hashing (80-byte Bitcoin, 286-byte Bitcoin PoCX), bech32/bech32m address encode/parse + base58check legacy P2PKH/P2SH parse |
| `chain-keys` | BIP39 seed → BIP-84 / BIP-86 descriptors at a caller-supplied coin type |
| `seedstore` | Seed-at-rest: scrypt + ChaCha20Poly1305 (passphrase), OS keyring behind a desktop-only feature |
| `chain-electrum` | Electrum connection manager: server list/failover/health, scripthash subscriptions, raw-header fetch, background sync worker producing BDK updates |
| `chain-wallet` | BDK wallet: create/restore, send/receive, history, RBF/sweep/CPFP, fee estimation, sqlite persistence; swap-funding primitives behind the `swap-support` feature |

**The BTCX definition** — the facts of one coin.

| Crate | Contents |
|---|---|
| `params-btcx` | BTCX mainnet/testnet/regtest `ChainParams` values and the BTCX BIP-32 coin type (`0x504F4358`, SLIP-44 1347371864; `1'` on test networks) |

What belongs where:

- A mechanism any Bitcoin-family chain could use goes into the wallet stack.
- A fact about BTCX goes into `params-btcx`.
- The definition of any other coin, and anything about swapping, belongs to
  the application that needs it (Satchel), not here.

All crates build on **stock, unforked** BDK / rust-bitcoin — the 286-byte
header rule is a header layout in `chain-params` and is applied at the
Electrum boundary.

## Consumers

- **satchel / pactd** — swap engine (`libswap`) builds on `chain-wallet` with
  `swap-support`, and adds its own coin registry and the other coins'
  definitions
- **phoenix-pocx** — Tauri commands over `chain-wallet` + `params-btcx` for the mobile wallet
  and desktop nodeless mode

Extracted at satchel `fa169fc` (post v0.1.0-rc12). See
`../MIGRATION-PLAN.md` (local) for the full migration plan.

## Feature `legacy-chains`

Off by default. Adds two mechanisms for chains without SegWit or with merged
mining, on `chain-params`, `chain-keys`, `chain-electrum` and `chain-wallet`:

- `HeaderFormat::AuxPow` — headers that carry a variable-length merged-mining
  proof after the 80-byte base (Dogecoin family).
- `DescriptorKind::Bip44` — a legacy P2PKH wallet (`pkh(.../44'/coin'/0'/…)`).

Always available, and inert for chains that do not set them: base58
addresses (`p2pkh_address`, `p2sh_address`, base58-only chains with an empty
HRP) and `ChainParams::dust_floor_sat`, which the wallet honours when it
builds, sweeps or bumps a transaction.
