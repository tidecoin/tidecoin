# Tidecoin-Specific RPC Commands

This document covers RPC commands that are specific to Tidecoin extensions, in
particular AuxPoW merge-mining flows and PQHD wallet policy/seed management.

## Overview

| Command | Scope | Purpose |
| --- | --- | --- |
| `createauxblock` | Node RPC (`mining`) | Create an AuxPoW candidate block for merge-mining. |
| `submitauxblock` | Node RPC (`mining`) | Submit solved AuxPoW for a previously created candidate. |
| `getauxblock` | Wallet RPC (`wallet`) | Wallet-assisted create/submit flow for merge-mining. |
| `setpqhdpolicy` | Wallet RPC (`wallet`) | Set default PQ scheme policy for receive/change addresses. |
| `listpqhdseeds` | Wallet RPC (`wallet`) | List PQHD seeds tracked by the wallet. |
| `createpqhdseed` | Wallet RPC (`wallet`) | Generate and save a random 32-byte PQHD seed, returning only its ID. |
| [`exportpqhdseed`](#exportpqhdseed) | Wallet RPC (`wallet`) | Export one PQHD master seed by ID for use with `importpqhdseed`. |
| `importpqhdseed` | Wallet RPC (`wallet`) | Import a 32-byte PQHD master seed. |
| `setpqhdseed` | Wallet RPC (`wallet`) | Select default PQHD seed ids for receive/change derivation. |
| `removepqhdseed` | Wallet RPC (`wallet`) | Remove a non-default, unreferenced PQHD seed. |

## AuxPoW RPCs

### `createauxblock`

Create a merge-mining candidate with a specified payout address.

```bash
tidecoin-cli createauxblock "<tidecoin_address>"
```

Example:

```bash
tidecoin-cli createauxblock "tTidecoinAddressHere"
```

Notes:

- Fails if node is disconnected or in IBD (except `-regtest`/on-demand mining).
- Fails before AuxPoW activation height.
- Returns object fields including `hash`, `chainid`, `previousblockhash`,
  `coinbasevalue`, `bits`, `height`.

### `submitauxblock`

Submit solved auxpow for a candidate from `createauxblock`.

```bash
tidecoin-cli submitauxblock "<block_hash>" "<auxpow_hex>"
```

Example:

```bash
tidecoin-cli submitauxblock \
  "0000000000000000000000000000000000000000000000000000000000000000" \
  "<serialized_auxpow_hex>"
```

Returns `true` if accepted, otherwise `false`.

### `getauxblock`

Wallet-assisted AuxPoW flow.

- Without arguments: create candidate block using a wallet-derived coinbase
  payout script.
- With `hash` and `auxpow`: submit solved auxpow.

Create:

```bash
tidecoin-cli -rpcwallet="<wallet>" getauxblock
```

Submit:

```bash
tidecoin-cli -rpcwallet="<wallet>" getauxblock "<block_hash>" "<auxpow_hex>"
```

Notes:

- Requires a loaded wallet with private keys enabled.
- On successful submit, the wallet rotates mining key state for the candidate.

## PQHD Wallet RPCs

`setpqhdpolicy` and `setpqhdseed`, like `getnewaddress` and
`getrawchangeaddress`, wait for wallet notifications to catch up to the chain
observed when the request begins before applying height-dependent rules. A later
reorg can still change which outputs are eligible.

### `setpqhdpolicy`

Set default PQ scheme for new receive/change addresses.

```bash
tidecoin-cli -rpcwallet="<wallet>" setpqhdpolicy "<receive_scheme>" "<change_scheme>"
```

Examples:

```bash
tidecoin-cli -rpcwallet="<wallet>" setpqhdpolicy "falcon-512" "falcon-512"
tidecoin-cli -rpcwallet="<wallet>" setpqhdpolicy "mldsa65" "mldsa65"
```

Accepted scheme inputs:

- Name forms such as `falcon-512`, `falcon1024`, `mldsa44`, `mldsa65`,
  `mldsa87`
- Numeric scheme prefix byte (0-255) for a known Tidecoin PQ scheme

Returns selected scheme ids and names.

At least one scheme must be supplied. An omitted scheme keeps its current value,
but the command reapplies policy defaults to **both receive and change descriptor
bindings**, even when the supplied scheme is already selected. This can replace
custom active bindings, including imported descriptors, as the source of new
addresses. Previously registered descriptors remain in the wallet, and their
funds remain tracked and spendable with the existing keys. No coins are moved.
To use a custom descriptor for new addresses again, reactivate it with
`importdescriptors` after setting the policy.

The command can succeed while locked if all required policy descriptors already
exist. Creating missing descriptors requires unlocking an encrypted wallet;
otherwise the call fails with `RPC_WALLET_UNLOCK_NEEDED` (`-13`). A failed update
leaves the previous policy and active bindings in place.

### `listpqhdseeds`

List PQHD seeds known to the wallet.

```bash
tidecoin-cli -rpcwallet="<wallet>" listpqhdseeds
```

Each entry contains:

- `seed_id` (hex)
- `created_at` (timestamp)
- `encrypted` (bool)
- `default_receive` (bool)
- `default_change` (bool)

### `createpqhdseed`

Generate a new seed inside the wallet and save it before returning its identifier.
This command takes no arguments and never returns the seed bytes.

```bash
tidecoin-cli -rpcwallet="<wallet>" createpqhdseed
```

The result contains only `seed_id`. Existing receive/change defaults and active
descriptors are unchanged. To select the saved seed, pass that ID to
`setpqhdseed`, then make a new wallet backup. Earlier backups do not contain it.
If selection fails, the seed remains saved; retry with the same ID after fixing
the error. Selecting it does not move coins or remove older descriptors.

In a wallet with no PQHD policy, the first seed initializes one, as an import
would; generation itself does not create active descriptors. `setpqhdseed`
provisions them immediately, and normal load/unlock reconciliation can also
provision them later. An encrypted wallet must be unlocked (`-13`). Wallets with
private keys disabled, including external-signer wallets, reject local generation
(`-4`). Failed writes or commits return an error without publishing a new seed.

This is also the recovery path after a failed replacement-seed setup during
encryption: resolve the write error, unlock the saved wallet, generate and select
a fresh seed, then back up. If encrypted `createwallet` initialization failed,
first load the retained blank file with `loadwallet`. See
[PQHD storage and state](design/pqhd.md#9-wallet-storage-and-state).

Encrypting a blank wallet does not generate a seed or descriptors. Any saved
seed and policy are retained; unlocking again in that session does not itself
provision a freshly seeded blank wallet. To initialize addresses, unlock with
`walletpassphrase`, create or import a seed if needed, then use `setpqhdseed` or
reapply the existing policy with `setpqhdpolicy`. These explicit operations
provision the eligible descriptors without requiring a reload. Make a new backup
after encryption and after adding or selecting a new seed. First encryption of
a non-blank wallet instead performs replacement-seed setup, as described above.

### `exportpqhdseed`

**The result is a plaintext secret.** Anyone with it can derive the private
keys for that seed. Use a trusted local machine and a private terminal.
Keep the output out of logs, screenshots, chat and shell history. Store it
securely offline. Changing the wallet passphrase cannot revoke an export.

Run `listpqhdseeds` and choose the exact `seed_id` you need. Replace
`<seed_id>` below with that identifier. For an encrypted wallet, enter the
passphrase at the prompt and lock the wallet again after export. Skip the
unlock and lock commands for an unencrypted wallet.

```bash
tidecoin-cli -rpcwallet="wallet-01" listpqhdseeds
tidecoin-cli -rpcwallet="wallet-01" -stdinwalletpassphrase walletpassphrase 120
tidecoin-cli -rpcwallet="wallet-01" exportpqhdseed "<seed_id>"
tidecoin-cli -rpcwallet="wallet-01" walletlock
```

The RPC returns a single string containing the 32 seed bytes as 64 lowercase
hexadecimal characters. The ID has the same length but cannot restore the
seed. Export accepts historical and nondefault IDs. It leaves the wallet's
address indexes, defaults and unlock deadline unchanged.

Anyone with permission to call this RPC can export seeds while the wallet
is unlocked. If a service only needs public wallet data, restrict its
[RPC access](JSON-RPC-interface.md) or use a watch-only wallet.

| Error | Meaning |
|---|---|
| `-8` | The ID must be exactly 64 hexadecimal characters. |
| `-13` | Unlock the encrypted wallet first. |
| `-4` | The seed is unknown or unavailable, or the wallet is watch-only or uses an external signer. |

Use `backupwallet` for a complete wallet backup. A wallet can have several
seeds, including older ones still needed to spend funds. For a manual
rebuild, preserve every required seed, descriptor, range, next index,
timestamp and separately imported key. See [seed and descriptor
recovery](design/pqhd.md#124-seed-and-descriptor-recovery).

### `importpqhdseed`

Import a 32-byte PQHD master seed (idempotent for existing seeds).
Use the 64 hexadecimal characters from `exportpqhdseed` or your own private
backup. Use `-stdin` to avoid putting the secret in shell history or the
process argument list. Supply one line followed by EOF. Interactive input
may be visible on screen. Unlock the destination wallet first if encrypted.

```bash
tidecoin-cli -rpcwallet="restored-wallet" -stdin importpqhdseed
```

Check that the returned `seed_id` matches the original. The `inserted` flag
reports whether the wallet added a new seed record. Importing the seed alone
does not restore historical addresses or scan for payments.

### `setpqhdseed`

Set default receive/change seed ids for PQHD derivation policy.

```bash
tidecoin-cli -rpcwallet="<wallet>" setpqhdseed "<receive_seed_id>" "<change_seed_id>"
```

If `change_seed_id` is omitted, receive seed id is used for both.

The command reapplies policy defaults to **both receive and change descriptor
bindings**, even when the supplied seed ids are already selected. This can
replace custom active bindings, including imported descriptors, as the source of
new addresses. Older seeds and descriptors remain in the wallet, and their funds
remain tracked and spendable with the existing keys. No coins are moved. To use
a custom descriptor for new addresses again, reactivate it with
`importdescriptors` after selecting the policy seeds.

The command can succeed while locked if all required policy descriptors already
exist. Creating missing descriptors requires unlocking an encrypted wallet;
otherwise the call fails with `RPC_WALLET_UNLOCK_NEEDED` (`-13`). A failed update
leaves the previous policy and active bindings in place.

### `removepqhdseed`

Remove a seed that is not default and not referenced by wallet descriptors.
An encrypted wallet must be unlocked. The removed seed cannot be recovered
from this wallet afterwards.

```bash
tidecoin-cli -rpcwallet="<wallet>" removepqhdseed "<seed_id>"
```

Returns removed `seed_id` and `removed=true` on success.

## Related RPC Options

These are not separate commands, but Tidecoin-specific options on existing RPCs:

- `getaddressinfo` option `include_pqhd_origin`
- `walletprocesspsbt` option `include_pqhd_origins`

Use `help <command>` for full argument and result schemas.
