# Tidecoin v1.0.1 Release Notes

Tidecoin 1.0.1 adds PQHD master seed export, fixes a duplicate wallet open
in the GUI and improves encrypted backup recovery guidance. The wallet
format, network protocol and consensus rules are unchanged.

[Downloads and release history](https://github.com/tidecoin/tidecoin/releases) ·
[Changelog](../CHANGELOG.md) · [Report a bug](https://github.com/tidecoin/tidecoin/issues)

## Upgrading from v1.0.0

Back up your wallets, shut down Tidecoin completely and replace the
executables. Upgrading from v1.0.0 requires no wallet migration, reindex or
routine rescan. The recovery steps below apply when restoring a backup.

Mainnet AuxPoW remains disabled. Testnet activation remains at height 1,000.

### Testnet restart

Nodes already on the v1.0.0 testnet can continue with their existing data.
If you are upgrading from a legacy release, read the
[v1.0.0 upgrade instructions](https://github.com/tidecoin/tidecoin/blob/v1.0.0/doc/release-notes.md#how-to-upgrade),
including the instructions for the earlier testnet restart.

## Exporting a PQHD master seed

The new [`exportpqhdseed` RPC](pq-rpc.md#exportpqhdseed) exports one seed
selected by its ID from `listpqhdseeds`. It works with `importpqhdseed`.
Encrypted wallets must be unlocked first.

**The result is a plaintext secret.** Review which clients have wallet RPC
access before upgrading. Keep using `backupwallet` for complete backups.
One seed does not include other seeds, descriptors or separately imported keys.

## Restoring an encrypted wallet

A locked wallet can recognize payments only to addresses it already knows.
If the original wallet issued addresses beyond the backup's cached range,
the initial scan can miss payments. Unlocking refills active address pools
but does not search earlier blocks.

The GUI's **Restore Wallet** action and the `restorewallet` RPC now warn
about this limitation. Save the suggested block height. The warning appears
during an explicit restore and does not repeat when the wallet is reopened.
If you already restored a backup with v1.0.0, the same guidance applies.

**Before requesting an address or sending a payment**, follow the
[encrypted wallet recovery guide](managing-wallets.md#17-recovering-payments-after-restoring-an-encrypted-wallet).
An incomplete recovery can cause the wallet to issue a previously paid
address again.

- Unlock with `walletpassphrase`. If you issued at least a full pool of
  addresses on any branch or are unsure how many you issued, use
  `keypoolrefill` as described in the guide before scanning.
- Run `rescanblockchain` from the suggested height. If an earlier recovery
  was unfinished, use the original backup for both the starting height and
  the address count. If the height is uncertain, omit it to scan from
  genesis. Use a node that has the required blocks.
- Follow the guide if the address range grows during the scan or you have
  inactive descriptors. Lock the wallet again with `walletlock` when done.

The scan and address allocation rules are unchanged. A correct balance
alone cannot confirm recovery. The blockchain cannot identify addresses
that were assigned but never paid. Services that assign addresses to
customers should check their issuance records before resuming assignments.

## Wallet creation in the GUI

The GUI shows progress while preparing addresses for a new encrypted wallet.
If an **Open Wallet** request was queued during creation, the GUI selects
the newly loaded wallet instead of trying to open its database twice.
A genuine database lock error is still reported.

## PQHD cache validation

A wallet can sometimes open with a database warning or a request to rescan.
Tidecoin now checks the cached PQHD keys in these cases as it does on a
clean load. An unencrypted wallet whose cached keys disagree with its seed
is refused. An encrypted wallet checks the keys against its seed when
unlocked. If the check fails, preserve the original wallet file and use
a known-good backup. The check does not repair the file.

## Payments with many inputs

The [wallet guide](managing-wallets.md#payments-with-many-inputs) gives
approximate input counts for Falcon-512 payments and explains how to split
large payments and sweeps. Transaction weight limits are unchanged.
