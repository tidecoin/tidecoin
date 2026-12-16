# Managing the Wallet

## 1. Backing Up and Restoring The Wallet

### 1.1 Creating the Wallet

Tidecoin does not create a default wallet automatically.
Wallets can be created with the `createwallet` RPC or with the `Create wallet` GUI menu item.

In the GUI, the `Create a new wallet` button is displayed on the main screen when there is no wallet loaded. Alternatively, there is the option `File` ->`Create wallet`.

The following command, for example, creates a descriptor wallet. More information about this command may be found by running `tidecoin-cli help createwallet`.

```
$ tidecoin-cli createwallet "wallet-01"
```

`tidecoin rpc` can also be used as a newer alternative for named RPC calls.

By default, wallets are created in the `wallets` folder of the data directory, which varies by operating system, as shown below. The user can change the default by using the `-datadir` or `-walletdir` initialization parameters.

| Operating System | Default wallet directory                                    |
| -----------------|:------------------------------------------------------------|
| Linux            | `/home/<user>/.tidecoin/wallets`                             |
| Windows          | `C:\Users\<user>\AppData\Local\Tidecoin\wallets`             |
| macOS            | `/Users/<user>/Library/Application Support/Tidecoin/wallets` |

On Windows, Tidecoin also supports a legacy data directory at
`C:\Users\<user>\AppData\Roaming\Tidecoin` and will keep using it if it already exists.

### 1.2 Encrypting the Wallet

The `wallet.dat` file is not encrypted by default and is, therefore, vulnerable if an attacker gains access to the device where the wallet or the backups are stored.

Wallet encryption may prevent unauthorized access. However, this significantly increases the risk of losing coins due to forgotten passphrases. There is no way to recover a passphrase. This tradeoff should be well thought out by the user.

Wallet encryption may also not protect against more sophisticated attacks. An attacker can, for example, obtain the password by installing a keylogger on the user's machine.

Make a new wallet backup after encryption. Successful encryption of a non-blank
wallet sets up a fresh PQHD seed and default descriptors for future addresses;
existing keys and descriptors remain available for earlier addresses. A backup
made before this setup does not contain the new seed. Encrypting a blank wallet
does not generate a seed or descriptors; any existing seed and policy are retained.

If encryption succeeds but replacement-seed setup fails, the error says that the
wallet is encrypted and locked and that its existing active descriptors remain
in use. No replacement seed was installed. Follow the
[PQHD recovery instructions](pq-rpc.md#createpqhdseed) after resolving the write
error, then make a new backup.

Changing the passphrase does not replace the existing seeds or keys. Back up
after the change to save the new encryption settings. Earlier encrypted backups
still use their original passphrase, and earlier unencrypted backups remain
unencrypted. Those backups retain their old keys; they do not become useless.
Keep them until you have verified the new backup.

The wallet's private key may be encrypted with the following command:

```
$ tidecoin-cli -rpcwallet="wallet-01" encryptwallet "passphrase"
```

Once encrypted, the passphrase can be changed with the `walletpassphrasechange` command.

```
$ tidecoin-cli -rpcwallet="wallet-01" walletpassphrasechange "oldpassphrase" "newpassphrase"
```

The argument passed to `-rpcwallet` is the name of the wallet to be encrypted.

Wallet encryption protects PQHD seeds and private keys. Other wallet
information, such as transactions, remains visible.

The wallet's private key can also be encrypted in the `createwallet` command via the `passphrase` argument:

```
$ tidecoin-cli -named createwallet wallet_name="wallet-01" passphrase="passphrase"
```

If you forget the passphrase, you cannot unlock this wallet to export its
seeds. Recovery then depends on an independent backup of the required keys
and wallet information. A backup made with `backupwallet` needs the same
passphrase, so it does not help. Without exported seeds or another
unencrypted copy of the keys, the coins are lost permanently.

### 1.3 Unlocking the Wallet

If the wallet is encrypted and the user tries any operation related to private keys, such as sending coins, an error message will be displayed.

```
$ tidecoin-cli -rpcwallet="wallet-01" sendtoaddress "<recipient_address>" 0.01
error code: -13
error message:
Error: Please enter the wallet passphrase with walletpassphrase first.
```

To unlock the wallet and allow it to run these operations, the `walletpassphrase` RPC is required.

This command takes the passphrase and an argument called `timeout`, which specifies the time in seconds that the wallet decryption key is stored in memory. After this period expires, the user needs to execute this RPC again.

```
$ tidecoin-cli -rpcwallet="wallet-01" -stdinwalletpassphrase walletpassphrase 120
```

In the GUI, there is no specific menu item to unlock the wallet. When the user sends coins, the passphrase will be prompted automatically.

### 1.4 Backing Up the Wallet

To backup the wallet, the `backupwallet` RPC or the `Backup Wallet` GUI menu item must be used to ensure the file is in a safe state when the copy is made.

In the RPC, the destination parameter must include the name of the file. Otherwise, the command will return an error message like "Error: Wallet backup failed!".

```
$ tidecoin-cli -rpcwallet="wallet-01" backupwallet /home/node01/Backups/backup-01.dat
```

In the GUI, the wallet is selected in the `Wallet` drop-down list in the upper right corner. If this list is not present, the wallet can be loaded in `File` ->`Open Wallet` if necessary. Then, the backup can be done in `File` -> `Backup Wallet…`.

This backup file can be stored on one or multiple offline devices, which must be reliable enough to work in an emergency and be malware free. Backup files can be regularly tested to avoid problems in the future.

If the computer has malware, it can compromise the wallet when recovering the backup file. One way to minimize this is to not connect the backup to an online device.

If the wallet file, every backup and every exported seed are lost, the coins
in this wallet are permanently inaccessible.

#### Backing up individual PQHD seeds

For a complete wallet backup, keep using `backupwallet` or **Backup Wallet**.
If you also need a portable copy of a master seed, use `listpqhdseeds` to
choose its ID and follow the [`exportpqhdseed` instructions](pq-rpc.md#exportpqhdseed).
**The command displays the secret in plaintext.** Keep it private even if
your wallet is encrypted.

A wallet can contain more than one seed. Older addresses may still depend
on a previous seed. Keep the corresponding descriptors and any separately
imported keys as described in [seed and descriptor recovery](design/pqhd.md#124-seed-and-descriptor-recovery).
Neither the seed ID nor `listdescriptors true` contains the seed itself.

### 1.5 Backup Frequency

Historically, non-HD wallets were collections of unrelated private keys. If such a wallet received funds to a newly generated address and was later restored from an older backup, funds sent to that newer address could be lost because there was no deterministic derivation path to recreate it.

Modern Tidecoin wallets use PQHD derivation for default addresses. A complete
wallet backup preserves the seeds, descriptors and derivation state saved at
that time. It does not contain seeds, imported keys or descriptors added later.
Make a new backup after adding or selecting a seed, importing keys or
descriptors, encrypting, changing the passphrase, or migrating a legacy wallet.
A seed identifier alone is not a seed backup.

An encrypted wallet backup also holds the addresses already prepared in the
key pool. The pool size (`-keypool`, 1,000 by default) applies separately to
each address type and to receiving and change. Only the unused part of each
pool covers new addresses while the restored wallet is locked. For example,
if 999 of 1,000 addresses have been issued, only one remains. Make a new
backup after refilling the pool with `walletpassphrase` or `keypoolrefill`,
especially after giving out many addresses while the wallet was locked.

Back up regularly to retain recent labels and other wallet metadata, which a
blockchain rescan cannot reconstruct. For legacy wallets without deterministic
derivation, back up whenever new keys are generated or imported; an older backup
may not contain them. Verify that you can restore a backup before relying on it.

### 1.6 Restoring the Wallet From a Backup

To restore a wallet, the `restorewallet` RPC or the `Restore Wallet` GUI menu item (`File` -> `Restore Wallet…`) must be used.

```
$ tidecoin-cli restorewallet "restored-wallet" /home/node01/Backups/backup-01.dat
```

Read any warnings returned by `restorewallet`. Use `getwalletinfo` to check whether a scan is running.

```
$ tidecoin-cli -rpcwallet="restored-wallet" getwalletinfo
```

Restoring a wallet opens it. If you close it, use `File` -> `Open Wallet` to reopen it.

`"scanning": false` means only that no scan is running. Even if the balance
is correct and the descriptor ranges have stayed the same, payments may be
missing. For an encrypted wallet, follow [section 1.7](#17-recovering-payments-after-restoring-an-encrypted-wallet).

### 1.7 Recovering Payments After Restoring an Encrypted Wallet

Follow these steps before requesting a new address or sending a payment.
An incomplete scan can leave the wallet ready to issue a paid address again.

The wallet derives keys from its PQHD seed using hardened derivation. While
locked, it cannot derive more keys and can give out addresses only until its
key pool runs out. The scan during restoration runs while the wallet is
locked. It misses payments to new addresses beyond the backup's pool.
The `walletpassphrase` RPC refills the pools in use. Unlocking alone does
not search earlier blocks. Run `rescanblockchain` to search them again.

**Where to scan from.** Write down the height in the warning from
`restorewallet` or the GUI's `Restore Wallet`. Loading the wallet later does
not repeat the warning. Use that height in place of `3100000` below, with two
exceptions.

- If an earlier recovery was unfinished, start at the original backup's height or earlier. **Count addresses issued since that original backup** in both procedures below, including any issued before the later copy was made.
- If you do not know a trustworthy start height, run `rescanblockchain` without a height to scan the whole blockchain. A longer scan still needs the wallet to know which addresses to search for.

If a pruned node no longer has the blocks needed for the scan, use a node that still has them.

**The ordinary case.** If fewer addresses were given out since the backup
than a full pool holds, counted separately for each active descriptor, unlock
the restored wallet, scan once and lock it again.

```
$ tidecoin-cli -rpcwallet="restored-wallet" -stdinwalletpassphrase walletpassphrase 3600
$ tidecoin-cli -rpcwallet="restored-wallet" rescanblockchain 3100000
$ tidecoin-cli -rpcwallet="restored-wallet" walletlock
```

With `-stdinwalletpassphrase`, enter the passphrase at the prompt. In the GUI,
open `Window` -> `Console` and select the restored wallet if the wallet selector is visible.
Enter `walletpassphrase "your passphrase" 3600`, then `rescanblockchain 3100000`
with your height, then `walletlock`. The unlock dialog shown when sending
does not refill the key pool.

**As many addresses as the pool holds, more, or an unknown number.** Unlock
as above and run `keypoolrefill N` before scanning. Choose `N` larger than
the number of addresses given out since the backup on any one descriptor.
If you do not know the number, allow for more than your highest estimate.
The example uses `5000`. Preparing thousands of addresses takes minutes.
`tidecoin-cli` stops waiting after 15 minutes unless it is started with
`-rpcclienttimeout=0`. Save the output of `listdescriptors` before and after
the scan.

```
$ tidecoin-cli -rpcwallet="restored-wallet" -stdinwalletpassphrase walletpassphrase 3600
$ tidecoin-cli -rpcwallet="restored-wallet" keypoolrefill 5000
$ tidecoin-cli -rpcwallet="restored-wallet" listdescriptors
$ tidecoin-cli -rpcwallet="restored-wallet" rescanblockchain 3100000
$ tidecoin-cli -rpcwallet="restored-wallet" listdescriptors
```

One scan finds all payments in the scanned blocks to addresses already in
the pool when it starts. A payment near the end of a `range` can make the
wallet prepare more addresses during the scan. It searches those addresses
only from that block on. If the end of any `range` grew, scan again from the
same height and run `listdescriptors` again. Repeat until no range grows.

If you assign addresses to customers, compare each `next_index` in
`listdescriptors` with your issuance records before resuming assignments.
A correct balance alone does not guarantee that the next address is unused.
Set aside any addresses you already assigned.

**Other descriptors.** `keypoolrefill` covers only the descriptors used for
new addresses (`"active": true` in `listdescriptors`). To extend another
ranged descriptor in the wallet, import it again while unlocked. Use its own
`desc` and `next_index` from `listdescriptors` and widen its `range` to include
the addresses you need. For example, for a range starting at 0 and a
`next_index` of 25, replace `<desc>` in this request with the full descriptor.

```
$ tidecoin-cli -rpcwallet="restored-wallet" importdescriptors '[{"desc":"<desc>","range":[0,4999],"next_index":25,"active":false,"timestamp":0}]'
```

**Afterwards.** Lock the wallet with `walletlock` if it is still unlocked.
Make a new backup as in section 1.4 and keep the earlier backup with its height.

**What these steps cannot do**

- No number of scans will find a payment beyond the range searched.
- The blockchain cannot identify addresses given out but never paid. The restored wallet can give them out again.
- Neither `"scanning": false`, a correct balance nor an unchanged range proves that every payment was found.

## Wallet Passphrase

Understanding wallet security is crucial for safely storing your Tidecoin. A key aspect is the wallet passphrase, used for encryption. Let's explore its nuances, role, encryption process, and limitations.

- **Not the Seed:**
The wallet passphrase and the seed are two separate components in wallet security. The seed, or HD seed, functions as a master key for deriving private and public keys in a hierarchical deterministic (HD) wallet. In contrast, the passphrase serves as an additional layer of security specifically designed to secure the private keys within the wallet. The passphrase serves as a safeguard, demanding an additional layer of authentication to access funds in the wallet.

- **Protection Against Unauthorized Access:**
The passphrase serves as a protective measure, securing your funds in situations where an unauthorized user gains access to your unlocked computer or device while your wallet application is active. Without the passphrase, they would be unable to access your wallet's funds or execute transactions. However, it's essential to be aware that someone with access can potentially compromise the security of your passphrase by installing a keylogger.

- **Doesn't Encrypt Metadata or Public Keys:**
It's important to note that the passphrase primarily secures the private keys and access to funds within the wallet. It does not encrypt metadata associated with transactions or public keys. Information about your transaction history and the public keys involved may still be visible.

- **Risk of Fund Loss if Forgotten or Lost:**
If the wallet passphrase is too complex and is subsequently forgotten or lost, there is a risk of losing access to the funds permanently. A forgotten passphrase will result in the inability to unlock the wallet and access the funds.

## Payments With Many Inputs

Signatures are large, so one transaction holds a limited number of inputs.
With the default Falcon-512 scheme and one output, a standard transaction
(800,000 weight units) holds about 460 inputs from `bech32` addresses, about
435 from `p2sh-segwit` addresses or about 120 from `legacy` addresses.

Beyond that limit, `sendall` can report "Transaction too large." A payment
can report "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your wallet's UTXOs".
Send the amount in several payments or use `sendall` in parts, naming the
inputs for each part with its `inputs` option.

## Migrating Legacy Wallets to Descriptor Wallets

Legacy Tidecoin Berkeley DB wallets (traditional non-descriptor wallets) can be migrated to become descriptor wallets
through the use of the `migratewallet` RPC. Migrated wallets will have all of their addresses and private keys added to
a newly created Descriptor wallet that has the same name as the original wallet. As Descriptor
wallets do not support having both private keys and watch-only scripts, there may be up to two
additional wallets created after migration. In addition to a descriptor wallet of the same name,
there may also be a wallet named `<name>_watchonly` and `<name>_solvables`. `<name>_watchonly`
contains all of the watchonly scripts. `<name>_solvables` contains any scripts that the wallet
knows but for which it is not watching the corresponding P2(W)SH scripts. If the legacy wallet
contains only watch-only scripts and no private keys, then only the `<name>_watchonly` wallet
will be created and the descriptor wallet with the same name will not be created. Additionally,
the created watch-only descriptor wallet will not have private keys enabled.

Migration preserves existing private keys in explicit `combo(...)` descriptors,
so the addresses controlled by those keys keep the same keys. When migrating
spendable key material, the wallet also creates a fresh PQHD seed and default
descriptors for future receive and change addresses. Watch-only migration does
not create private seeds. This does not reuse a BIP32 seed or derive keys using
BIP44/49/84/86 paths.

Make a new backup of every resulting wallet, including any watch-only or solvable
wallet. Keep the original legacy backup as well. It preserves the original keys
but does not contain the fresh PQHD seed or the new descriptor-wallet state.

Given that there is an extremely large number of possible configurations for the scripts that
Legacy wallets can know about, be watching for, and be able to sign for, `migratewallet` only
makes a best effort attempt to capture all of these things into Descriptor wallets. There may be
unforeseen configurations which result in some scripts being excluded. If a migration fails
unexpectedly or otherwise misses any scripts, please create an issue on GitHub. A backup of the
original wallet is created in the wallet directory with a `.legacy.bak` suffix;
the RPC's `backup_path` result gives its exact location.

The [restore procedure above](#16-restoring-the-wallet-from-a-backup) applies to
the new descriptor-wallet backups. To retry migration from a legacy backup,
stop the node and copy the backup, keeping the original unchanged, into a new,
unused directory under the wallet directory as `<new_name>/wallet.dat`. Restart
without trying to load that legacy wallet, then call `migratewallet` with
`<new_name>` and its passphrase if encrypted. Legacy wallets must be migrated
before they can be loaded; `restorewallet` does not perform that migration.
