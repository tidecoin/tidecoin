#!/usr/bin/env python3
# Copyright (c) 2026-present The Tidecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check the rescan advice returned when restoring an encrypted wallet."""
from contextlib import closing
import shutil

from test_framework.messages import CBlockLocator, ser_string
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletRestoreWarningTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-keypool=2']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        replacement_address = node.getnewaddress()
        plain = node.datadir_path / 'plain.bak'
        node.backupwallet(plain)
        assert 'warnings' not in node.restorewallet('plain', plain)

        node.createwallet('encrypted', passphrase='pass')
        backup_tip = self.generate(node, 3)[-1]
        height = node.getblockcount()
        backup = node.datadir_path / 'encrypted.bak'
        node.get_wallet_rpc('encrypted').backupwallet(backup)
        self.generate(node, 2)

        result = node.restorewallet('restored', backup)
        assert_equal(set(result), {'name', 'warnings'})
        assert_equal(result['name'], 'restored')
        assert_equal(len(result['warnings']), 1)
        warning = result['warnings'][0]
        assert f'"walletpassphrase", then "rescanblockchain {height}"' in warning
        assert ('If the backup was made from a wallet that was itself restored and not yet scanned this way, '
                'start from the height of the earlier backup, or lower.') in warning
        node.unloadwallet('restored')
        assert 'warnings' not in node.loadwallet('restored')

        self.log.info('Replace the backup tip so only its ancestors remain on the active chain')
        node.invalidateblock(backup_tip)
        self.generatetoaddress(node, 2, replacement_address)
        result = node.restorewallet('reorg', backup)
        assert f'"rescanblockchain {height - 1}"' in result['warnings'][0]

        try:
            import sqlite3
        except ImportError:
            self.log.info('Skipping unknown-height cases because sqlite3 is unavailable')
            return

        key = ser_string(b'bestblock_nomerkle')
        for name in ['missing', 'unmatched']:
            edited = node.datadir_path / f'{name}.bak'
            shutil.copyfile(backup, edited)
            with closing(sqlite3.connect(edited)) as db:
                if name == 'missing':
                    cursor = db.execute('DELETE FROM main WHERE key=?', (key,))
                else:
                    locator = CBlockLocator()
                    locator.vHave = [1]
                    cursor = db.execute('UPDATE main SET value=? WHERE key=?', (locator.serialize(), key))
                assert_equal(cursor.rowcount, 1)
                db.commit()
            if name == 'unmatched':
                self.restart_node(0, self.extra_args[0] + ['-walletcrosschain=1'])
            result = node.restorewallet(name, edited)
            assert_equal(len(result['warnings']), 1)
            assert '"rescanblockchain"; without a height it scans the whole blockchain.' in result['warnings'][0]


if __name__ == '__main__':
    WalletRestoreWarningTest(__file__).main()
