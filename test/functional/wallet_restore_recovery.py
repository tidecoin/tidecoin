#!/usr/bin/env python3
# Copyright (c) 2026-present The Tidecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Follow section 1.7 of doc/managing-wallets.md after restoring an encrypted wallet."""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than


def receiving_descriptor(wallet):
    return next(d for d in wallet.listdescriptors()['descriptors']
                if d['active'] and not d['internal'] and d['desc'].startswith('wpkh('))


def payments(wallet):
    # Each payment has its own transaction and stays unspent throughout the test.
    return {coin['txid'] for coin in wallet.listunspent()}


class WalletRestoreRecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # The framework writes keypool=1 to the node's configuration.
        self.pool_size = 1000 if self.options.default_keypool else 4
        self.extra_args = [[f'-keypool={self.pool_size}']]
        if self.options.default_keypool:
            self.rpc_timeout = 600  # Allow for generating thousands of PQHD keys.

    def add_options(self, parser):
        parser.add_argument('--default-keypool', action='store_true')
        parser.add_argument('--use-filter', action='store_true')

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        if self.options.use_filter:
            self.extra_args[0].append('-blockfilterindex=1')
        super().setup_network()

    def run_test(self):
        node = self.nodes[0]
        miner = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet('original', passphrase='pass')
        original = node.get_wallet_rpc('original')
        self.generate(node, COINBASE_MATURITY + 1)

        self.log.info('Back up with one address left in the locked receiving pool')
        assert_equal(original.getwalletinfo()['unlocked_until'], 0)
        for _ in range(self.pool_size - 1):
            original.getnewaddress('', 'bech32')
        saved = receiving_descriptor(original)
        assert_equal(saved['next_index'], saved['range'][1])
        height = node.getblockcount()
        backup = node.datadir_path / 'original.bak'
        original.backupwallet(backup)

        def pay(address):
            txid = miner.sendtoaddress(address, 1)
            self.generate(node, 1)
            assert_equal(miner.gettransaction(txid)['confirmations'], 1)
            return txid

        # 1.7, where to scan from: each restore must name the backup height.
        def restore(name):
            result = node.restorewallet(name, backup)
            assert f'"rescanblockchain {height}"' in result['warnings'][0]
            wallet = node.get_wallet_rpc(name)
            info = wallet.getwalletinfo()
            assert_equal(info['unlocked_until'], 0)
            assert_equal(info['scanning'], False)
            return wallet

        # 1.7, the ordinary case: only the first address was in the backup.
        self.log.info('Unlocking alone does not find the second payment')
        first = original.getnewaddress('', 'bech32')
        original.walletpassphrase('pass', 3600)
        second = original.getnewaddress('', 'bech32')
        first_tx = pay(first)
        second_tx = pay(second)
        ordinary_payments = {first_tx, second_tx}
        assert_equal(payments(original), ordinary_payments)

        ordinary = restore('ordinary')
        assert_equal(payments(ordinary), {first_tx})
        ordinary.walletpassphrase('pass', 3600)
        end = receiving_descriptor(ordinary)['range'][1]  # E, before any manual scan
        assert_equal(payments(ordinary), {first_tx})
        ordinary.rescanblockchain(height)
        assert_equal(payments(ordinary), ordinary_payments)
        ordinary.walletlock()
        assert_equal(receiving_descriptor(ordinary)['next_index'], saved['next_index'] + 2)
        assert_equal(ordinary.getnewaddress('', 'bech32'), original.getnewaddress('', 'bech32'))
        node.unloadwallet('ordinary')

        # 1.7, more than a pool: issue through E+2 and pay the last three in reverse order.
        start = receiving_descriptor(original)['next_index']
        assert start <= end
        addresses = {i: original.getnewaddress('', 'bech32') for i in range(start, end + 3)}
        next_index = receiving_descriptor(original)['next_index']
        assert_equal(next_index, end + 3)
        issued = next_index - saved['next_index']
        assert_greater_than(issued, self.pool_size)
        last_tx = pay(addresses[end + 2])
        middle_tx = pay(addresses[end + 1])
        end_tx = pay(addresses[end])
        all_payments = ordinary_payments | {last_tx, middle_tx, end_tx}
        assert_equal(payments(original), all_payments)

        # 1.7, refill before scanning. Leave a full pool even after the last paid index.
        self.log.info('One scan finds all five payments with the larger pool')
        refilled = restore('refilled')
        refilled.walletpassphrase('pass', 3600)
        refilled.keypoolrefill(issued + self.pool_size)
        before = receiving_descriptor(refilled)
        assert_greater_than(before['range'][1], end + 2)
        refilled.rescanblockchain(height)
        after = receiving_descriptor(refilled)
        assert_equal(payments(refilled), all_payments)
        assert_equal(after['range'], before['range'])
        assert_equal(after['next_index'], next_index)
        refilled.walletlock()
        next_address = original.getnewaddress('', 'bech32')
        assert_equal(refilled.getnewaddress('', 'bech32'), next_address)
        node.unloadwallet('refilled')

        # 1.7, repeat from the same height if the range grew. Omit the refill to exercise this.
        self.log.info('The first scan extends the range too late for the payment to E+2')
        repeat = restore('repeat')
        repeat.walletpassphrase('pass', 3600)
        before = receiving_descriptor(repeat)
        assert_equal(before['range'][1], end)
        repeat.rescanblockchain(height)
        first_scan = receiving_descriptor(repeat)
        # The second ordinary payment adds E+1 before the three reverse-order payments.
        assert_equal(payments(repeat), ordinary_payments | {middle_tx, end_tx})
        assert_greater_than(first_scan['range'][1], end)
        assert_equal(first_scan['next_index'], end + 2)

        repeat.rescanblockchain(height)
        second_scan = receiving_descriptor(repeat)
        assert_equal(payments(repeat), all_payments)
        assert_greater_than(second_scan['range'][1], first_scan['range'][1])
        assert_equal(second_scan['next_index'], next_index)

        repeat.rescanblockchain(height)
        final = receiving_descriptor(repeat)
        assert_equal(payments(repeat), all_payments)
        assert_equal(final['range'], second_scan['range'])
        assert_equal(final['next_index'], next_index)
        repeat.walletlock()

        # 1.7, reconcile assignments: the original's next address was issued but never paid.
        assert_equal(repeat.getnewaddress('', 'bech32'), next_address)
        # 1.7, afterwards: keep the original backup and make a new one.
        repeat.backupwallet(node.datadir_path / 'recovered.bak')
        node.unloadwallet('repeat')
        assert 'warnings' not in node.loadwallet('repeat')


if __name__ == '__main__':
    WalletRestoreRecoveryTest(__file__).main()
