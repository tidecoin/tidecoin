#!/usr/bin/env python3
# Copyright (c) 2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

from decimal import Decimal, getcontext

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_greater_than_or_equal,
    assert_equal,
    assert_raises_rpc_error,
    find_vout_for_address,
)
from test_framework.wallet import MiniWallet

class UnconfirmedInputTest(BitcoinTestFramework):
    def set_test_params(self):
        getcontext().prec=9
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_and_fund_wallet(self, walletname):
        self.nodes[0].createwallet(walletname)
        wallet = self.nodes[0].get_wallet_rpc(walletname)

        self.def_wallet.sendtoaddress(address=wallet.getnewaddress(), amount=2)
        self.generate(self.nodes[0], 1) # confirm funding tx
        return wallet

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def calc_fee_rate(self, tx):
        fee = Decimal(-1e8) * tx["fee"]
        vsize = tx["decoded"]["vsize"]
        return fee / vsize

    def calc_set_fee_rate(self, txs):
        fees = Decimal(-1e8) * sum([tx["fee"] for tx in txs]) # fee is negative!
        vsizes = sum([tx["decoded"]["vsize"] for tx in txs])
        return fees / vsizes

    def assert_spends_only_parents(self, tx, parent_txids):
        parent_checklist = parent_txids.copy()
        number_inputs = len(tx["decoded"]["vin"])
        assert_equal(number_inputs, len(parent_txids))
        for i in range(number_inputs):
            txid_of_input = tx["decoded"]["vin"][i]["txid"]
            assert txid_of_input in parent_checklist
            parent_checklist.remove(txid_of_input)

    def assert_undershoots_target(self, tx):
        resulting_fee_rate = self.calc_fee_rate(tx)
        assert_greater_than_or_equal(self.target_fee_rate, resulting_fee_rate)

    def assert_beats_target(self, tx):
        resulting_fee_rate = self.calc_fee_rate(tx)
        assert_greater_than_or_equal(resulting_fee_rate, self.target_fee_rate)

    # Meta-Test: try feerate testing function on confirmed UTXO
    def test_target_feerate_confirmed(self):
        self.log.info("Start test feerate with confirmed input")
        wallet = self.setup_and_fund_wallet("confirmed_wallet")

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_beats_target(ancestor_aware_tx)

        wallet.unloadwallet()

    # Spend unconfirmed UTXO from high-feerate parent
    def test_target_feerate_unconfirmed_high(self):
        self.log.info("Start test feerate with high feerate unconfirmed input")
        wallet = self.setup_and_fund_wallet("unconfirmed_high_wallet")

        # Send unconfirmed transaction with high feerate to testing wallet
        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=3*self.target_fee_rate)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)
        self.assert_beats_target(parent_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)

        wallet.unloadwallet()

    # Spend unconfirmed UTXO from low-feerate parent. Expect that parent gets
    # bumped to target feerate.
    def test_target_feerate_unconfirmed_low(self):
        self.log.info("Start test feerate with low feerate unconfirmed input")
        wallet = self.setup_and_fund_wallet("unconfirmed_low_wallet")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=1)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(parent_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Spend UTXO with unconfirmed low feerate parent and grandparent
    # txs. Expect that both ancestors get bumped to target feerate.
    def test_chain_of_unconfirmed_low(self):
        self.log.info("Start test with parent and grandparent tx")
        wallet = self.setup_and_fund_wallet("unconfirmed_low_chain_wallet")

        grandparent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.8, fee_rate=1)
        gp_tx = wallet.gettransaction(txid=grandparent_txid, verbose=True)

        self.assert_undershoots_target(gp_tx)

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=2)
        p_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(p_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=1.3, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([gp_tx, p_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Spend unconfirmed UTXOs from two low feerate parent txs.
    def test_two_low_feerate_unconfirmed_parents(self):
        self.log.info("Start test with two unconfirmed parent txs")
        wallet = self.setup_and_fund_wallet("two_parents_wallet")

        # Add second UTXO to tested wallet
        self.def_wallet.sendtoaddress(address=wallet.getnewaddress(), amount=2)
        self.generate(self.nodes[0], 1) # confirm funding tx

        parent_one_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=2)
        p_one_tx = wallet.gettransaction(txid=parent_one_txid, verbose=True)
        self.assert_undershoots_target(p_one_tx)

        parent_two_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=1)
        p_two_tx = wallet.gettransaction(txid=parent_two_txid, verbose=True)
        self.assert_undershoots_target(p_two_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=2.8, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_one_txid, parent_two_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([p_one_tx, p_two_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Spend two unconfirmed inputs, one each from low and high feerate parents
    def test_mixed_feerate_unconfirmed_parents(self):
        self.log.info("Start test with two unconfirmed parent txs one of which has a higher feerate")
        wallet = self.setup_and_fund_wallet("two_mixed_parents_wallet")

        # Add second UTXO to tested wallet
        self.def_wallet.sendtoaddress(address=wallet.getnewaddress(), amount=2)
        self.generate(self.nodes[0], 1) # confirm funding tx

        high_parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=self.target_fee_rate*2)
        p_high_tx = wallet.gettransaction(txid=high_parent_txid, verbose=True)
        # This time the parent is greater than the child
        self.assert_beats_target(p_high_tx)

        parent_low_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=1)
        p_low_tx = wallet.gettransaction(txid=parent_low_txid, verbose=True)
        # Other parent needs bump
        self.assert_undershoots_target(p_low_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=2.8, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_low_txid, high_parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([p_high_tx, p_low_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)

        resulting_bumped_ancestry_fee_rate = self.calc_set_fee_rate([p_low_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_bumped_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_bumped_ancestry_fee_rate)

        wallet.unloadwallet()

    # Spend from chain with high feerate grandparent and low feerate parent
    def test_chain_of_high_low(self):
        self.log.info("Start test with low parent and high grandparent tx")
        wallet = self.setup_and_fund_wallet("high_low_chain_wallet")

        grandparent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.8, fee_rate=self.target_fee_rate * 10)
        gp_tx = wallet.gettransaction(txid=grandparent_txid, verbose=True)
        # grandparent has higher feerate
        self.assert_beats_target(gp_tx)

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=1)
        # parent is low feerate
        p_tx = wallet.gettransaction(txid=parent_txid, verbose=True)
        self.assert_undershoots_target(p_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=1.3, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([p_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)
        resulting_ancestry_fee_rate_with_high_feerate_gp = self.calc_set_fee_rate([gp_tx, p_tx, ancestor_aware_tx])
        # Check that we bumped the parent without relying on the grandparent
        assert_greater_than_or_equal(resulting_ancestry_fee_rate_with_high_feerate_gp, self.target_fee_rate*1.1)

        wallet.unloadwallet()

    # Spend UTXO from chain of unconfirmed transactions with low feerate
    # grandparent and even lower feerate parent
    def test_chain_of_high_low_below_target_feerate(self):
        self.log.info("Start test with low parent and higher low grandparent tx")
        wallet = self.setup_and_fund_wallet("low_and_lower_chain_wallet")

        grandparent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.8, fee_rate=5)
        gp_tx = wallet.gettransaction(txid=grandparent_txid, verbose=True)

        # grandparent has higher feerate, but below target
        self.assert_undershoots_target(gp_tx)

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1.5, fee_rate=1)
        p_tx = wallet.gettransaction(txid=parent_txid, verbose=True)
        # parent even lower
        self.assert_undershoots_target(p_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=1.3, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([gp_tx, p_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Test fee calculation when bumping while using subtract fee from output (SFFO)
    def test_target_feerate_unconfirmed_low_sffo(self):
        self.log.info("Start test feerate with low feerate unconfirmed input, while subtracting from output")
        wallet = self.setup_and_fund_wallet("unconfirmed_low_wallet_sffo")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=1)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(parent_tx)

        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate, subtractfeefromamount=True)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Test that parents of preset unconfirmed inputs get cpfp'ed
    def test_preset_input_cpfp(self):
        self.log.info("Start test with preset input from low feerate unconfirmed transaction")
        wallet = self.setup_and_fund_wallet("preset_input")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=1)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(parent_tx)

        number_outputs = len(parent_tx["decoded"]["vout"])
        assert_equal(number_outputs, 2)

        # we don't care which of the two outputs we spent, they're both ours
        ancestor_aware_txid = wallet.send(outputs=[{self.def_wallet.getnewaddress(): 0.5}], fee_rate=self.target_fee_rate, options={"add_inputs": True, "inputs": [{"txid": parent_txid, "vout": 0}]})["txid"]
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Test that RBFing a transaction with unconfirmed input gets the right feerate
    def test_rbf_bumping(self):
        self.log.info("Start test to rbf a transaction unconfirmed input to bump it")
        wallet = self.setup_and_fund_wallet("bump")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=1)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(parent_tx)

        to_be_rbfed_ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=to_be_rbfed_ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        bumped_ancestor_aware_txid = wallet.bumpfee(txid=to_be_rbfed_ancestor_aware_txid, options={"fee_rate": self.target_fee_rate * 2} )["txid"]
        bumped_ancestor_aware_tx = wallet.gettransaction(txid=bumped_ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        resulting_bumped_fee_rate = self.calc_fee_rate(bumped_ancestor_aware_tx)
        assert_greater_than_or_equal(resulting_bumped_fee_rate, 2*self.target_fee_rate)
        resulting_bumped_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, bumped_ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_bumped_ancestry_fee_rate, 2*self.target_fee_rate)
        assert_greater_than_or_equal(2*self.target_fee_rate*1.01, resulting_bumped_ancestry_fee_rate)

        wallet.unloadwallet()

    # Test that transaction spending two UTXOs with overlapping ancestry does not bump shared ancestors twice
    def test_target_feerate_unconfirmed_low_overlapping_ancestry(self):
        self.log.info("Start test where two UTXOs have overlapping ancestry")
        wallet = self.setup_and_fund_wallet("overlapping_ancestry_wallet")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=1)
        two_output_parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(two_output_parent_tx)

        # spend both outputs from parent transaction
        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=1.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid, parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([two_output_parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Test that new transaction ignores sibling transaction with low feerate
    def test_sibling_tx_gets_ignored(self):
        self.log.info("Start test where a low-fee sibling tx gets created and check that bumping ignores it")
        wallet = self.setup_and_fund_wallet("ignore-sibling")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=2)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(parent_tx)

        # create sibling tx
        sibling_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.9, fee_rate=1)
        sibling_tx = wallet.gettransaction(txid=sibling_txid, verbose=True)
        self.assert_undershoots_target(sibling_tx)

        # spend both outputs from parent transaction
        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        assert_greater_than_or_equal(self.target_fee_rate*1.01, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Test that new transaction only pays for itself when high feerate sibling pays for parent
    def test_sibling_tx_bumps_parent(self):
        self.log.info("Start test where a high-fee sibling tx bumps the parent")
        wallet = self.setup_and_fund_wallet("generous-sibling")

        parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=1)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)
        self.assert_undershoots_target(parent_tx)

        # create sibling tx
        sibling_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.9, fee_rate=3*self.target_fee_rate)
        sibling_tx = wallet.gettransaction(txid=sibling_txid, verbose=True)
        self.assert_beats_target(sibling_tx)

        # spend both outputs from parent transaction
        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=0.5, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        # Child is only paying for itself…
        resulting_fee_rate = self.calc_fee_rate(ancestor_aware_tx)
        assert_greater_than_or_equal(1.05 * self.target_fee_rate, resulting_fee_rate)
        # …because sibling bumped to parent to ~50 s/vB, while our target is 30 s/vB
        resulting_ancestry_fee_rate_sibling = self.calc_set_fee_rate([parent_tx, sibling_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate_sibling, self.target_fee_rate)
        # and our resulting "ancestry feerate" is therefore BELOW target feerate
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(self.target_fee_rate, resulting_ancestry_fee_rate)

        wallet.unloadwallet()

    # Spend a confirmed and an unconfirmed input at the same time
    def test_confirmed_and_unconfirmed_parent(self):
        self.log.info("Start test with one unconfirmed and one confirmed input")
        wallet = self.setup_and_fund_wallet("confirmed_and_unconfirmed_wallet")
        confirmed_parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=1, fee_rate=self.target_fee_rate)
        self.generate(self.nodes[0], 1) # Wallet has two confirmed UTXOs of ~1BTC each
        unconfirmed_parent_txid = wallet.sendtoaddress(address=wallet.getnewaddress(), amount=0.5, fee_rate=0.5*self.target_fee_rate)

        # wallet has one confirmed UTXO of 1BTC and two unconfirmed UTXOs of ~0.5BTC each
        ancestor_aware_txid = wallet.sendtoaddress(address=self.def_wallet.getnewaddress(), amount=1.4, fee_rate=self.target_fee_rate)
        ancestor_aware_tx = wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)
        self.assert_spends_only_parents(ancestor_aware_tx, [confirmed_parent_txid, unconfirmed_parent_txid])
        resulting_fee_rate = self.calc_fee_rate(ancestor_aware_tx)
        assert_greater_than_or_equal(resulting_fee_rate, self.target_fee_rate)

        wallet.unloadwallet()

    def test_external_input_unconfirmed_low(self):
        self.log.info("Send funds to an external wallet then build tx that bumps parent by spending external input")
        wallet = self.setup_and_fund_wallet("test_external_wallet")

        external_address = self.def_wallet.getnewaddress()
        address_info = self.def_wallet.getaddressinfo(external_address)
        external_descriptor = address_info["desc"]
        parent_txid = wallet.sendtoaddress(address=external_address, amount=1, fee_rate=1)
        parent_tx = wallet.gettransaction(txid=parent_txid, verbose=True)

        self.assert_undershoots_target(parent_tx)

        spend_res = wallet.send(outputs=[{self.def_wallet.getnewaddress(): 0.5}], fee_rate=self.target_fee_rate, options={"inputs":[{"txid":parent_txid, "vout":find_vout_for_address(self.nodes[0], parent_txid, external_address)}], "solving_data":{"descriptors":[external_descriptor]}})
        signed_psbt = self.def_wallet.walletprocesspsbt(spend_res["psbt"])
        external_tx = self.def_wallet.finalizepsbt(signed_psbt["psbt"])
        ancestor_aware_txid = self.def_wallet.sendrawtransaction(external_tx["hex"])

        ancestor_aware_tx = self.def_wallet.gettransaction(txid=ancestor_aware_txid, verbose=True)

        self.assert_spends_only_parents(ancestor_aware_tx, [parent_txid])

        self.assert_beats_target(ancestor_aware_tx)
        resulting_ancestry_fee_rate = self.calc_set_fee_rate([parent_tx, ancestor_aware_tx])
        assert_greater_than_or_equal(resulting_ancestry_fee_rate, self.target_fee_rate)
        # External-input CPFP can overpay slightly due conservative input weight assumptions.
        assert_greater_than_or_equal(self.target_fee_rate*1.03, resulting_ancestry_fee_rate)

        wallet.unloadwallet()


    # Bump fees cannot be calculated when the clusters of the wallet's unconfirmed coins hold more
    # than 500 transactions in total. Funding must then fail with a clear error.
    def test_bump_fees_unavailable(self):
        self.log.info("Start test with unconfirmed coins in clusters too large for bump fee calculation")
        node = self.nodes[0]
        node.createwallet("bump_fees_unavailable")
        wallet = node.get_wallet_rpc("bump_fees_unavailable")
        other_party = MiniWallet(node)
        error = "Failed to calculate bump fees, because unconfirmed UTXOs depend on an enormous cluster of unconfirmed transactions."

        # Each cluster stays below the mempool cluster limit of 64 transactions.
        payments = 8
        parents_per_cluster = 31
        for _ in range(payments):
            self.def_wallet.sendtoaddress(address=wallet.getnewaddress(), amount=2)
        self.def_wallet.sendtoaddress(address=other_party.get_address(), amount=10)
        self.generate(node, 1)
        other_party.rescan_utxos()
        confirmed_utxos = other_party.send_self_transfer_multi(from_node=node, num_outputs=payments * parents_per_cluster)["new_utxos"]
        self.generate(node, 1)

        # The wallet pays the other party from each confirmed coin and keeps unconfirmed change.
        received = []
        change = []
        for coin in wallet.listunspent():
            txid = wallet.send(outputs=[{other_party.get_address(): 1}], options={"inputs": [{"txid": coin["txid"], "vout": coin["vout"]}], "add_inputs": False})["txid"]
            paid_vout = find_vout_for_address(node, txid, other_party.get_address())
            received.append({"txid": txid, "vout": paid_vout, "value": Decimal(1)})
            change.append({"txid": txid, "vout": 1 - paid_vout})
        assert_equal(len(change), payments)
        destination = wallet.getnewaddress()
        wallet.walletcreatefundedpsbt([], [{destination: 0.01}])
        wallet.walletcreatefundedpsbt(change, [{destination: 0.01}], 0, {"add_inputs": False})

        # The other party attaches each payment to a group of its own unconfirmed transactions.
        for index, payment in enumerate(received):
            group = confirmed_utxos[index * parents_per_cluster:(index + 1) * parents_per_cluster]
            parents = [other_party.send_self_transfer_multi(from_node=node, utxos_to_spend=[utxo], num_outputs=2)["new_utxos"] for utxo in group]
            other_party.send_self_transfer_multi(from_node=node, utxos_to_spend=[payment, parents[0][0]])
            for i in range(parents_per_cluster - 1):
                other_party.send_self_transfer_multi(from_node=node, utxos_to_spend=[parents[i][1], parents[i + 1][0]])
            if index == 1:
                # Two clusters exceed the limit when joined, but bump fee calculation still works.
                self.log.info("sendall rejects oversized clusters without changing wallet state")
                balances = wallet.getbalances()
                txcount = wallet.getwalletinfo()["txcount"]
                unspent = wallet.listunspent(0)
                mempool = set(node.getrawmempool())
                for explicit_inputs in (False, True):
                    for add_to_wallet in (False, True):
                        options = {"add_to_wallet": add_to_wallet, "lock_unspents": True}
                        if explicit_inputs:
                            options["inputs"] = change[:2]
                        assert_raises_rpc_error(
                            -4, "unconfirmed transactions in cluster exceed mempool limits (64 transactions, 242000 vbytes)",
                            wallet.sendall, [destination], options=options,
                        )
                        assert_equal(wallet.getbalances(), balances)
                        assert_equal(wallet.getwalletinfo()["txcount"], txcount)
                        assert_equal(wallet.listunspent(0), unspent)
                        assert_equal(wallet.listlockunspent(), [])
                        assert_equal(set(node.getrawmempool()), mempool)
        assert_equal(node.getmempoolinfo()["size"], payments * (1 + 2 * parents_per_cluster))

        # Automatically selected coins
        assert_raises_rpc_error(-4, error, wallet.walletcreatefundedpsbt, [], [{destination: 0.01}])
        assert_raises_rpc_error(-6, error, wallet.sendtoaddress, destination, 0.01)
        assert_raises_rpc_error(-4, error, wallet.sendall, [destination])
        # Preset coins
        assert_raises_rpc_error(-4, error, wallet.walletcreatefundedpsbt, change, [{destination: 0.01}], 0, {"add_inputs": False})
        assert_raises_rpc_error(-4, error, wallet.sendall, [destination], None, None, None, {"inputs": change, "add_to_wallet": False})
        # One preset coin depends on a single cluster, which is small enough.
        wallet.walletcreatefundedpsbt(change[:1], [{destination: 0.01}], 0, {"add_inputs": False})
        assert wallet.sendall([destination], None, None, None, {"inputs": change[:1], "add_to_wallet": False})["complete"]
        # Calls that do not fund a transaction are unaffected.
        assert_equal(len(wallet.listunspent(0)), payments)
        assert_equal(wallet.getbalances()["mine"]["trusted"], sum(coin["amount"] for coin in wallet.listunspent(0)))

        # Disabling the wallet preflight still permits constructing a transaction over the limit.
        self.restart_node(0, extra_args=["-walletrejectlongchains=0"])
        node.loadwallet("bump_fees_unavailable")
        wallet = node.get_wallet_rpc("bump_fees_unavailable")
        self.wait_until(lambda: node.getmempoolinfo()["loaded"])
        node.syncwithvalidationinterfacequeue()
        assert wallet.sendall([destination], options={"inputs": change[:2], "add_to_wallet": False})["complete"]

        # Funding works again once the transactions confirm.
        self.generate(node, 1)
        assert_equal(node.getmempoolinfo()["size"], 0)
        wallet.sendtoaddress(destination, 0.01)
        self.generate(node, 1)
        wallet.unloadwallet()
        self.restart_node(0)

    def run_test(self):
        self.log.info("Starting UnconfirmedInputTest!")
        self.target_fee_rate = 30
        self.def_wallet  = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        self.generate(self.nodes[0], 110)

        self.test_target_feerate_confirmed()

        self.test_target_feerate_unconfirmed_high()

        self.test_target_feerate_unconfirmed_low()

        self.test_chain_of_unconfirmed_low()

        self.test_two_low_feerate_unconfirmed_parents()

        self.test_mixed_feerate_unconfirmed_parents()

        self.test_chain_of_high_low()

        self.test_chain_of_high_low_below_target_feerate()

        self.test_target_feerate_unconfirmed_low_sffo()

        self.test_preset_input_cpfp()

        self.test_rbf_bumping()

        self.test_target_feerate_unconfirmed_low_overlapping_ancestry()

        self.test_sibling_tx_gets_ignored()

        self.test_sibling_tx_bumps_parent()

        self.test_confirmed_and_unconfirmed_parent()

        self.test_external_input_unconfirmed_low()

        self.test_bump_fees_unavailable()

if __name__ == '__main__':
    UnconfirmedInputTest(__file__).main()
