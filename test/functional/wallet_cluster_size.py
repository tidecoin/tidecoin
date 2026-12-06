#!/usr/bin/env python3
# Copyright (c) 2026 The Tidecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallet cluster preflight accounts for signatures before signing."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, find_vout_for_address
from test_framework.wallet import MiniWallet


class WalletClusterSizeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # A locked wallet cannot derive keys: each funding call below takes one change key from the pool.
        self.extra_args = [["-limitclustersize=20", "-keypool=4"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def test_size_limit(self, name, keys, *, test_locked=False):
        node = self.nodes[0]
        node.createwallet(name)
        wallet = node.get_wallet_rpc(name)
        wallet.setpqhdpolicy(keys[0][0], keys[0][0])
        addresses = [wallet.getnewaddress("", kind, scheme) for scheme, kind in keys]
        self.funder.sendmany("", {address: 1 for address in addresses})
        self.generate(node, 1)
        other = MiniWallet(node)
        coin = wallet.listunspent()[0]
        payment = wallet.send(
            [{other.get_address(): Decimal("0.5")}],
            options={"inputs": [{"txid": coin["txid"], "vout": coin["vout"]}], "add_inputs": False},
        )["txid"]
        inputs = [{"txid": c["txid"], "vout": c["vout"]} for c in wallet.listunspent(0)]
        assert_equal(len(inputs), len(keys))
        change = [coin for coin in inputs if coin["txid"] == payment]
        assert_equal(len(change), 1)
        destination = wallet.getnewaddress()
        single = wallet.sendall([destination], options={"inputs": change, "add_to_wallet": False})
        # Leave room for one signed input (with margin for the Falcon size bound), but not five.
        remaining_vsize = node.decoderawtransaction(single["hex"])["vsize"] + 200
        cluster_vsize = 20000 - remaining_vsize
        other.send_self_transfer(
            from_node=node,
            utxo_to_spend={"txid": payment, "vout": find_vout_for_address(node, payment, other.get_address()), "value": Decimal("0.5")},
            target_vsize=cluster_vsize - node.getmempoolentry(payment)["vsize"],
            fee_rate=Decimal("0.00003"),
        )
        assert_equal(sum(node.getmempoolentry(t)["vsize"] for t in node.getrawmempool()), cluster_vsize)
        wallet.walletcreatefundedpsbt(change, [{destination: Decimal("0.1")}], 0, {"add_inputs": False})
        single = wallet.sendall([destination], options={"inputs": change, "add_to_wallet": False})
        assert node.testmempoolaccept([single["hex"]], 0)[0]["allowed"]
        outputs = [{destination: wallet.getbalance() - Decimal("0.01")}]
        raw = node.createrawtransaction(inputs, outputs)
        assert node.decoderawtransaction(raw)["vsize"] < remaining_vsize
        signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        assert node.decoderawtransaction(signed["hex"])["vsize"] > remaining_vsize
        rejected = node.testmempoolaccept([signed["hex"]], 0)[0]
        assert_equal(rejected["reject-reason"], "too-large-cluster")

        def state():
            return (wallet.getbalances(), wallet.getwalletinfo()["txcount"], wallet.listunspent(0),
                    wallet.listlockunspent(), set(node.getrawmempool()))

        before = state()
        error = "unconfirmed transactions in cluster exceed mempool limits (64 transactions, 20000 vbytes)"
        for explicit in (False, True):
            selected = inputs if explicit else []
            options = {"lockUnspents": True}
            if explicit:
                options["add_inputs"] = False
            assert_raises_rpc_error(-4, error, wallet.walletcreatefundedpsbt, selected, outputs, 0, options)
            assert_raises_rpc_error(-4, error, wallet.fundrawtransaction, node.createrawtransaction(selected, outputs), options)
            for add_to_wallet in (False, True):
                send_options = {"lock_unspents": True, "add_to_wallet": add_to_wallet}
                if explicit:
                    send_options["inputs"] = inputs
                assert_raises_rpc_error(-4, error, wallet.send, outputs, options=send_options)
                assert_raises_rpc_error(-4, error, wallet.sendall, [destination], options=send_options)
            assert_equal(state(), before)
        assert_raises_rpc_error(-6, error, wallet.sendtoaddress, destination, outputs[0][destination])
        assert_equal(state(), before)

        if test_locked:
            wallet.encryptwallet("test")
            assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
            assert_raises_rpc_error(-4, error, wallet.walletcreatefundedpsbt, inputs, outputs)
            assert_raises_rpc_error(-4, error, wallet.fundrawtransaction, raw)
            assert_equal(state(), before)

            # The opt-out still permits construction, but does not bypass node admission.
            self.restart_node(0, extra_args=self.extra_args[0] + ["-walletrejectlongchains=0"])
            node.loadwallet(name)
            wallet = node.get_wallet_rpc(name)
            self.wait_until(lambda: node.getmempoolinfo()["loaded"])
            node.syncwithvalidationinterfacequeue()
            wallet.walletcreatefundedpsbt(inputs, outputs)
            wallet.fundrawtransaction(raw)
            wallet.walletpassphrase("test", 60)
            for result in (wallet.send(outputs, options={"inputs": inputs, "add_to_wallet": False}),
                           wallet.sendall([destination], options={"inputs": inputs, "add_to_wallet": False})):
                assert result["complete"]
                assert_equal(node.testmempoolaccept([result["hex"]], 0)[0]["reject-reason"], "too-large-cluster")
            self.restart_node(0)
            node.loadwallet(name)
            wallet = node.get_wallet_rpc(name)
            self.wait_until(lambda: node.getmempoolinfo()["loaded"])

        # With the ancestry confirmed, the same unsigned funding must succeed (also while locked).
        self.generate(node, 1)
        wallet.walletcreatefundedpsbt(inputs, outputs)
        wallet.fundrawtransaction(raw)
        if test_locked:
            assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
            wallet.walletpassphrase("test", 60)
        for result in (wallet.send(outputs, options={"inputs": inputs, "add_to_wallet": False}),
                       wallet.sendall([destination], options={"inputs": inputs, "add_to_wallet": False})):
            assert result["complete"]
            assert node.testmempoolaccept([result["hex"]], 0)[0]["allowed"]
        wallet.unloadwallet()

    def run_test(self):
        node = self.nodes[0]
        self.funder = node.get_wallet_rpc(self.default_wallet_name)
        self.generate(node, 110)
        schemes = ["falcon512", "falcon1024", "mldsa44", "mldsa65", "mldsa87"]
        for scheme in schemes:
            self.log.info("Check signed cluster size for %s", scheme)
            self.test_size_limit(scheme, [(scheme, "bech32pq")] * 5)
        for kind in ("legacy", "bech32"):
            self.log.info("Check signed cluster size for %s", kind)
            self.test_size_limit(kind, [("falcon512", kind)] * 5)
        self.log.info("Check mixed schemes and script types, including a locked wallet")
        self.test_size_limit("mixed", list(zip(schemes, ["legacy", "p2sh-segwit", "bech32", "bech32pq", "bech32pq"])), test_locked=True)


if __name__ == '__main__':
    WalletClusterSizeTest(__file__).main()
