#!/usr/bin/env python3
# Copyright (c) 2018-2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the getblockfilter RPC."""

from io import BytesIO

from test_framework.messages import deser_string, hash256
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, assert_is_hex_string, assert_raises_rpc_error,
    )

FILTER_TYPES = ["basic"]

class GetBlockFilterTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-blockfilterindex"], []]

    def test_restart_after_tip_reorg(self):
        self.log.info("Test startup with a committed tip whose height entry was replaced")
        node = self.nodes[0]
        self.disconnect_nodes(0, 1)
        self.generatetodescriptor(node, 6, "raw(56)", sync_fun=self.no_op)
        saved_filters = {}

        def check_chain_filters():
            previous_header = bytes(32)
            for height in range(node.getblockcount() + 1):
                block_hash = node.getblockhash(height)
                result = node.getblockfilter(block_hash)
                header = hash256(hash256(bytes.fromhex(result['filter'])) + previous_header)
                assert_equal(result['header'], header[::-1].hex())
                if block_hash in saved_filters:
                    assert_equal(result, saved_filters[block_hash])
                saved_filters[block_hash] = result
                previous_header = header

        check_chain_filters()
        self.restart_node(0)  # Commit the locator at X before replacing its height entry with Y.
        committed_tip = node.getbestblockhash()
        height = node.getblockcount()
        node.invalidateblock(committed_tip)
        replacement = self.generatetodescriptor(node, 1, "raw(57)", sync_fun=self.no_op)[0]
        assert replacement != committed_tip
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.getindexinfo()['basic block filter index']['best_block_height'], height)
        check_chain_filters()
        node.kill_process()
        self.start_node(0)
        assert_equal(node.getbestblockhash(), committed_tip)
        check_chain_filters()

        # Further rewinds must preserve the original tip and build headers on the right parent.
        for descriptor in ("raw(58)", "raw(59)"):
            node.invalidateblock(node.getbestblockhash())
            self.generatetodescriptor(node, 1, descriptor, sync_fun=self.no_op)
            node.syncwithvalidationinterfacequeue()
            assert_equal(node.getblockcount(), height)
            check_chain_filters()
            assert_equal(node.getblockfilter(committed_tip), saved_filters[committed_tip])

    def run_test(self):
        # Create two chains by disconnecting nodes 0 & 1, mining, then reconnecting
        self.disconnect_nodes(0, 1)

        self.generate(self.nodes[0], 3, sync_fun=self.no_op)
        self.generate(self.nodes[1], 4, sync_fun=self.no_op)

        assert_equal(self.nodes[0].getblockcount(), 3)
        chain0_hashes = [self.nodes[0].getblockhash(block_height) for block_height in range(4)]

        # Reorg node 0 to a new chain
        self.connect_nodes(0, 1)
        self.sync_blocks()

        assert_equal(self.nodes[0].getblockcount(), 4)
        chain1_hashes = [self.nodes[0].getblockhash(block_height) for block_height in range(4)]

        # Test getblockfilter returns a filter for all blocks and filter types on active chain
        for block_hash in chain1_hashes:
            for filter_type in FILTER_TYPES:
                result = self.nodes[0].getblockfilter(block_hash, filter_type)
                assert_is_hex_string(result['filter'])

        # Test getblockfilter returns a filter for all blocks and filter types on stale chain
        for block_hash in chain0_hashes:
            for filter_type in FILTER_TYPES:
                result = self.nodes[0].getblockfilter(block_hash, filter_type)
                assert_is_hex_string(result['filter'])

        # Test getblockfilter with unknown block
        bad_block_hash = "0123456789abcdef" * 4
        assert_raises_rpc_error(-5, "Block not found", self.nodes[0].getblockfilter, bad_block_hash, "basic")

        # Test getblockfilter with undefined filter type
        genesis_hash = self.nodes[0].getblockhash(0)
        assert_raises_rpc_error(-5, "Unknown filtertype", self.nodes[0].getblockfilter, genesis_hash, "unknown")

        # Rewind across a parent whose height entry was overwritten before an unclean restart.
        stale_filter = self.nodes[0].getblockfilter(chain0_hashes[1])
        self.restart_node(0)
        self.nodes[0].invalidateblock(chain1_hashes[1])
        self.nodes[0].syncwithvalidationinterfacequeue()
        self.nodes[0].kill_process()
        self.start_node(0)
        assert_equal(self.nodes[0].getblockcount(), 4)
        self.nodes[1].invalidateblock(self.nodes[1].getbestblockhash())
        self.connect_nodes(0, 1)
        tip = self.generatetodescriptor(self.nodes[1], 2, "raw(55)", sync_fun=self.no_op)[-1]
        self.sync_blocks()
        assert_is_hex_string(self.nodes[0].getblockfilter(tip)['filter'])
        assert_equal(self.nodes[0].getblockfilter(chain0_hashes[1]), stale_filter)

        self.test_restart_after_tip_reorg()
        tip = self.nodes[0].getbestblockhash()
        tip_filter = self.nodes[0].getblockfilter(tip)

        # Test getblockfilter fails on node without compact block filter index
        self.restart_node(0, extra_args=["-blockfilterindex=0"])
        for filter_type in FILTER_TYPES:
            assert_raises_rpc_error(-1, "Index is not enabled for filtertype {}".format(filter_type),
                                    self.nodes[0].getblockfilter, genesis_hash, filter_type)

        # Both missing data and a damaged payload must be detected at startup.
        node = self.nodes[0]
        self.stop_node(0)
        filter_file = node.chain_path / "indexes" / "blockfilter" / "basic" / "fltr00000.dat"
        contents = filter_file.read_bytes()
        record = BytesIO(contents)
        record.seek(contents.index(bytes.fromhex(tip)[::-1]) + 32)
        payload = deser_string(record)
        assert_equal(payload.hex(), tip_filter['filter'])
        damaged = bytearray(contents)
        damaged[record.tell() - 1] ^= 1
        filter_file.write_bytes(damaged)
        with node.assert_debug_log(["Checksum mismatch in filter decode.", f"Cannot read basic block filter index tip {tip}"]):
            node.assert_start_raises_init_error()
        filter_file.unlink()
        with node.assert_debug_log([f"Cannot read basic block filter index tip {tip}"]):
            node.assert_start_raises_init_error()
        filter_file.write_bytes(contents)
        self.start_node(0)
        assert_equal(node.getblockfilter(tip), tip_filter)
        assert_equal(node.getblockfilter(chain0_hashes[1]), stale_filter)

if __name__ == '__main__':
    GetBlockFilterTest(__file__).main()
