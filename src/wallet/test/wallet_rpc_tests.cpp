// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <key.h>
#include <merkleblock.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <test/util/test_controls.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>
#include <wallet/context.h>
#include <wallet/rpc/util.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace wallet {
RPCHelpMan getauxblock();
RPCHelpMan importprunedfunds();

static std::string TestWalletName(const std::string& endpoint, std::optional<std::string> parameter = std::nullopt)
{
    JSONRPCRequest req;
    req.URI = endpoint;
    return EnsureUniqueWalletName(req, parameter ? &*parameter : nullptr);
}

BOOST_FIXTURE_TEST_SUITE(wallet_rpc_tests, BasicTestingSetup)

BOOST_FIXTURE_TEST_CASE(mining_payout_unload_lifetime, WalletTestingSetup)
{
    REQUIRE_WALLET_TESTS_ENABLED();
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    m_args.ForceSetArg("-keypool", "2");

    JSONRPCRequest request;
    request.context = &context;
    request.strMethod = "getauxblock";
    request.params = UniValue{UniValue::VARR};
    // Mainnet's unconnected fixture refuses mining after selecting the payout.
    // This also exercises reservation cleanup after an unsuccessful work request.
    const auto request_work = [&] {
        BOOST_CHECK_EXCEPTION(getauxblock().HandleRequest(request), UniValue, [](const UniValue& error) {
            return error["code"].getInt<int>() == RPC_CLIENT_NOT_CONNECTED;
        });
    };

    for (int i = 0; i < 3; ++i) {
        auto wallet = TestLoadWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS);
        BOOST_REQUIRE(AddWallet(context, wallet));
        BOOST_CHECK(wallet->NotifyUnload.empty());
        request_work();
        BOOST_CHECK_EQUAL(wallet->NotifyUnload.num_slots(), 1U);
        request_work();
        BOOST_CHECK_EQUAL(wallet->NotifyUnload.num_slots(), 1U);

        const std::weak_ptr<CWallet> weak_wallet{wallet};
        BOOST_CHECK(RemoveWallet(context, wallet, std::nullopt));
        BOOST_CHECK(wallet->NotifyUnload.empty());
        TestUnloadWallet(std::move(wallet));
        BOOST_CHECK(weak_wallet.expired());
    }
}

BOOST_FIXTURE_TEST_CASE(descriptor_expansion_reservation, WalletTestingSetup)
{
    REQUIRE_WALLET_TESTS_ENABLED();
    BOOST_CHECK(!m_wallet.IsDescriptorExpansionRunning());
    BOOST_CHECK(!m_wallet.AbortDescriptorExpansion());
    {
        WalletDescriptorExpansionReserver first{m_wallet};
        BOOST_REQUIRE(first.reserve());
        {
            WalletDescriptorExpansionReserver second{m_wallet};
            BOOST_CHECK(!second.reserve());
        }
        BOOST_CHECK(m_wallet.IsDescriptorExpansionRunning());
        BOOST_CHECK(m_wallet.AbortDescriptorExpansion());
        BOOST_CHECK(m_wallet.IsDescriptorExpansionAborted());
        BOOST_CHECK(!first.complete());
        BOOST_CHECK(m_wallet.IsDescriptorExpansionRunning());
    }
    BOOST_CHECK(!m_wallet.IsDescriptorExpansionRunning());
    {
        WalletDescriptorExpansionReserver next{m_wallet};
        BOOST_REQUIRE(next.reserve());
        BOOST_CHECK(!m_wallet.IsDescriptorExpansionAborted());
        BOOST_CHECK(next.complete());
        BOOST_CHECK(!m_wallet.AbortDescriptorExpansion());
        WalletDescriptorExpansionReserver other{m_wallet};
        BOOST_CHECK(other.reserve());
    }
    BOOST_CHECK(!m_wallet.IsDescriptorExpansionRunning());
    // Model an encrypted, already-locked wallet without creating any keypool.
    // Direct Lock() is also used by the GUI and must cancel an active expansion.
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.mapMasterKeys.emplace(0, CMasterKey{});
    }
    {
        WalletDescriptorExpansionReserver direct_lock{m_wallet};
        BOOST_REQUIRE(direct_lock.reserve());
        BOOST_CHECK(m_wallet.Lock());
        BOOST_CHECK(m_wallet.IsDescriptorExpansionAborted());
        BOOST_CHECK(!direct_lock.complete());
    }
    BOOST_CHECK(!m_wallet.IsDescriptorExpansionRunning());
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.mapMasterKeys.clear();
    }
}

BOOST_FIXTURE_TEST_CASE(importprunedfunds_write_failure, TestChain100Setup)
{
    REQUIRE_WALLET_TESTS_ENABLED();
    const CPubKey pubkey{coinbaseKey.GetPubKey()};
    const CBlock block{CreateAndProcessBlock({}, CScript() << ToByteVector(pubkey) << OP_CHECKSIG)};
    const CTransactionRef tx{block.vtx.at(0)};
    const Txid txid{tx->GetHash()};

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    const auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
    {
        LOCK2(wallet->cs_wallet, ::cs_main);
        const CChain& chain{m_node.chainman->ActiveChain()};
        wallet->SetLastBlockProcessed(chain.Height(), chain.Tip()->GetBlockHash());
    }
    {
        // The wallet owns the coinbase script but has not scanned the chain.
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        FlatSigningProvider provider;
        provider.keys.emplace(pubkey.GetID(), coinbaseKey);
        std::string error;
        auto descs{Parse("combo(" + HexStr(pubkey) + ")", provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        WalletDescriptor w_desc{std::move(descs.at(0)), 0, 0, 1, 1};
        BOOST_REQUIRE(wallet->AddWalletDescriptor(w_desc, provider, "", false));
    }
    BOOST_REQUIRE(AddWallet(context, wallet));

    DataStream proof{};
    proof << CMerkleBlock{block, std::set<Txid>{txid}};
    JSONRPCRequest request;
    request.context = &context;
    request.strMethod = "importprunedfunds";
    request.params = UniValue{UniValue::VARR};
    request.params.push_back(EncodeHexTx(*tx));
    request.params.push_back(HexStr(proof));

    DataStream key{};
    key << std::make_pair(DBKeys::TX, txid);
    const SerializeData tx_record{key.begin(), key.end()};
    auto& database{GetMockableDatabase(*wallet)};

    database.m_pass = false;
    BOOST_CHECK_EXCEPTION(importprunedfunds().HandleRequest(request), UniValue, [](const UniValue& error) {
        return error["code"].getInt<int>() == RPC_WALLET_ERROR;
    });
    BOOST_CHECK(!database.m_records.contains(tx_record));

    // Retrying once the database is writable again must store the transaction.
    database.m_pass = true;
    BOOST_CHECK(importprunedfunds().HandleRequest(request).isNull());
    BOOST_CHECK(database.m_records.contains(tx_record));

    BOOST_CHECK(RemoveWallet(context, wallet, std::nullopt));
}

BOOST_AUTO_TEST_CASE(ensure_unique_wallet_name)
{
    REQUIRE_WALLET_TESTS_ENABLED();
    // EnsureUniqueWalletName should only return if exactly one unique wallet name is provided
    BOOST_CHECK_EQUAL(TestWalletName("/wallet/foo"), "foo");
    BOOST_CHECK_EQUAL(TestWalletName("/wallet/foo", "foo"), "foo");
    BOOST_CHECK_EQUAL(TestWalletName("/", "foo"), "foo");
    BOOST_CHECK_EQUAL(TestWalletName("/bar", "foo"), "foo");

    BOOST_CHECK_THROW(TestWalletName("/"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/foo"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/wallet/foo", "bar"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/wallet/foo", "foobar"), UniValue);
    BOOST_CHECK_THROW(TestWalletName("/wallet/foobar", "foo"), UniValue);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
