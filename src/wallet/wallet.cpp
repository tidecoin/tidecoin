// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <tidecoin-build-config.h> // IWYU pragma: keep
#include <addresstype.h>
#include <blockfilter.h>
#include <chainparams.h>
#include <chain.h>
#include <coins.h>
#include <common/args.h>
#include <common/messages.h>
#include <common/settings.h>
#include <common/signmessage.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <external_signer.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/wallet.h>
#include <kernel/chain.h>
#include <kernel/mempool_removal_reason.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <node/types.h>
#include <outputtype.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <policy/truc_policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <pq/pqhd_kdf.h>
#include <pq/pqhd_params.h>
#include <pq/pq_scheme.h>
#include <random.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <support/allocators/zeroafterfree.h>
#include <support/cleanse.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/moneystr.h>
#include <util/result.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/crypter.h>
#include <wallet/db.h>
#include <wallet/external_signer_scriptpubkeyman.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/transaction.h>
#include <wallet/types.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>

#include <algorithm>
#include <cassert>
#include <condition_variable>
#include <exception>
#include <limits>
#include <optional>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <variant>


using common::AmountErrMsg;
using common::AmountHighWarn;
using common::PSBTError;
using interfaces::FoundBlock;
using util::ReplaceAll;
using util::ToString;

namespace wallet {

std::string CWallet::WalletCreationProgressTitle() const
{
    return strprintf("[%s] %s", DisplayName(), _("Creating wallet\u2026"));
}

void CWallet::StartWalletCreationProgress(uint64_t total_steps)
{
    StartWalletCreationProgress(total_steps, WalletCreationProgressTitle());
}

void CWallet::StartWalletCreationProgress(uint64_t total_steps, const std::string& title)
{
    if (total_steps == 0) return;

    m_wallet_creation_progress_title = title;
    m_wallet_creation_progress_total.store(total_steps);
    m_wallet_creation_progress_done.store(0);
    m_wallet_creation_progress_last_percent.store(-1);
    m_wallet_creation_progress_active.store(true, std::memory_order_release);
    const bool report_globally = m_wallet_creation_progress_title == WalletCreationProgressTitle();
    if (HaveChain() && report_globally) {
        chain().showProgress(m_wallet_creation_progress_title, 0, /*resume_possible=*/false);
    }
    if (!report_globally) {
        ShowProgress(m_wallet_creation_progress_title, 0);
    }
}

void CWallet::FinishWalletCreationProgress()
{
    const bool was_active = m_wallet_creation_progress_active.exchange(false, std::memory_order_release);
    if (!was_active) return;

    const bool report_globally = m_wallet_creation_progress_title == WalletCreationProgressTitle();
    if (HaveChain() && report_globally) {
        chain().showProgress(m_wallet_creation_progress_title, 100, /*resume_possible=*/false);
    }
    if (!report_globally) {
        ShowProgress(m_wallet_creation_progress_title, 100);
    }

    m_wallet_creation_progress_total.store(0);
    m_wallet_creation_progress_done.store(0);
    m_wallet_creation_progress_last_percent.store(-1);
}

void CWallet::WalletCreationProgressStep()
{
    if (!m_wallet_creation_progress_active.load(std::memory_order_acquire)) return;

    const uint64_t total = m_wallet_creation_progress_total.load();
    if (total == 0) return;

    const uint64_t done = m_wallet_creation_progress_done.fetch_add(1) + 1;

    int percent = static_cast<int>((done * 100) / total);
    if (done > 0 && percent == 0) percent = 1;
    if (percent >= 100) percent = 99;

    const int last = m_wallet_creation_progress_last_percent.load();
    if (percent == last) return;
    m_wallet_creation_progress_last_percent.store(percent);
    const bool report_globally = m_wallet_creation_progress_title == WalletCreationProgressTitle();
    if (HaveChain() && report_globally) {
        chain().showProgress(m_wallet_creation_progress_title, percent, /*resume_possible=*/false);
    }
    if (!report_globally) {
        ShowProgress(m_wallet_creation_progress_title, percent);
    }
}

bool AddWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    const auto update_function = [&wallet_name](common::SettingsValue& setting_value) {
        if (!setting_value.isArray()) setting_value.setArray();
        for (const auto& value : setting_value.getValues()) {
            if (value.isStr() && value.get_str() == wallet_name) return interfaces::SettingsAction::SKIP_WRITE;
        }
        setting_value.push_back(wallet_name);
        return interfaces::SettingsAction::WRITE;
    };
    return chain.updateRwSetting("wallet", update_function);
}

bool RemoveWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    const auto update_function = [&wallet_name](common::SettingsValue& setting_value) {
        if (!setting_value.isArray()) return interfaces::SettingsAction::SKIP_WRITE;
        common::SettingsValue new_value(common::SettingsValue::VARR);
        for (const auto& value : setting_value.getValues()) {
            if (!value.isStr() || value.get_str() != wallet_name) new_value.push_back(value);
        }
        if (new_value.size() == setting_value.size()) return interfaces::SettingsAction::SKIP_WRITE;
        setting_value = std::move(new_value);
        return interfaces::SettingsAction::WRITE;
    };
    return chain.updateRwSetting("wallet", update_function);
}

static void UpdateWalletSetting(interfaces::Chain& chain,
                                const std::string& wallet_name,
                                std::optional<bool> load_on_startup,
                                std::vector<bilingual_str>& warnings)
{
    if (!load_on_startup) return;
    if (load_on_startup.value() && !AddWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."));
    } else if (!load_on_startup.value() && !RemoveWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."));
    }
}

/**
 * Refresh mempool status so the wallet is in an internally consistent state and
 * immediately knows the transaction's status: Whether it can be considered
 * trusted and is eligible to be abandoned ...
 */
static void RefreshMempoolStatus(CWalletTx& tx, interfaces::Chain& chain)
{
    if (chain.isInMempool(tx.GetHash())) {
        tx.m_state = TxStateInMempool();
    } else if (tx.state<TxStateInMempool>()) {
        tx.m_state = TxStateInactive();
    }
}

bool AddWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    assert(wallet);
    std::vector<std::shared_ptr<CWallet>>::const_iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i != context.wallets.end()) return false;
    context.wallets.push_back(wallet);
    wallet->ConnectScriptPubKeyManNotifiers();
    wallet->NotifyCanGetAddressesChanged();
    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start, std::vector<bilingual_str>& warnings)
{
    assert(wallet);

    interfaces::Chain& chain = wallet->chain();
    std::string name = wallet->GetName();
    WITH_LOCK(wallet->cs_wallet, wallet->WriteBestBlock());

    // Unregister with the validation interface which also drops shared pointers.
    wallet->m_chain_notifications_handler.reset();
    {
        LOCK(context.wallets_mutex);
        std::vector<std::shared_ptr<CWallet>>::iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
        if (i == context.wallets.end()) return false;
        context.wallets.erase(i);
    }
    // Notify unload so that upper layers release the shared pointer.
    wallet->NotifyUnload();

    // Write the wallet setting
    UpdateWalletSetting(chain, name, load_on_start, warnings);

    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start)
{
    std::vector<bilingual_str> warnings;
    return RemoveWallet(context, wallet, load_on_start, warnings);
}

std::vector<std::shared_ptr<CWallet>> GetWallets(WalletContext& context)
{
    LOCK(context.wallets_mutex);
    return context.wallets;
}

std::shared_ptr<CWallet> GetDefaultWallet(WalletContext& context, size_t& count)
{
    LOCK(context.wallets_mutex);
    count = context.wallets.size();
    return count == 1 ? context.wallets[0] : nullptr;
}

std::shared_ptr<CWallet> GetWallet(WalletContext& context, const std::string& name)
{
    LOCK(context.wallets_mutex);
    for (const std::shared_ptr<CWallet>& wallet : context.wallets) {
        if (wallet->GetName() == name) return wallet;
    }
    return nullptr;
}

std::unique_ptr<interfaces::Handler> HandleLoadWallet(WalletContext& context, LoadWalletFn load_wallet)
{
    LOCK(context.wallets_mutex);
    auto it = context.wallet_load_fns.emplace(context.wallet_load_fns.end(), std::move(load_wallet));
    return interfaces::MakeCleanupHandler([&context, it] { LOCK(context.wallets_mutex); context.wallet_load_fns.erase(it); });
}

void NotifyWalletLoaded(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    for (auto& load_wallet : context.wallet_load_fns) {
        load_wallet(interfaces::MakeWallet(context, wallet));
    }
}

static GlobalMutex g_loading_wallet_mutex;
static GlobalMutex g_wallet_release_mutex;
static std::condition_variable g_wallet_release_cv;
static std::set<std::string> g_loading_wallet_set GUARDED_BY(g_loading_wallet_mutex);
static std::set<std::string> g_unloading_wallet_set GUARDED_BY(g_wallet_release_mutex);

// Custom deleter for shared_ptr<CWallet>.
static void FlushAndDeleteWallet(CWallet* wallet)
{
    const std::string name = wallet->GetName();
    wallet->WalletLogPrintf("Releasing wallet %s..\n", name);
    delete wallet;
    // Wallet is now released, notify WaitForDeleteWallet, if any.
    {
        LOCK(g_wallet_release_mutex);
        if (g_unloading_wallet_set.erase(name) == 0) {
            // WaitForDeleteWallet was not called for this wallet, all done.
            return;
        }
    }
    g_wallet_release_cv.notify_all();
}

void WaitForDeleteWallet(std::shared_ptr<CWallet>&& wallet)
{
    // Mark wallet for unloading.
    const std::string name = wallet->GetName();
    {
        LOCK(g_wallet_release_mutex);
        g_unloading_wallet_set.insert(name);
        // Do not expect to be the only one removing this wallet.
        // Multiple threads could simultaneously be waiting for deletion.
    }

    // Time to ditch our shared_ptr and wait for FlushAndDeleteWallet call.
    wallet.reset();
    {
        WAIT_LOCK(g_wallet_release_mutex, lock);
        while (g_unloading_wallet_set.count(name) == 1) {
            g_wallet_release_cv.wait(lock);
        }
    }
}

namespace {
std::shared_ptr<CWallet> LoadWalletInternal(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings, RestoreScanInfo* restore_info = nullptr)
{
    try {
        std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
        if (!database) {
            error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
            return nullptr;
        }

        context.chain->initMessage(_("Loading wallet…"));
        std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), options.create_flags, error, warnings, restore_info);
        if (!wallet) {
            error = Untranslated("Wallet loading failed.") + Untranslated(" ") + error;
            status = DatabaseStatus::FAILED_LOAD;
            return nullptr;
        }

        NotifyWalletLoaded(context, wallet);
        AddWallet(context, wallet);
        wallet->postInitProcess();

        // Write the wallet setting
        UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

        return wallet;
    } catch (const std::runtime_error& e) {
        error = Untranslated(e.what());
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
}

template <typename T, typename A>
void CleanseAndClearVector(std::vector<T, A>& vec)
{
    if (!vec.empty()) {
        memory_cleanse(vec.data(), vec.size() * sizeof(T));
    }
    vec.clear();
    vec.shrink_to_fit();
}

class FastWalletRescanFilter
{
public:
    FastWalletRescanFilter(const CWallet& wallet) : m_wallet(wallet)
    {
        // create initial filter with scripts from all ScriptPubKeyMans
        for (auto spkm : m_wallet.GetAllScriptPubKeyMans()) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
            assert(desc_spkm != nullptr);
            AddScriptPubKeys(desc_spkm);
            // save each range descriptor's end for possible future filter updates
            {
                LOCK(desc_spkm->cs_desc_man);
                if (desc_spkm->GetWalletDescriptor().descriptor->IsRange()) {
                    m_last_range_ends.emplace(desc_spkm->GetID(), desc_spkm->GetEndRange());
                }
            }
        }
    }

    void UpdateIfNeeded()
    {
        // repopulate filter with new scripts if top-up has happened since last iteration
        for (const auto& [desc_spkm_id, last_range_end] : m_last_range_ends) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(desc_spkm_id))};
            assert(desc_spkm != nullptr);
            int32_t current_range_end{desc_spkm->GetEndRange()};
            if (current_range_end > last_range_end) {
                AddScriptPubKeys(desc_spkm, last_range_end);
                m_last_range_ends.at(desc_spkm->GetID()) = current_range_end;
            }
        }
    }

    std::optional<bool> MatchesBlock(const uint256& block_hash) const
    {
        return m_wallet.chain().blockFilterMatchesAny(BlockFilterType::BASIC, block_hash, m_filter_set);
    }

private:
    const CWallet& m_wallet;
    /** Map for keeping track of each range descriptor's last seen end range.
      * This information is used to detect whether new addresses were derived
      * (that is, if the current end range is larger than the saved end range)
      * after processing a block and hence a filter set update is needed to
      * take possible keypool top-ups into account.
      */
    std::map<uint256, int32_t> m_last_range_ends;
    GCSFilter::ElementSet m_filter_set;

    void AddScriptPubKeys(const DescriptorScriptPubKeyMan* desc_spkm, int32_t last_range_end = 0)
    {
        for (const auto& script_pub_key : desc_spkm->GetScriptPubKeys(last_range_end)) {
            m_filter_set.emplace(script_pub_key.begin(), script_pub_key.end());
        }
    }
};
} // namespace

std::shared_ptr<CWallet> LoadWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings, RestoreScanInfo* restore_info)
{
    auto result = WITH_LOCK(g_loading_wallet_mutex, return g_loading_wallet_set.insert(name));
    if (!result.second) {
        error = Untranslated("Wallet already loading.");
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
    auto wallet = LoadWalletInternal(context, name, load_on_start, options, status, error, warnings, restore_info);
    WITH_LOCK(g_loading_wallet_mutex, g_loading_wallet_set.erase(result.first));
    return wallet;
}

std::shared_ptr<CWallet> CreateWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    uint64_t wallet_creation_flags = options.create_flags;
    const SecureString& passphrase = options.create_passphrase;

    // Only descriptor wallets can be created
    Assert(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS);
    options.require_format = DatabaseFormat::SQLITE;

    // Indicate that the wallet is actually supposed to be blank and not just blank to make it encrypted
    bool create_blank = (wallet_creation_flags & WALLET_FLAG_BLANK_WALLET);

    // Born encrypted wallets need to be created blank first.
    if (!passphrase.empty()) {
        wallet_creation_flags |= WALLET_FLAG_BLANK_WALLET;
    }

    // Private keys must be disabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Private keys must be disabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Do not allow a passphrase when private keys are disabled
    if (!passphrase.empty() && (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Wallet::Verify will check if we're trying to create a wallet with a duplicate name.
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
    if (!database) {
        error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_VERIFY;
        return nullptr;
    }

    // Make the wallet
    context.chain->initMessage(_("Loading wallet…"));
    std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), wallet_creation_flags, error, warnings);
    if (!wallet) {
        error = Untranslated("Wallet creation failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Encrypt the wallet
    if (!passphrase.empty() && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        const auto close_failed_wallet = [&] {
            wallet->Lock();
            // Attachment registers a shared reference with chain notifications.
            // Release it before returning so the retained file can be reloaded.
            wallet->m_chain_notifications_handler.reset();
            WaitForDeleteWallet(std::move(wallet));
        };
        if (!wallet->EncryptWallet(passphrase)) {
            error = Untranslated("Error: Wallet created but failed to encrypt.");
            status = DatabaseStatus::FAILED_ENCRYPT;
            close_failed_wallet();
            return nullptr;
        }
        if (!create_blank) {
            // Encryption has committed. Failed initialization retains a blank
            // encrypted file that can be loaded and provisioned later.
            try {
                if (!wallet->Unlock(passphrase)) {
                    throw std::runtime_error("Could not unlock the newly encrypted wallet");
                }
                LOCK(wallet->cs_wallet);
                wallet->SetupDescriptorScriptPubKeyMans();
            } catch (const std::exception& e) {
                close_failed_wallet();
                error = Untranslated(strprintf("Wallet '%s' was created and encrypted, but initialization failed. "
                    "The wallet file has been retained. After resolving the database error, use loadwallet to load it, "
                    "walletpassphrase to unlock it, then createpqhdseed and setpqhdseed to complete initialization. Reason: %s", name, e.what()));
                status = DatabaseStatus::FAILED_CREATE;
                return nullptr;
            } catch (...) {
                close_failed_wallet();
                throw;
            }
            wallet->Lock();
        }
    }

    NotifyWalletLoaded(context, wallet);
    AddWallet(context, wallet);
    wallet->postInitProcess();

    // Write the wallet settings
    UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

    status = DatabaseStatus::SUCCESS;
    return wallet;
}

// Re-creates wallet from the backup file by renaming and moving it into the wallet's directory.
// If 'load_after_restore=true', the wallet object will be fully initialized and appended to the context.
std::shared_ptr<CWallet> RestoreWallet(WalletContext& context, const fs::path& backup_file, const std::string& wallet_name, std::optional<bool> load_on_start, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings, bool load_after_restore)
{
    DatabaseOptions options;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;

    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::u8path(wallet_name));
    auto wallet_file = wallet_path / "wallet.dat";
    bool wallet_path_created = false;
    bool wallet_file_owned = false;
    bool restored = false;
    std::shared_ptr<CWallet> wallet;
    RestoreScanInfo restore_info;

    try {
        if (!fs::exists(backup_file)) {
            error = Untranslated("Backup file does not exist");
            status = DatabaseStatus::FAILED_INVALID_BACKUP_FILE;
            return nullptr;
        }

        if (fs::exists(wallet_path)) {
            if (!fs::is_directory(wallet_path) || fs::symlink_status(wallet_file).type() != fs::file_type::not_found) {
                error = Untranslated(strprintf("Failed to create database path '%s'. Database already exists.", fs::PathToString(wallet_path)));
                status = DatabaseStatus::FAILED_ALREADY_EXISTS;
                return nullptr;
            }
        } else {
            wallet_path_created = TryCreateDirectories(wallet_path);
            if (!wallet_path_created) {
                error = Untranslated(strprintf("Failed to create database path '%s'.", fs::PathToString(wallet_path)));
                status = DatabaseStatus::FAILED_BAD_PATH;
                return nullptr;
            }
        }

        // copy_file can leave a partial destination on an I/O error. The destination
        // was absent above; retain it only if another creator won the file-exists race.
        wallet_file_owned = true;
        try {
            restored = fs::copy_file(backup_file, wallet_file, fs::copy_options::none);
        } catch (const fs::filesystem_error& e) {
            wallet_file_owned = e.code() != std::errc::file_exists;
            throw;
        }
        if (!restored) throw std::runtime_error("Failed to copy wallet backup");

        if (load_after_restore) {
            wallet = LoadWallet(context, wallet_name, load_on_start, options, status, error, warnings, &restore_info);
            restored = wallet != nullptr;
        }
    } catch (const std::exception& e) {
        assert(!wallet);
        restored = false;
        status = DatabaseStatus::FAILED_LOAD;
        if (!error.empty()) error += Untranslated("\n");
        error += Untranslated(strprintf("Unexpected exception: %s", e.what()));
    }

    // Remove created wallet files/directories after a copy or load failure.
    if (!restored) {
        std::error_code ec;
        if (wallet_file_owned) fs::remove(wallet_file, ec);
        if (wallet_path_created) {
            if (fs::is_empty(wallet_path, ec)) {
                fs::remove(wallet_path, ec);
            }
        }
    }

    if (wallet && restore_info.encrypted_with_private_keys) {
        if (restore_info.height) {
            warnings.push_back(strprintf(_(
                "This wallet is encrypted. Payments to addresses given out after this backup was made may be missing "
                "until the wallet is unlocked and the blockchain is scanned again: run \"walletpassphrase\", then \"rescanblockchain %d\". "
                "If the backup was made from a wallet that was itself restored and not yet scanned this way, "
                "start from the height of the earlier backup, or lower."), *restore_info.height));
        } else {
            warnings.push_back(_(
                "This wallet is encrypted. Payments to addresses given out after this backup was made may be missing "
                "until the wallet is unlocked and the blockchain is scanned again: run \"walletpassphrase\", then \"rescanblockchain\"; "
                "without a height it scans the whole blockchain."));
        }
        if (restore_info.missing_blocks) {
            warnings.push_back(_("This node has pruned blocks needed for that scan; use a node that still has them."));
        }
    }

    return wallet;
}

/** @defgroup mapWallet
 *
 * @{
 */

const CWalletTx* CWallet::GetWalletTx(const Txid& hash) const
{
    AssertLockHeld(cs_wallet);
    const auto it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

/* Given a wallet passphrase string and an unencrypted master key, determine the proper key
 * derivation parameters (should take at least 100ms) and encrypt the master key. */
static bool EncryptMasterKey(const SecureString& wallet_passphrase, const CKeyingMaterial& plain_master_key, CMasterKey& master_key)
{
    CMasterKey updated{master_key};
    CCrypter crypter;
    for (unsigned int sample = 0; sample < 2; ++sample) {
        const auto start{SteadyClock::now()};
        if (!crypter.SetKeyFromPassphrase(wallet_passphrase, updated.vchSalt, updated.nDeriveIterations, updated.nDerivationMethod)) return false;
        const auto elapsed{std::chrono::duration_cast<std::chrono::nanoseconds>(SteadyClock::now() - start)};
        const auto estimate{CalibrateDeriveIterations(updated.nDeriveIterations, elapsed)};
        if (!estimate) return false;
        updated.nDeriveIterations = (uint64_t{updated.nDeriveIterations} * sample + *estimate) / (sample + 1);
    }
    updated.nDeriveIterations = std::max(updated.nDeriveIterations, CMasterKey::DEFAULT_DERIVE_ITERATIONS);
    if (!crypter.SetKeyFromPassphrase(wallet_passphrase, updated.vchSalt, updated.nDeriveIterations, updated.nDerivationMethod) ||
        !crypter.Encrypt(plain_master_key, updated.vchCryptedKey)) return false;
    master_key = std::move(updated);

    return true;
}

static bool DecryptMasterKey(const SecureString& wallet_passphrase, const CMasterKey& master_key, CKeyingMaterial& plain_master_key)
{
    CCrypter crypter;
    if (!crypter.SetKeyFromPassphrase(wallet_passphrase, master_key.vchSalt, master_key.nDeriveIterations, master_key.nDerivationMethod)) {
        return false;
    }
    if (!crypter.Decrypt(master_key.vchCryptedKey, plain_master_key)) {
        return false;
    }
    // Valid CBC padding alone does not authenticate the passphrase. In
    // particular, reject wrong-length candidates even for an empty wallet.
    if (plain_master_key.size() != WALLET_CRYPTO_KEY_SIZE) {
        CleanseAndClearVector(plain_master_key);
        return false;
    }
    return true;
}

static std::optional<pqhd::SecureSeed32> DecryptPQHDSeed(const CKeyingMaterial& master_key,
                                                      const uint256& seed_id,
                                                      std::span<const unsigned char> ciphertext)
{
    CKeyingMaterial plaintext;
    if (!DecryptSecret(master_key, ciphertext, seed_id, plaintext)) return std::nullopt;
    pqhd::SecureSeed32 seed;
    const bool valid_size{seed.Set(plaintext)};
    CleanseAndClearVector(plaintext);
    if (!valid_size || pqhd::ComputeSeedID32AsUint256(seed.Span()) != seed_id) return std::nullopt;
    return seed;
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CKeyingMaterial plain_master_key;

    try {
        LOCK(cs_wallet);
        for (const auto& [_, master_key] : mapMasterKeys)
        {
            if (!DecryptMasterKey(strWalletPassphrase, master_key, plain_master_key)) {
                continue; // try another master key
            }
            if (Unlock(plain_master_key)) {
                return true;
            }
        }
    } catch (const std::runtime_error& e) {
        throw WalletOperationError(e.what());
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    LOCK2(m_relock_mutex, cs_wallet);
    const bool was_locked{IsLocked()};
    CKeyingMaterial plain_master_key;
    try {
        for (auto& [master_key_id, master_key] : mapMasterKeys) {
            if (!DecryptMasterKey(strOldWalletPassphrase, master_key, plain_master_key)) continue;
            if (!Unlock(plain_master_key)) continue;
            // Restore the lock before any fallible calibration or persistence work.
            if (was_locked) Lock();
            CMasterKey updated{master_key};
            if (!EncryptMasterKey(strNewWalletPassphrase, plain_master_key, updated)) {
                throw WalletOperationError("Unable to derive or encrypt the new wallet master key");
            }
            if (!RunWithinTxn(GetDatabase(), "wallet passphrase change", [&](WalletBatch& batch) {
                    return batch.WriteMasterKey(master_key_id, updated);
                })) {
                throw WalletOperationError("Unable to save the new wallet passphrase");
            }
            master_key = std::move(updated);
            WalletLogPrintf("Wallet passphrase changed to an nDeriveIterations of %u\n", master_key.nDeriveIterations);
            return true;
        }
    } catch (const std::runtime_error& e) {
        throw WalletOperationError(e.what());
    }

    return false;
}

void CWallet::SetLastBlockProcessedInMem(int block_height, uint256 block_hash)
{
    AssertLockHeld(cs_wallet);

    m_last_block_processed = block_hash;
    m_last_block_processed_height = block_height;
    m_target_height_for_outputs.store(std::max(block_height + 1, 0), std::memory_order_relaxed);
}

void CWallet::SetLastBlockProcessed(int block_height, uint256 block_hash)
{
    AssertLockHeld(cs_wallet);

    SetLastBlockProcessedInMem(block_height, block_hash);
    WriteBestBlock();
}

std::set<Txid> CWallet::GetConflicts(const Txid& txid) const
{
    std::set<Txid> result;
    AssertLockHeld(cs_wallet);

    const auto it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const CTransactionRef& tx) const
{
    AssertLockHeld(cs_wallet);
    const Txid& txid = tx->GetHash();
    for (unsigned int i = 0; i < tx->vout.size(); ++i) {
        if (IsSpent(COutPoint(txid, i))) {
            return true;
        }
    }
    return false;
}

void CWallet::Close()
{
    GetDatabase().Close();
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it) {
        const CWalletTx* wtx = &mapWallet.at(it->second);
        if (wtx->nOrderPos < nMinOrderPos) {
            nMinOrderPos = wtx->nOrderPos;
            copyFrom = wtx;
        }
    }

    if (!copyFrom) {
        return;
    }

    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const Txid& hash = it->second;
        CWalletTx* copyTo = &mapWallet.at(hash);
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const COutPoint& outpoint) const
{
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
        const Txid& txid = it->second;
        const auto mit = mapWallet.find(txid);
        if (mit != mapWallet.end()) {
            const auto& wtx = mit->second;
            if (!wtx.isAbandoned() && !wtx.isBlockConflicted() && !wtx.isMempoolConflicted())
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const Txid& txid)
{
    mapTxSpends.insert(std::make_pair(outpoint, txid));

    UnlockCoin(outpoint);

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const CWalletTx& wtx)
{
    if (wtx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : wtx.tx->vin)
        AddToSpends(txin.prevout, wtx.GetHash());
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    // Only descriptor wallets can be encrypted
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    if (IsCrypted())
        return false;

    CKeyingMaterial plain_master_key;
    std::exception_ptr setup_error;

    plain_master_key.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(plain_master_key);

    CMasterKey master_key;

    master_key.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(master_key.vchSalt);

    if (!EncryptMasterKey(strWalletPassphrase, plain_master_key, master_key)) {
        return false;
    }
    WalletLogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", master_key.nDeriveIterations);

    {
        LOCK2(m_relock_mutex, cs_wallet);
        if (IsCrypted() || nMasterKeyMaxID == std::numeric_limits<unsigned int>::max()) return false;
        const unsigned int new_master_key_id{nMasterKeyMaxID + 1};
        if (!RunWithinTxn(GetDatabase(), "wallet encryption", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                if (!batch.WriteMasterKey(new_master_key_id, master_key)) return false;
                for (const auto& [id, spk_man] : m_spk_managers) {
                    if (!spk_man->Encrypt(plain_master_key, &batch)) return false;
                }
                // Publish encrypted PQHD seeds only after all key and seed writes commit.
                for (const auto& [seed_id, seed_state] : m_pqhd_seeds) {
                    if (seed_state.encrypted) continue;
                    CKeyingMaterial plaintext_seed{seed_state.seed.begin(), seed_state.seed.end()};
                    PQHDCryptedSeed record;
                    record.nCreateTime = seed_state.create_time;
                    if (!EncryptSecret(plain_master_key, plaintext_seed, seed_id, record.crypted_seed)) return false;
                    if (!batch.WriteCryptedPQHDSeed(seed_id, record) || !batch.ErasePQHDSeed(seed_id)) return false;
                    batch.RegisterTxnListener({
                        .on_commit = [this, seed_id, encrypted = std::move(record.crypted_seed)]() mutable {
                            LOCK(cs_wallet);
                            auto& state = m_pqhd_seeds.at(seed_id);
                            CleanseAndClearVector(state.seed);
                            state.crypted_seed = std::move(encrypted);
                            state.encrypted = true;
                        },
                        .on_abort = {},
                    });
                }
                return true;
            })) return false;
        nMasterKeyMaxID = new_master_key_id;
        mapMasterKeys[new_master_key_id] = std::move(master_key);

        Lock();
        try {
            if (!Unlock(strWalletPassphrase)) {
                throw std::runtime_error(std::string(__func__) + ": Failed to unlock wallet after encrypting keys");
            }
            // Encryption is already committed. Only this new setup can roll back.
            if (!IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET)) {
                SetupDescriptorScriptPubKeyMans();
            }
        } catch (...) {
            setup_error = std::current_exception();
        }
        // Relock and attempt the rewrite even if new descriptor setup failed.
        Lock();

        // Need to completely rewrite the wallet file; if we don't, the database might keep
        // bits of the unencrypted private key in slack space in the database file.
        GetDatabase().Rewrite();
    }
    NotifyStatusChanged(this);

    if (setup_error) {
        try {
            std::rethrow_exception(setup_error);
        } catch (const std::exception& e) {
            throw std::runtime_error(strprintf("Wallet was encrypted and locked, but replacement-seed setup failed. Existing active descriptors remain in use; no replacement seed was installed. Reason: %s", e.what()));
        } catch (...) {
            throw std::runtime_error("Wallet was encrypted and locked, but replacement-seed setup failed. Existing active descriptors remain in use; no replacement seed was installed. Reason: unknown error");
        }
    }
    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    WalletBatch batch(GetDatabase());

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx into a sorted-by-time multimap.
    typedef std::multimap<int64_t, CWalletTx*> TxItems;
    TxItems txByTime;

    for (auto& entry : mapWallet)
    {
        CWalletTx* wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, wtx));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second;
        int64_t& nOrderPos = pwtx->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
    }
    batch.WriteOrderPosNext(nOrderPosNext);

    return DBErrors::LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    int64_t nRet = nOrderPosNext++;
    if (batch) {
        batch->WriteOrderPosNext(nOrderPosNext);
    } else {
        WalletBatch(GetDatabase()).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (auto& [_, wtx] : mapWallet)
            wtx.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const Txid& originalHash, const Txid& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    // Refresh mempool status without waiting for transactionRemovedFromMempool or transactionAddedToMempool
    RefreshMempoolStatus(wtx, chain());

    WalletBatch batch(GetDatabase());

    bool success = true;
    if (!batch.WriteTx(wtx)) {
        WalletLogPrintf("%s: Updating batch tx %s failed\n", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(originalHash, CT_UPDATED);

    return success;
}

void CWallet::SetSpentKeyState(WalletBatch& batch, const Txid& hash, unsigned int n, bool used, std::set<CTxDestination>& tx_destinations)
{
    AssertLockHeld(cs_wallet);
    const CWalletTx* srctx = GetWalletTx(hash);
    if (!srctx) return;

    CTxDestination dst;
    if (ExtractDestination(srctx->tx->vout[n].scriptPubKey, dst)) {
        if (IsMine(dst)) {
            if (used != IsAddressPreviouslySpent(dst)) {
                if (used) {
                    tx_destinations.insert(dst);
                }
                SetAddressPreviouslySpent(batch, dst, used);
            }
        }
    }
}

bool CWallet::IsSpentKey(const CScript& scriptPubKey) const
{
    AssertLockHeld(cs_wallet);
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest)) {
        return false;
    }
    if (IsAddressPreviouslySpent(dest)) {
        return true;
    }
    return false;
}

CWalletTx* CWallet::AddToWallet(CTransactionRef tx, const TxState& state, const UpdateWalletTxFn& update_wtx, bool rescanning_old_block)
{
    LOCK(cs_wallet);

    WalletBatch batch(GetDatabase());

    Txid hash = tx->GetHash();

    if (IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
        // Mark used destinations
        std::set<CTxDestination> tx_destinations;

        for (const CTxIn& txin : tx->vin) {
            const COutPoint& op = txin.prevout;
            SetSpentKeyState(batch, op.hash, op.n, true, tx_destinations);
        }

        MarkDestinationsDirty(tx_destinations);
    }

    // Inserts only if not already there, returns tx inserted or tx found
    auto ret = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(tx, state));
    CWalletTx& wtx = (*ret.first).second;
    bool fInsertedNew = ret.second;
    bool fUpdated = update_wtx && update_wtx(wtx, fInsertedNew);
    if (fInsertedNew) {
        wtx.nTimeReceived = GetTime();
        wtx.nOrderPos = IncOrderPosNext(&batch);
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
        wtx.nTimeSmart = ComputeTimeSmart(wtx, rescanning_old_block);
        AddToSpends(wtx);

        // Update birth time when tx time is older than it.
        MaybeUpdateBirthTime(wtx.GetTxTime());
    }

    if (!fInsertedNew)
    {
        if (state.index() != wtx.m_state.index()) {
            wtx.m_state = state;
            fUpdated = true;
        } else {
            assert(TxStateSerializedIndex(wtx.m_state) == TxStateSerializedIndex(state));
            assert(TxStateSerializedBlockHash(wtx.m_state) == TxStateSerializedBlockHash(state));
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // TODO: Store all versions of the transaction, instead of just one.
        if (tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(tx);
            fUpdated = true;
        }
    }

    // Mark inactive coinbase transactions and their descendants as abandoned
    if (wtx.IsCoinBase() && wtx.isInactive()) {
        std::vector<CWalletTx*> txs{&wtx};

        TxStateInactive inactive_state = TxStateInactive{/*abandoned=*/true};

        while (!txs.empty()) {
            CWalletTx* desc_tx = txs.back();
            txs.pop_back();
            desc_tx->m_state = inactive_state;
            // Break caches since we have changed the state
            desc_tx->MarkDirty();
            batch.WriteTx(*desc_tx);
            MarkInputsDirty(desc_tx->tx);
            for (unsigned int i = 0; i < desc_tx->tx->vout.size(); ++i) {
                COutPoint outpoint(desc_tx->GetHash(), i);
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(outpoint);
                for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
                    const auto wit = mapWallet.find(it->second);
                    if (wit != mapWallet.end()) {
                        txs.push_back(&wit->second);
                    }
                }
            }
        }
    }

    //// debug print
    WalletLogPrintf("AddToWallet %s  %s%s %s\n", hash.ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""), TxStateString(state));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!batch.WriteTx(wtx))
            return nullptr;

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    // Cache the outputs that belong to the wallet
    RefreshTXOsFromTx(wtx);

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(hash, fInsertedNew ? CT_NEW : CT_UPDATED);

#if HAVE_SYSTEM
    // notify an external script when a wallet transaction comes in or is updated
    std::string strCmd = m_notify_tx_changed_script;

    if (!strCmd.empty())
    {
        ReplaceAll(strCmd, "%s", hash.GetHex());
        if (auto* conf = wtx.state<TxStateConfirmed>())
        {
            ReplaceAll(strCmd, "%b", conf->confirmed_block_hash.GetHex());
            ReplaceAll(strCmd, "%h", ToString(conf->confirmed_block_height));
        } else {
            ReplaceAll(strCmd, "%b", "unconfirmed");
            ReplaceAll(strCmd, "%h", "-1");
        }
#ifndef WIN32
        // Substituting the wallet name isn't currently supported on windows
        // because windows shell escaping has not been implemented yet:
        // https://github.com/bitcoin/bitcoin/pull/13339#issuecomment-537384875
        // A few ways it could be implemented in the future are described in:
        // https://github.com/bitcoin/bitcoin/pull/13339#issuecomment-461288094
        ReplaceAll(strCmd, "%w", ShellEscape(GetName()));
#endif
        std::thread t(runCommand, strCmd);
        t.detach(); // thread runs free
    }
#endif

    return &wtx;
}

bool CWallet::LoadToWallet(const Txid& hash, const UpdateWalletTxFn& fill_wtx)
{
    const auto& ins = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(nullptr, TxStateInactive{}));
    CWalletTx& wtx = ins.first->second;
    if (!fill_wtx(wtx, ins.second)) {
        return false;
    }
    // If wallet doesn't have a chain (e.g when using tidecoin-wallet tool),
    // don't bother to update txn.
    if (HaveChain()) {
      wtx.updateState(chain());
    }
    if (/* insertion took place */ ins.second) {
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
    }
    AddToSpends(wtx);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (auto* prev = prevtx.state<TxStateBlockConflicted>()) {
                MarkConflicted(prev->conflicting_block_hash, prev->conflicting_block_height, wtx.GetHash());
            }
        }
    }

    // Update birth time when tx time is older than it.
    MaybeUpdateBirthTime(wtx.GetTxTime());

    // Make sure the tx outputs are known by the wallet
    RefreshTXOsFromTx(wtx);
    return true;
}

bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const SyncTxState& state, bool fUpdate, bool rescanning_old_block)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        if (auto* conf = std::get_if<TxStateConfirmed>(&state)) {
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        WalletLogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), conf->confirmed_block_hash.ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(conf->confirmed_block_hash, conf->confirmed_block_height, range.first->second);
                    }
                    range.first++;
                }
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx) || IsFromMe(tx))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                for (const auto& spk_man : GetScriptPubKeyMans(txout.scriptPubKey)) {
                    for (auto &dest : spk_man->MarkUnusedAddresses(txout.scriptPubKey)) {
                        // If internal flag is not defined try to infer it from the ScriptPubKeyMan
                        if (!dest.internal.has_value()) {
                            dest.internal = IsInternalScriptPubKeyMan(spk_man);
                        }

                        // skip if can't determine whether it's a receiving address or not
                        if (!dest.internal.has_value()) continue;

                        // If this is a receiving address and it's not in the address book yet
                        // (e.g. it wasn't generated on this node or we're restoring from backup)
                        // add it to the address book for proper transaction accounting
                        if (!*dest.internal && !FindAddressBookEntry(dest.dest, /* allow_change= */ false)) {
                            SetAddressBook(dest.dest, "", AddressPurpose::RECEIVE);
                        }
                    }
                }
            }

            // Block disconnection override an abandoned tx as unconfirmed
            // which means user may have to call abandontransaction again
            TxState tx_state = std::visit([](auto&& s) -> TxState { return s; }, state);
            CWalletTx* wtx = AddToWallet(MakeTransactionRef(tx), tx_state, /*update_wtx=*/nullptr, rescanning_old_block);
            if (!wtx) {
                // Can only be nullptr if there was a db write error (missing db, read-only db or a db engine internal writing error).
                // As we only store arriving transaction in this process, and we don't want an inconsistent state, let's throw an error.
                throw std::runtime_error("DB error adding transaction to wallet, write failed");
            }
            return true;
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const Txid& hashTx) const
{
    LOCK(cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && GetTxDepthInMainChain(*wtx) == 0 && !wtx->InMempool();
}

void CWallet::UpdateTrucSiblingConflicts(const CWalletTx& parent_wtx, const Txid& child_txid, bool add_conflict) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    // Find all other txs in our wallet that spend utxos from this parent
    // so that we can mark them as mempool-conflicted by this new tx.
    for (long unsigned int i = 0; i < parent_wtx.tx->vout.size(); i++) {
        for (auto range = mapTxSpends.equal_range(COutPoint(parent_wtx.tx->GetHash(), i)); range.first != range.second; range.first++) {
            const Txid& sibling_txid = range.first->second;
            // Skip the child_tx itself
            if (sibling_txid == child_txid) continue;
            RecursiveUpdateTxState(/*batch=*/nullptr, sibling_txid, [&child_txid, add_conflict](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                return add_conflict ? (wtx.mempool_conflicts.insert(child_txid).second ? TxUpdate::CHANGED : TxUpdate::UNCHANGED)
                                    : (wtx.mempool_conflicts.erase(child_txid) ? TxUpdate::CHANGED : TxUpdate::UNCHANGED);
            });
        }
    }
}

void CWallet::MarkInputsDirty(const CTransactionRef& tx)
{
    for (const CTxIn& txin : tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

bool CWallet::AbandonTransaction(const Txid& hashTx)
{
    LOCK(cs_wallet);
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    return AbandonTransaction(it->second);
}

bool CWallet::AbandonTransaction(CWalletTx& tx)
{
    // Can't mark abandoned if confirmed or in mempool
    if (GetTxDepthInMainChain(tx) != 0 || tx.InMempool()) {
        return false;
    }

    auto try_updating_state = [](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        // If the orig tx was not in block/mempool, none of its spends can be.
        assert(!wtx.isConfirmed());
        assert(!wtx.InMempool());
        // If already conflicted or abandoned, no need to set abandoned
        if (!wtx.isBlockConflicted() && !wtx.isAbandoned()) {
            wtx.m_state = TxStateInactive{/*abandoned=*/true};
            return TxUpdate::NOTIFY_CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too.
    // States are not permanent, so these transactions can become unabandoned if they are re-added to the
    // mempool, or confirmed in a block, or conflicted.
    // Note: If the reorged coinbase is re-added to the main chain, the descendants that have not had their
    // states change will remain abandoned and will require manual broadcast if the user wants them.

    RecursiveUpdateTxState(tx.GetHash(), try_updating_state);

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, int conflicting_height, const Txid& hashTx)
{
    LOCK(cs_wallet);

    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (m_last_block_processed_height < 0 || conflicting_height < 0) {
        return;
    }
    int conflictconfirms = (m_last_block_processed_height - conflicting_height + 1) * -1;
    if (conflictconfirms >= 0)
        return;

    auto try_updating_state = [&](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        if (conflictconfirms < GetTxDepthInMainChain(wtx)) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.m_state = TxStateBlockConflicted{hashBlock, conflicting_height};
            return TxUpdate::CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too.
    RecursiveUpdateTxState(hashTx, try_updating_state);

}

void CWallet::RecursiveUpdateTxState(const Txid& tx_hash, const TryUpdatingStateFn& try_updating_state) {
    WalletBatch batch(GetDatabase());
    RecursiveUpdateTxState(&batch, tx_hash, try_updating_state);
}

void CWallet::RecursiveUpdateTxState(WalletBatch* batch, const Txid& tx_hash, const TryUpdatingStateFn& try_updating_state) {
    std::set<Txid> todo;
    std::set<Txid> done;

    todo.insert(tx_hash);

    while (!todo.empty()) {
        Txid now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;

        TxUpdate update_state = try_updating_state(wtx);
        if (update_state != TxUpdate::UNCHANGED) {
            wtx.MarkDirty();
            if (batch) batch->WriteTx(wtx);
            // Iterate over all its outputs, and update those tx states as well (if applicable)
            for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(COutPoint(now, i));
                for (TxSpends::const_iterator iter = range.first; iter != range.second; ++iter) {
                    if (!done.count(iter->second)) {
                        todo.insert(iter->second);
                    }
                }
            }

            if (update_state == TxUpdate::NOTIFY_CHANGED) {
                NotifyTransactionChanged(wtx.GetHash(), CT_UPDATED);
            }

            // If a transaction changes its tx state, that usually changes the balance
            // available of the outputs it spends. So force those to be recomputed
            MarkInputsDirty(wtx.tx);
        }
    }
}

bool CWallet::SyncTransaction(const CTransactionRef& ptx, const SyncTxState& state, bool update_tx, bool rescanning_old_block)
{
    try {
        if (!AddToWalletIfInvolvingMe(ptx, state, update_tx, rescanning_old_block))
            return false; // Not one of ours
    } catch (...) {
        RequireWalletRecovery();
        throw;
    }

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    MarkInputsDirty(ptx);
    return true;
}

void CWallet::transactionAddedToMempool(const CTransactionRef& tx) {
    LOCK(cs_wallet);
    SyncTransaction(tx, TxStateInMempool{});

    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }

    const Txid& txid = tx->GetHash();

    for (const CTxIn& tx_in : tx->vin) {
        // For each wallet transaction spending this prevout..
        for (auto range = mapTxSpends.equal_range(tx_in.prevout); range.first != range.second; range.first++) {
            const Txid& spent_id = range.first->second;
            // Skip the recently added tx
            if (spent_id == txid) continue;
            RecursiveUpdateTxState(/*batch=*/nullptr, spent_id, [&txid](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                return wtx.mempool_conflicts.insert(txid).second ? TxUpdate::CHANGED : TxUpdate::UNCHANGED;
            });
        }

    }

    if (tx->version == TRUC_VERSION) {
        // Unconfirmed TRUC transactions are only allowed a 1-parent-1-child topology.
        // For any unconfirmed v3 parents (there should be a maximum of 1 except in reorgs),
        // record this child so the wallet doesn't try to spend any other outputs
        for (const CTxIn& tx_in : tx->vin) {
            auto parent_it = mapWallet.find(tx_in.prevout.hash);
            if (parent_it != mapWallet.end()) {
                CWalletTx& parent_wtx = parent_it->second;
                if (parent_wtx.isUnconfirmed()) {
                    parent_wtx.truc_child_in_mempool = tx->GetHash();
                    // Even though these siblings do not spend the same utxos, they can't
                    // be present in the mempool at the same time because of TRUC policy rules
                    UpdateTrucSiblingConflicts(parent_wtx, txid, /*add_conflict=*/true);
                }
            }
        }
    }
}

void CWallet::transactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason) {
    LOCK(cs_wallet);
    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
    // Handle transactions that were removed from the mempool because they
    // conflict with transactions in a newly connected block.
    if (reason == MemPoolRemovalReason::CONFLICT) {
        // Trigger external -walletnotify notifications for these transactions.
        // Set Status::UNCONFIRMED instead of Status::CONFLICTED for a few reasons:
        //
        // 1. The transactionRemovedFromMempool callback does not currently
        //    provide the conflicting block's hash and height, and for backwards
        //    compatibility reasons it may not be not safe to store conflicted
        //    wallet transactions with a null block hash. See
        //    https://github.com/bitcoin/bitcoin/pull/18600#discussion_r420195993.
        // 2. For most of these transactions, the wallet's internal conflict
        //    detection in the blockConnected handler will subsequently call
        //    MarkConflicted and update them with CONFLICTED status anyway. This
        //    applies to any wallet transaction that has inputs spent in the
        //    block, or that has ancestors in the wallet with inputs spent by
        //    the block.
        // 3. Longstanding behavior since the sync implementation in
        //    https://github.com/bitcoin/bitcoin/pull/9371 and the prior sync
        //    implementation before that was to mark these transactions
        //    unconfirmed rather than conflicted.
        //
        // Nothing described above should be seen as an unchangeable requirement
        // when improving this code in the future. The wallet's heuristics for
        // distinguishing between conflicted and unconfirmed transactions are
        // imperfect, and could be improved in general, see
        // https://github.com/bitcoin-core/bitcoin-devwiki/wiki/Wallet-Transaction-Conflict-Tracking
        SyncTransaction(tx, TxStateInactive{});
    }

    const Txid& txid = tx->GetHash();

    for (const CTxIn& tx_in : tx->vin) {
        // Iterate over all wallet transactions spending txin.prev
        // and recursively mark them as no longer conflicting with
        // txid
        for (auto range = mapTxSpends.equal_range(tx_in.prevout); range.first != range.second; range.first++) {
            const Txid& spent_id = range.first->second;

            RecursiveUpdateTxState(/*batch=*/nullptr, spent_id, [&txid](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                return wtx.mempool_conflicts.erase(txid) ? TxUpdate::CHANGED : TxUpdate::UNCHANGED;
            });
        }
    }

    if (tx->version == TRUC_VERSION) {
        // If this tx has a parent, unset its truc_child_in_mempool to make it possible
        // to spend from the parent again. If this tx was replaced by another
        // child of the same parent, transactionAddedToMempool
        // will update truc_child_in_mempool
        for (const CTxIn& tx_in : tx->vin) {
            auto parent_it = mapWallet.find(tx_in.prevout.hash);
            if (parent_it != mapWallet.end()) {
                CWalletTx& parent_wtx = parent_it->second;
                if (parent_wtx.truc_child_in_mempool == tx->GetHash()) {
                    parent_wtx.truc_child_in_mempool = std::nullopt;
                    UpdateTrucSiblingConflicts(parent_wtx, txid, /*add_conflict=*/false);
                }
            }
        }
    }
}

void CWallet::blockConnected(ChainstateRole role, const interfaces::BlockInfo& block)
{
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    assert(block.data);
    LOCK(cs_wallet);

    // Update the best block in memory first. This will set the best block's height, which is
    // needed by MarkConflicted.
    SetLastBlockProcessedInMem(block.height, block.hash);

    // No need to scan block if it was created before the wallet birthday.
    // Uses chain max time and twice the grace period to adjust time for block time variability.
    if (block.chain_time_max < m_birth_time.load() - (TIMESTAMP_WINDOW * 2)) return;

    // Scan block
    bool wallet_updated = false;
    for (size_t index = 0; index < block.data->vtx.size(); index++) {
        wallet_updated |= SyncTransaction(block.data->vtx[index], TxStateConfirmed{block.hash, block.height, static_cast<int>(index)});
        transactionRemovedFromMempool(block.data->vtx[index], MemPoolRemovalReason::BLOCK);
    }

    // Update on disk if this block resulted in us updating a tx, or periodically every 144 blocks (~1 day)
    if (wallet_updated || block.height % 144 == 0) {
        WriteBestBlock();
    }
}

void CWallet::blockDisconnected(const interfaces::BlockInfo& block)
{
    assert(block.data);
    LOCK(cs_wallet);

    // At block disconnection, this will change an abandoned transaction to
    // be unconfirmed, whether or not the transaction is added back to the mempool.
    // User may have to call abandontransaction again. It may be addressed in the
    // future with a stickier abandoned state or even removing abandontransaction call.
    int disconnect_height = block.height;

    for (size_t index = 0; index < block.data->vtx.size(); index++) {
        const CTransactionRef& ptx = block.data->vtx[index];
        // Coinbase transactions are not only inactive but also abandoned,
        // meaning they should never be relayed standalone via the p2p protocol.
        SyncTransaction(ptx, TxStateInactive{/*abandoned=*/index == 0});

        for (const CTxIn& tx_in : ptx->vin) {
            // No other wallet transactions conflicted with this transaction
            if (mapTxSpends.count(tx_in.prevout) < 1) continue;

            std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(tx_in.prevout);

            // For all of the spends that conflict with this transaction
            for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it) {
                CWalletTx& wtx = mapWallet.find(_it->second)->second;

                if (!wtx.isBlockConflicted()) continue;

                auto try_updating_state = [&](CWalletTx& tx) {
                    if (!tx.isBlockConflicted()) return TxUpdate::UNCHANGED;
                    if (tx.state<TxStateBlockConflicted>()->conflicting_block_height >= disconnect_height) {
                        tx.m_state = TxStateInactive{};
                        return TxUpdate::CHANGED;
                    }
                    return TxUpdate::UNCHANGED;
                };

                RecursiveUpdateTxState(wtx.tx->GetHash(), try_updating_state);
            }
        }
    }

    // Update the best block
    SetLastBlockProcessed(block.height - 1, *Assert(block.prev_hash));
}

void CWallet::updatedBlockTip()
{
    m_best_block_time = GetTime();
}

void CWallet::BlockUntilSyncedToCurrentChain() const {
    AssertLockNotHeld(cs_wallet);
    // Skip the queue-draining stuff if we know we're caught up with
    // chain().Tip(), otherwise put a callback in the validation interface queue and wait
    // for the queue to drain enough to execute it (indicating we are caught up
    // at least with the time we entered this function).
    uint256 last_block_hash = WITH_LOCK(cs_wallet, return m_last_block_processed);
    chain().waitForNotificationsIfTipChanged(last_block_hash);
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" input.
CAmount CWallet::GetDebit(const CTxIn &txin) const
{
    LOCK(cs_wallet);
    auto txo = GetTXO(txin.prevout);
    if (txo) {
        return txo->GetTxOut().nValue;
    }
    return 0;
}

bool CWallet::IsMine(const CTxOut& txout) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(txout.scriptPubKey);
}

bool CWallet::IsMine(const CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(GetScriptForDestination(dest));
}

bool CWallet::IsMine(const CScript& script) const
{
    AssertLockHeld(cs_wallet);

    // Search the cache so that IsMine is called only on the relevant SPKMs instead of on everything in m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        bool res = false;
        for (const auto& spkm : it->second) {
            res = res || spkm->IsMine(script);
        }
        Assume(res);
        return res;
    }

    return false;
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    AssertLockHeld(cs_wallet);
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

bool CWallet::IsMine(const COutPoint& outpoint) const
{
    AssertLockHeld(cs_wallet);
    auto wtx = GetWalletTx(outpoint.hash);
    if (!wtx) {
        return false;
    }
    if (outpoint.n >= wtx->tx->vout.size()) {
        return false;
    }
    return IsMine(wtx->tx->vout[outpoint.n]);
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    LOCK(cs_wallet);
    for (const CTxIn& txin : tx.vin) {
        if (GetTXO(txin.prevout)) return true;
    }
    return false;
}

CAmount CWallet::GetDebit(const CTransaction& tx) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::CanGetAddresses(bool internal) const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) return false;
    for (OutputType t : OUTPUT_TYPES) {
        auto spk_man = GetScriptPubKeyMan(t, internal);
        if (spk_man && spk_man->CanGetAddresses(internal)) {
            return true;
        }
    }
    return false;
}

void CWallet::SetWalletFlag(uint64_t flags)
{
    WalletBatch batch(GetDatabase());
    return SetWalletFlagWithDB(batch, flags);
}

void CWallet::SetWalletFlagWithDB(WalletBatch& batch, uint64_t flags)
{
    LOCK(cs_wallet);
    const uint64_t updated_flags = m_wallet_flags | flags;
    if (!batch.WriteWalletFlags(updated_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    if (batch.HasActiveTxn()) {
        WalletBatch* const batch_ptr = &batch;
        if (!m_wallet_flags_txn_snapshot.contains(batch_ptr)) {
            m_wallet_flags_txn_snapshot.emplace(batch_ptr, m_wallet_flags);
            batch.RegisterTxnListener({
                .on_commit = [this, batch_ptr]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                    m_wallet_flags_txn_snapshot.erase(batch_ptr);
                },
                .on_abort = [this, batch_ptr]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                    const auto it = m_wallet_flags_txn_snapshot.find(batch_ptr);
                    if (it != m_wallet_flags_txn_snapshot.end()) {
                        m_wallet_flags = it->second;
                        m_wallet_flags_txn_snapshot.erase(it);
                    }
                },
            });
        }
    }
    m_wallet_flags = updated_flags;
}

void CWallet::UnsetWalletFlag(uint64_t flag)
{
    WalletBatch batch(GetDatabase());
    UnsetWalletFlagWithDB(batch, flag);
}

void CWallet::UnsetWalletFlagWithDB(WalletBatch& batch, uint64_t flag)
{
    LOCK(cs_wallet);
    const uint64_t updated_flags = m_wallet_flags & ~flag;
    if (!batch.WriteWalletFlags(updated_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    if (batch.HasActiveTxn()) {
        WalletBatch* const batch_ptr = &batch;
        if (!m_wallet_flags_txn_snapshot.contains(batch_ptr)) {
            m_wallet_flags_txn_snapshot.emplace(batch_ptr, m_wallet_flags);
            batch.RegisterTxnListener({
                .on_commit = [this, batch_ptr]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                    m_wallet_flags_txn_snapshot.erase(batch_ptr);
                },
                .on_abort = [this, batch_ptr]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                    const auto it = m_wallet_flags_txn_snapshot.find(batch_ptr);
                    if (it != m_wallet_flags_txn_snapshot.end()) {
                        m_wallet_flags = it->second;
                        m_wallet_flags_txn_snapshot.erase(it);
                    }
                },
            });
        }
    }
    m_wallet_flags = updated_flags;
}

void CWallet::UnsetBlankWalletFlag(WalletBatch& batch)
{
    UnsetWalletFlagWithDB(batch, WALLET_FLAG_BLANK_WALLET);
}

bool CWallet::IsWalletFlagSet(uint64_t flag) const
{
    return (m_wallet_flags & flag);
}

bool CWallet::LoadWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);
    if (((flags & KNOWN_WALLET_FLAGS) >> 32) ^ (flags >> 32)) {
        // contains unknown non-tolerable wallet flags
        return false;
    }
    m_wallet_flags = flags;

    return true;
}

bool CWallet::LoadPQHDSeed(const uint256& seed_id, PQHDSeed&& seed)
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) return false;
    if (seed.nVersion != PQHDSeed::CURRENT_VERSION) return false;
    if (m_pqhd_seeds.contains(seed_id)) return false;

    PQHDSeedState state;
    state.create_time = seed.nCreateTime;
    state.encrypted = false;
    state.seed = std::move(seed.seed);
    m_pqhd_seeds.emplace(seed_id, std::move(state));
    m_pqhd_seed_ids.Insert(seed_id);
    MaybeUpdateBirthTime(seed.nCreateTime);
    return true;
}

bool CWallet::LoadPQHDCryptedSeed(const uint256& seed_id, PQHDCryptedSeed&& seed)
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) return false;
    if (seed.nVersion != PQHDCryptedSeed::CURRENT_VERSION || seed.crypted_seed.size() != 48) return false;
    if (m_pqhd_seeds.contains(seed_id)) return false;

    PQHDSeedState state;
    state.create_time = seed.nCreateTime;
    state.encrypted = true;
    state.crypted_seed = std::move(seed.crypted_seed);
    m_pqhd_seeds.emplace(seed_id, std::move(state));
    m_pqhd_seed_ids.Insert(seed_id);
    MaybeUpdateBirthTime(seed.nCreateTime);
    return true;
}

void CWallet::LoadPQHDPolicy(PQHDPolicy&& policy)
{
    AssertLockHeld(cs_wallet);
    if (policy.nVersion != PQHDPolicy::CURRENT_VERSION) throw std::runtime_error("Unsupported PQHD policy version");
    const uint8_t falcon512 = static_cast<uint8_t>(pq::SchemeId::FALCON_512);

    const auto normalize_scheme = [&](uint8_t scheme) -> uint8_t {
        if (scheme == 0) return falcon512;
        if (pq::SchemeFromPrefix(scheme) == nullptr) throw std::runtime_error("Unknown PQHD policy scheme");
        return scheme;
    };

    // A stored preference survives preactivation loading and reorgs. Eligibility
    // is checked when creating descriptors and issuing addresses, not by
    // silently replacing the user's preference while reading the database.
    policy.default_receive_scheme = normalize_scheme(policy.default_receive_scheme);
    policy.default_change_scheme = normalize_scheme(policy.default_change_scheme == 0 ? policy.default_receive_scheme : policy.default_change_scheme);

    if (policy.default_change_seed_id.IsNull()) policy.default_change_seed_id = policy.default_seed_id;

    m_pqhd_policy = std::move(policy);
}

bool CWallet::HavePQHDSeed(const uint256& seed_id) const
{
    return m_pqhd_seed_ids.Contains(seed_id);
}

size_t CWallet::GetPQHDSeedCount() const
{
    AssertLockHeld(cs_wallet);
    return m_pqhd_seeds.size();
}

std::optional<PQHDPolicy> CWallet::GetPQHDPolicy() const
{
    AssertLockHeld(cs_wallet);
    return m_pqhd_policy;
}

PQHDResult<void> CWallet::SetPQHDPolicy(std::optional<uint8_t> receive_scheme,
                                          std::optional<uint8_t> change_scheme) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        return util::Error{Untranslated("Private PQHD seeds are disabled for this wallet")};
    }
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return util::Error{Untranslated("PQHD policy requires descriptor wallet")};
    }
    if (!m_pqhd_policy) {
        return util::Error{Untranslated("PQHD policy not initialized")};
    }

    PQHDPolicy policy = *m_pqhd_policy;
    const int target_height = GetTargetHeightForOutputs();
    const Consensus::Params& params = Params().GetConsensus();

    const auto validate_scheme = [&](uint8_t scheme, const char* field) -> util::Result<void> {
        const auto* info = pq::SchemeFromPrefix(scheme);
        if (info == nullptr) {
            return util::Error{Untranslated(strprintf("%s scheme id %u is unknown", field, scheme))};
        }
        if (!pq::IsSchemeAllowedAtHeight(info->id, params, target_height)) {
            return util::Error{Untranslated(strprintf("%s scheme %s is not allowed before auxpow activation height %d",
                                                     field, info->name, params.nAuxpowStartHeight))};
        }
        return {};
    };

    if (receive_scheme) {
        auto res = validate_scheme(*receive_scheme, "Receive");
        if (!res) return util::Error{util::ErrorString(res)};
        policy.default_receive_scheme = *receive_scheme;
    }
    if (change_scheme) {
        auto res = validate_scheme(*change_scheme, "Change");
        if (!res) return util::Error{util::ErrorString(res)};
        policy.default_change_scheme = *change_scheme;
    }

    if (policy.default_receive_scheme == 0) {
        return util::Error{Untranslated("Default receive scheme must be set")};
    }
    if (policy.default_change_scheme == 0) {
        policy.default_change_scheme = policy.default_receive_scheme;
    }
    if (policy.default_seed_id.IsNull()) {
        return util::Error{Untranslated("Default PQHD seed id is not set")};
    }
    if (policy.default_change_seed_id.IsNull()) {
        policy.default_change_seed_id = policy.default_seed_id;
    }

    const std::optional<PQHDPolicy> previous_policy = m_pqhd_policy;
    const uint64_t previous_wallet_flags = m_wallet_flags;
    m_pqhd_policy = policy;
    const auto restore_previous_policy = [&]() NO_THREAD_SAFETY_ANALYSIS {
        m_pqhd_policy = previous_policy;
        m_wallet_flags = previous_wallet_flags;
    };

    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) {
        restore_previous_policy();
        return util::Error{Untranslated("Failed to start PQHD policy update transaction")};
    }
    const auto rollback = [&](const bilingual_str& err, PQHDErrorCode code = PQHDErrorCode::Generic) -> PQHDResult<void> {
        restore_previous_policy();
        (void)batch.TxnAbort();
        return {util::Error{err}, code};
    };

    if (!batch.WritePQHDPolicy(policy)) {
        return rollback(Untranslated("Failed to write PQHD policy"));
    }

    try {
        auto sync_result = SyncActiveScriptPubKeyMansWithPQHDPolicy(batch, /*create_missing_descriptors=*/true);
        if (!sync_result) return rollback(util::ErrorString(sync_result), sync_result.error_code);
    } catch (const std::exception& e) {
        return rollback(Untranslated(e.what()));
    }

    if (!batch.TxnCommit()) {
        restore_previous_policy();
        (void)batch.TxnAbort();
        return util::Error{Untranslated("Failed to commit PQHD policy update transaction")};
    }
    return {};
}

std::vector<CWallet::PQHDSeedInfo> CWallet::ListPQHDSeeds() const
{
    AssertLockHeld(cs_wallet);
    std::vector<PQHDSeedInfo> out;
    out.reserve(m_pqhd_seeds.size());
    for (const auto& [seed_id, state] : m_pqhd_seeds) {
        out.push_back(PQHDSeedInfo{
            .seed_id = seed_id,
            .create_time = state.create_time,
            .encrypted = state.encrypted,
        });
    }
    return out;
}

util::Result<CWallet::ImportPQHDSeedResult> CWallet::ImportPQHDSeed(const std::array<unsigned char, 32>& master_seed)
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        return util::Error{Untranslated("Private PQHD seeds are disabled for this wallet")};
    }
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return util::Error{Untranslated("PQHD seed import requires descriptor wallet")};
    }

    const uint256 seed_id = pqhd::ComputeSeedID32AsUint256(std::span<const uint8_t, 32>(
        reinterpret_cast<const uint8_t*>(master_seed.data()), master_seed.size()));
    if (m_pqhd_seeds.contains(seed_id)) {
        return ImportPQHDSeedResult{seed_id, /*inserted=*/false};
    }

    const int64_t now{GetTime()};
    std::optional<PQHDSeed> seed_record;
    std::optional<PQHDCryptedSeed> crypted_seed_record;
    if (IsCrypted()) {
        if (IsLocked()) {
            return util::Error{Untranslated("Cannot import PQHD seed while wallet is locked")};
        }
        CKeyingMaterial plaintext_seed{master_seed.begin(), master_seed.end()};
        std::vector<unsigned char> crypted_seed;
        if (!EncryptSecret(vMasterKey, plaintext_seed, seed_id, crypted_seed)) {
            CleanseAndClearVector(plaintext_seed);
            return util::Error{Untranslated("Encrypting PQHD seed failed")};
        }
        CleanseAndClearVector(plaintext_seed);

        crypted_seed_record.emplace();
        crypted_seed_record->nCreateTime = now;
        crypted_seed_record->crypted_seed = std::move(crypted_seed);
    } else {
        seed_record.emplace();
        seed_record->nCreateTime = now;
        seed_record->seed.assign(master_seed.begin(), master_seed.end());
    }

    std::optional<PQHDPolicy> new_policy;
    if (!m_pqhd_policy) {
        PQHDPolicy policy;
        policy.default_receive_scheme = static_cast<uint8_t>(pq::SchemeId::FALCON_512);
        policy.default_change_scheme = policy.default_receive_scheme;
        policy.default_seed_id = seed_id;
        policy.default_change_seed_id = seed_id;
        new_policy = policy;
    }

    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) {
        return util::Error{Untranslated("Failed to start PQHD seed import transaction")};
    }
    const auto fail_and_abort = [&](const bilingual_str& err) -> util::Result<ImportPQHDSeedResult> {
        (void)batch.TxnAbort();
        return util::Error{err};
    };

    if (crypted_seed_record) {
        if (!batch.WriteCryptedPQHDSeed(seed_id, *crypted_seed_record)) {
            return fail_and_abort(Untranslated("Failed to write encrypted PQHD seed"));
        }
    } else if (seed_record) {
        if (!batch.WritePQHDSeed(seed_id, *seed_record)) {
            return fail_and_abort(Untranslated("Failed to write PQHD seed"));
        }
    } else {
        return fail_and_abort(Untranslated("Internal error: missing PQHD seed record"));
    }

    if (new_policy && !batch.WritePQHDPolicy(*new_policy)) {
        return fail_and_abort(Untranslated("Failed to write default PQHD policy"));
    }

    if (!batch.TxnCommit()) {
        (void)batch.TxnAbort();
        return util::Error{Untranslated("Failed to commit PQHD seed import transaction")};
    }

    if (crypted_seed_record) {
        if (!LoadPQHDCryptedSeed(seed_id, PQHDCryptedSeed(*crypted_seed_record))) {
            return util::Error{Untranslated("Failed to load encrypted PQHD seed into wallet state")};
        }
    } else if (!LoadPQHDSeed(seed_id, PQHDSeed(*seed_record))) {
        return util::Error{Untranslated("Failed to load PQHD seed into wallet state")};
    }

    if (new_policy) {
        LoadPQHDPolicy(PQHDPolicy(*new_policy));
    }

    return ImportPQHDSeedResult{seed_id, /*inserted=*/true};
}

PQHDResult<uint256> CWallet::CreatePQHDSeed()
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        return util::Error{Untranslated("Private PQHD seeds are disabled for this wallet")};
    }
    if (IsLocked()) {
        return {util::Error{Untranslated("Wallet must be unlocked to create a PQHD seed")}, PQHDErrorCode::UnlockNeeded};
    }
    std::array<unsigned char, 32> seed;
    const ScopedMemoryCleanse cleanse_seed{seed.data(), seed.size()};
    GetStrongRandBytes(seed);
    auto result = ImportPQHDSeed(seed);
    if (!result) return util::Error{util::ErrorString(result)};
    if (!result->inserted) return util::Error{Untranslated("Generated PQHD seed already exists in wallet")};
    return result->seed_id;
}

PQHDResult<void> CWallet::SetPQHDSeedDefaults(const uint256& receive_seed_id, const uint256& change_seed_id) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        return util::Error{Untranslated("Private PQHD seeds are disabled for this wallet")};
    }
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return util::Error{Untranslated("PQHD seed defaults require descriptor wallet")};
    }
    if (!m_pqhd_policy) {
        return util::Error{Untranslated("PQHD policy not initialized")};
    }
    if (!HavePQHDSeed(receive_seed_id)) {
        return util::Error{Untranslated("Receive seed id not found in wallet")};
    }
    if (!HavePQHDSeed(change_seed_id)) {
        return util::Error{Untranslated("Change seed id not found in wallet")};
    }

    PQHDPolicy policy = *m_pqhd_policy;
    policy.default_seed_id = receive_seed_id;
    policy.default_change_seed_id = change_seed_id;

    const std::optional<PQHDPolicy> previous_policy = m_pqhd_policy;
    const uint64_t previous_wallet_flags = m_wallet_flags;
    m_pqhd_policy = policy;
    const auto restore_previous_policy = [&]() NO_THREAD_SAFETY_ANALYSIS {
        m_pqhd_policy = previous_policy;
        m_wallet_flags = previous_wallet_flags;
    };

    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) {
        restore_previous_policy();
        return util::Error{Untranslated("Failed to start PQHD seed defaults update transaction")};
    }
    const auto rollback = [&](const bilingual_str& err, PQHDErrorCode code = PQHDErrorCode::Generic) -> PQHDResult<void> {
        restore_previous_policy();
        (void)batch.TxnAbort();
        return {util::Error{err}, code};
    };

    if (!batch.WritePQHDPolicy(policy)) {
        return rollback(Untranslated("Failed to write PQHD policy"));
    }

    try {
        auto sync_result = SyncActiveScriptPubKeyMansWithPQHDPolicy(batch, /*create_missing_descriptors=*/true);
        if (!sync_result) return rollback(util::ErrorString(sync_result), sync_result.error_code);
    } catch (const std::exception& e) {
        return rollback(Untranslated(e.what()));
    }

    if (!batch.TxnCommit()) {
        restore_previous_policy();
        (void)batch.TxnAbort();
        return util::Error{Untranslated("Failed to commit PQHD seed defaults update transaction")};
    }
    return {};
}

PQHDResult<void> CWallet::RemovePQHDSeed(const uint256& seed_id)
{
    AssertLockHeld(cs_wallet);
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return util::Error{Untranslated("PQHD seed removal requires descriptor wallet")};
    }
    const auto it = m_pqhd_seeds.find(seed_id);
    if (it == m_pqhd_seeds.end()) {
        return util::Error{Untranslated("PQHD seed id not found in wallet")};
    }
    if (m_pqhd_seeds.size() <= 1) {
        return util::Error{Untranslated("Cannot remove the last PQHD seed")};
    }
    if (m_pqhd_policy &&
        (m_pqhd_policy->default_seed_id == seed_id || m_pqhd_policy->default_change_seed_id == seed_id)) {
        return util::Error{Untranslated("Cannot remove active default PQHD seed")};
    }

    for (const auto& [_, spk_man] : m_spk_managers) {
        auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man.get());
        if (!desc_spk_man) continue;
        WalletDescriptor wallet_desc;
        {
            LOCK(desc_spk_man->cs_desc_man);
            wallet_desc = desc_spk_man->GetWalletDescriptor();
        }
        if (!wallet_desc.descriptor) continue;
        const auto seed_ids = wallet_desc.descriptor->GetPQHDSeedIDs();
        if (seed_ids.contains(seed_id)) {
            return util::Error{Untranslated("Cannot remove PQHD seed referenced by wallet descriptors")};
        }
    }
    if (IsLocked()) {
        return {util::Error{Untranslated("Wallet must be unlocked to remove a PQHD seed")}, PQHDErrorCode::UnlockNeeded};
    }

    WalletBatch batch(GetDatabase());
    const bool erased = it->second.encrypted ? batch.EraseCryptedPQHDSeed(seed_id) : batch.ErasePQHDSeed(seed_id);
    if (!erased) {
        return util::Error{Untranslated("Failed to remove PQHD seed from wallet database")};
    }
    CleanseAndClearVector(it->second.seed);
    m_pqhd_seeds.erase(it);
    m_pqhd_seed_ids.Erase(seed_id);
    return {};
}

int CWallet::GetTargetHeightForOutputs() const
{
    return m_target_height_for_outputs.load(std::memory_order_relaxed);
}

void CWallet::InitWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);

    // We should never be writing unknown non-tolerable wallet flags
    assert(((flags & KNOWN_WALLET_FLAGS) >> 32) == (flags >> 32));
    // This should only be used once, when creating a new wallet - so current flags are expected to be blank
    assert(m_wallet_flags == 0);

    if (!WalletBatch(GetDatabase()).WriteWalletFlags(flags)) {
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    }

    if (!LoadWalletFlags(flags)) assert(false);
}

uint64_t CWallet::GetWalletFlags() const
{
    return m_wallet_flags;
}

void CWallet::MaybeUpdateBirthTime(int64_t time)
{
    int64_t birthtime = m_birth_time.load();
    if (time < birthtime) {
        m_birth_time = time;
    }
}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 * Returns nullopt if interrupted by the user or shutdown.
 */
std::optional<int64_t> CWallet::RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update)
{
    if (IsAbortingRescan() || chain().shutdownRequested()) return std::nullopt;
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    int start_height = 0;
    uint256 start_block;
    bool start = chain().findFirstBlockWithTimeAndHeight(startTime - TIMESTAMP_WINDOW, 0, FoundBlock().hash(start_block).height(start_height));
    WalletLogPrintf("%s: Rescanning last %i blocks\n", __func__, start ? WITH_LOCK(cs_wallet, return GetLastBlockHeight()) - start_height + 1 : 0);

    if (start) {
        ScanResult result = ScanForWalletTransactions(start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/update, /*save_progress=*/false);
        if (result.status == ScanResult::USER_ABORT) return std::nullopt;
        if (result.status == ScanResult::FAILURE) {
            int64_t time_max;
            CHECK_NONFATAL(chain().findBlock(result.last_failed_block, FoundBlock().maxTime(time_max)));
            return time_max + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in start_block) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated. If max_height is not set, the
 * mempool will be scanned as well.
 *
 * @param[in] start_block Scan starting block. If block is not on the active
 *                        chain, the scan will return SUCCESS immediately.
 * @param[in] start_height Height of start_block
 * @param[in] max_height  Optional max scanning height. If unset there is
 *                        no maximum and scanning can continue to the tip
 *
 * @return ScanResult returning scan information and indicating success or
 *         failure. Return status will be set to SUCCESS if scan was
 *         successful. FAILURE if a complete rescan was not possible (due to
 *         pruning or corruption). USER_ABORT if the rescan was aborted before
 *         it could complete.
 *
 * @pre Caller needs to make sure start_block (and the optional stop_block) are on
 * the main chain after to the addition of any new keys you want to detect
 * transactions for.
 */
CWallet::ScanResult CWallet::ScanForWalletTransactions(const uint256& start_block, int start_height, std::optional<int> max_height, const WalletRescanReserver& reserver, bool fUpdate, const bool save_progress)
{
    constexpr auto INTERVAL_TIME{60s};
    auto current_time{reserver.now()};
    auto start_time{reserver.now()};

    assert(reserver.isReserved());

    if (IsAbortingRescan() || chain().shutdownRequested()) {
        ScanResult aborted;
        aborted.status = ScanResult::USER_ABORT;
        return aborted;
    }

    // A historical scan can start behind the saved checkpoint (for example
    // after importing descriptors). Rewind before observing any transactions,
    // so a consumption-write failure cannot leave restart skipping this scan.
    // Use the preceding block: AttachChain need not scan when checkpoint == tip.
    // save_progress controls forward progress, not this safety rewind.
    {
        LOCK(cs_wallet);
        WalletBatch batch(GetDatabase());
        CBlockLocator saved;
        if (!m_attaching_chain && batch.ReadBestBlock(saved)) {
            const auto saved_height{chain().findLocatorFork(saved)};
            if (saved_height && *saved_height >= start_height && *saved_height > 0) {
                CBlockLocator rewind;
                chain().findAncestorByHeight(start_block, std::max(start_height - 1, 0), FoundBlock().locator(rewind));
                if (!rewind.IsNull() && !batch.WriteBestBlock(rewind)) {
                    RequireWalletRecovery();
                    throw std::runtime_error("Cannot persist wallet rescan checkpoint");
                }
            }
        }
    }

    uint256 block_hash = start_block;
    ScanResult result;

    std::unique_ptr<FastWalletRescanFilter> fast_rescan_filter;
    if (chain().hasBlockFilterIndex(BlockFilterType::BASIC)) fast_rescan_filter = std::make_unique<FastWalletRescanFilter>(*this);

    WalletLogPrintf("Rescan started from block %s... (%s)\n", start_block.ToString(),
                    fast_rescan_filter ? "fast variant using block filters" : "slow variant inspecting all blocks");

    ShowProgress(strprintf("[%s] %s", DisplayName(), _("Rescanning…")), 0); // show rescan progress in GUI as dialog or on splashscreen, if rescan required on startup (e.g. due to corruption)
    uint256 tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
    uint256 end_hash = tip_hash;
    if (max_height) chain().findAncestorByHeight(tip_hash, *max_height, FoundBlock().hash(end_hash));
    double progress_begin = chain().guessVerificationProgress(block_hash);
    double progress_end = chain().guessVerificationProgress(end_hash);
    double progress_current = progress_begin;
    int block_height = start_height;
    while (!fAbortRescan && !chain().shutdownRequested()) {
        if (progress_end - progress_begin > 0.0) {
            m_scanning_progress = (progress_current - progress_begin) / (progress_end - progress_begin);
        } else { // avoid divide-by-zero for single block scan range (i.e. start and stop hashes are equal)
            m_scanning_progress = 0;
        }
        if (block_height % 100 == 0 && progress_end - progress_begin > 0.0) {
            ShowProgress(strprintf("[%s] %s", DisplayName(), _("Rescanning…")), std::max(1, std::min(99, (int)(m_scanning_progress * 100))));
        }

        bool next_interval = reserver.now() >= current_time + INTERVAL_TIME;
        if (next_interval) {
            current_time = reserver.now();
            WalletLogPrintf("Still rescanning. At block %d. Progress=%f\n", block_height, progress_current);
        }

        bool fetch_block{true};
        if (fast_rescan_filter) {
            fast_rescan_filter->UpdateIfNeeded();
            auto matches_block{fast_rescan_filter->MatchesBlock(block_hash)};
            if (matches_block.has_value()) {
                if (*matches_block) {
                    LogDebug(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (filter matched)\n", block_height, block_hash.ToString());
                } else {
                    result.last_scanned_block = block_hash;
                    result.last_scanned_height = block_height;
                    fetch_block = false;
                }
            } else {
                LogDebug(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (WARNING: block filter not found!)\n", block_height, block_hash.ToString());
            }
        }

        // Find next block separately from reading data above, because reading
        // is slow and there might be a reorg while it is read.
        bool block_still_active = false;
        bool next_block = false;
        uint256 next_block_hash;
        chain().findBlock(block_hash, FoundBlock().inActiveChain(block_still_active).nextBlock(FoundBlock().inActiveChain(next_block).hash(next_block_hash)));

        if (fetch_block) {
            // Read block data and locator if needed (the locator is usually null unless we need to save progress)
            CBlock block;
            CBlockLocator loc;
            // Find block
            FoundBlock found_block{FoundBlock().data(block)};
            if (save_progress && next_interval) found_block.locator(loc);
            chain().findBlock(block_hash, found_block);

            if (!block.IsNull()) {
                LOCK(cs_wallet);
                if (!block_still_active) {
                    // Abort scan if current block is no longer active, to prevent
                    // marking transactions as coming from the wrong block.
                    result.last_failed_block = block_hash;
                    result.status = ScanResult::FAILURE;
                    break;
                }
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    SyncTransaction(block.vtx[posInBlock], TxStateConfirmed{block_hash, block_height, static_cast<int>(posInBlock)}, fUpdate, /*rescanning_old_block=*/true);
                }
                // scan succeeded, record block as most recent successfully scanned
                result.last_scanned_block = block_hash;
                result.last_scanned_height = block_height;

                if (!loc.IsNull() && result.status == ScanResult::SUCCESS && !IsWalletRecoveryRequired()) {
                    WalletLogPrintf("Saving scan progress %d.\n", block_height);
                    WalletBatch batch(GetDatabase());
                    batch.WriteBestBlock(loc);
                }
            } else {
                // could not scan block, keep scanning but record this block as the most recent failure
                result.last_failed_block = block_hash;
                result.status = ScanResult::FAILURE;
            }
        }
        if (max_height && block_height >= *max_height) {
            break;
        }
        // If rescanning was triggered with cs_wallet permanently locked (AttachChain), additional blocks that were connected during the rescan
        // aren't processed here but will be processed with the pending blockConnected notifications after the lock is released.
        // If rescanning without a permanent cs_wallet lock, additional blocks that were added during the rescan will be re-processed if
        // the notification was processed and the last block height was updated.
        if (block_height >= WITH_LOCK(cs_wallet, return GetLastBlockHeight())) {
            break;
        }

        {
            if (!next_block) {
                // break successfully when rescan has reached the tip, or
                // previous block is no longer on the chain due to a reorg
                break;
            }

            // increment block and verification progress
            block_hash = next_block_hash;
            ++block_height;
            progress_current = chain().guessVerificationProgress(block_hash);

            // handle updated tip hash
            const uint256 prev_tip_hash = tip_hash;
            tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
            if (!max_height && prev_tip_hash != tip_hash) {
                // in case the tip has changed, update progress max
                progress_end = chain().guessVerificationProgress(tip_hash);
            }
        }
    }
    if (!max_height) {
        WalletLogPrintf("Scanning current mempool transactions.\n");
        WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
    }
    ShowProgress(strprintf("[%s] %s", DisplayName(), _("Rescanning…")), 100); // hide progress dialog in GUI
    if (fAbortRescan) {
        WalletLogPrintf("Rescan aborted at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else if (chain().shutdownRequested()) {
        WalletLogPrintf("Rescan interrupted by shutdown request at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else {
        WalletLogPrintf("Rescan completed in %15dms\n", Ticks<std::chrono::milliseconds>(reserver.now() - start_time));
    }
    return result;
}

bool CWallet::SubmitTxMemoryPoolAndRelay(CWalletTx& wtx, std::string& err_string, bool relay) const
{
    AssertLockHeld(cs_wallet);

    // Can't relay if wallet is not broadcasting
    if (!GetBroadcastTransactions()) return false;
    // Don't relay abandoned transactions
    if (wtx.isAbandoned()) return false;
    // Don't try to submit coinbase transactions. These would fail anyway but would
    // cause log spam.
    if (wtx.IsCoinBase()) return false;
    // Don't try to submit conflicted or confirmed transactions.
    if (GetTxDepthInMainChain(wtx) != 0) return false;

    // Submit transaction to mempool for relay
    WalletLogPrintf("Submitting wtx %s to mempool for relay\n", wtx.GetHash().ToString());
    // We must set TxStateInMempool here. Even though it will also be set later by the
    // entered-mempool callback, if we did not there would be a race where a
    // user could call sendmoney in a loop and hit spurious out of funds errors
    // because we think that this newly generated transaction's change is
    // unavailable as we're not yet aware that it is in the mempool.
    //
    // If broadcast fails for any reason, trying to set wtx.m_state here would be incorrect.
    // If transaction was previously in the mempool, it should be updated when
    // TransactionRemovedFromMempool fires.
    bool ret = chain().broadcastTransaction(wtx.tx, m_default_max_tx_fee, relay, err_string);
    if (ret) wtx.m_state = TxStateInMempool{};
    return ret;
}

std::set<Txid> CWallet::GetTxConflicts(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    const Txid myHash{wtx.GetHash()};
    std::set<Txid> result{GetConflicts(myHash)};
    result.erase(myHash);
    return result;
}

bool CWallet::ShouldResend() const
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast
    if (!fBroadcastTransactions) return false;

    // During reindex, importing and IBD, old wallet transactions become
    // unconfirmed. Don't resend them as that would spam other nodes.
    // We only allow forcing mempool submission when not relaying to avoid this spam.
    if (!chain().isReadyToBroadcast()) return false;

    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (NodeClock::now() < m_next_resend) return false;

    return true;
}

NodeClock::time_point CWallet::GetDefaultNextResend() { return FastRandomContext{}.rand_uniform_delay(NodeClock::now() + 12h, 24h); }

// Resubmit transactions from the wallet to the mempool, optionally asking the
// mempool to relay them. On startup, we will do this for all unconfirmed
// transactions but will not ask the mempool to relay them. We do this on startup
// to ensure that our own mempool is aware of our transactions. There
// is a privacy side effect here as not broadcasting on startup also means that we won't
// inform the world of our wallet's state, particularly if the wallet (or node) is not
// yet synced.
//
// Otherwise this function is called periodically in order to relay our unconfirmed txs.
// We do this on a random timer to slightly obfuscate which transactions
// come from our wallet.
//
// TODO: Ideally, we'd only resend transactions that we think should have been
// mined in the most recent block. Any transaction that wasn't in the top
// blockweight of transactions in the mempool shouldn't have been mined,
// and so is probably just sitting in the mempool waiting to be confirmed.
// Rebroadcasting does nothing to speed up confirmation and only damages
// privacy.
//
// The `force` option results in all unconfirmed transactions being submitted to
// the mempool. This does not necessarily result in those transactions being relayed,
// that depends on the `relay` option. Periodic rebroadcast uses the pattern
// relay=true force=false, while loading into the mempool
// (on start, or after import) uses relay=false force=true.
void CWallet::ResubmitWalletTransactions(bool relay, bool force)
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast,
    // even if forcing.
    if (!fBroadcastTransactions) return;

    int submitted_tx_count = 0;

    { // cs_wallet scope
        LOCK(cs_wallet);

        // First filter for the transactions we want to rebroadcast.
        // We use a set with WalletTxOrderComparator so that rebroadcasting occurs in insertion order
        std::set<CWalletTx*, WalletTxOrderComparator> to_submit;
        for (auto& [txid, wtx] : mapWallet) {
            // Only rebroadcast unconfirmed txs
            if (!wtx.isUnconfirmed()) continue;

            // Attempt to rebroadcast all txes more than 5 minutes older than
            // the last block, or all txs if forcing.
            if (!force && wtx.nTimeReceived > m_best_block_time - 5 * 60) continue;
            to_submit.insert(&wtx);
        }
        // Now try submitting the transactions to the memory pool and (optionally) relay them.
        for (auto wtx : to_submit) {
            std::string unused_err_string;
            if (SubmitTxMemoryPoolAndRelay(*wtx, unused_err_string, relay)) ++submitted_tx_count;
        }
    } // cs_wallet

    if (submitted_tx_count > 0) {
        WalletLogPrintf("%s: resubmit %u unconfirmed transactions\n", __func__, submitted_tx_count);
    }
}

/** @} */ // end of mapWallet

void MaybeResendWalletTxs(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (!pwallet->ShouldResend()) continue;
        pwallet->ResubmitWalletTransactions(/*relay=*/true, /*force=*/false);
        pwallet->SetNextResend();
    }
}


common::TransactionRules CWallet::GetTransactionRules(std::optional<common::ScriptRuleEra> requested) const
{
    return {common::LocalScriptRuleEra(chain().getHeight(), Params().GetConsensus().nAuxpowStartHeight), requested};
}

bool CWallet::SignTransaction(CMutableTransaction& tx) const
{
    AssertLockHeld(cs_wallet);

    // Build coins map
    std::map<COutPoint, Coin> coins;
    for (auto& input : tx.vin) {
        const auto mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CWalletTx& wtx = mi->second;
        int prev_height = wtx.state<TxStateConfirmed>() ? wtx.state<TxStateConfirmed>()->confirmed_block_height : 0;
        coins[input.prevout] = Coin(wtx.tx->vout[input.prevout.n], prev_height, wtx.IsCoinBase());
    }
    std::map<int, bilingual_str> input_errors;
    return SignTransaction(tx, coins, SIGHASH_ALL, input_errors);
}

bool CWallet::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors, const std::set<COutPoint>* missing_amounts, std::optional<unsigned int> requested_flags) const
{
    const unsigned int script_verify_flags{requested_flags ? *requested_flags : GetTransactionRules().flags};
    // Try to sign with all ScriptPubKeyMans
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        // spk_man->SignTransaction will return true if the transaction is complete,
        // so we can exit early and return true if that happens
        if (spk_man->SignTransaction(tx, coins, sighash, input_errors, script_verify_flags, missing_amounts)) {
            return true;
        }
    }

    // At this point, one input was not fully signed otherwise we would have exited already
    return false;
}

std::optional<PSBTError> CWallet::FillPSBT(PartiallySignedTransaction& psbt, bool& complete, std::optional<int> sighash_type, bool sign, size_t * n_signed, bool finalize, bool include_pqhd_origins, std::vector<common::PSBTInputError>* input_errors, std::optional<unsigned int> requested_flags) const
{
    const unsigned int script_verify_flags{requested_flags ? *requested_flags : GetTransactionRules().flags};
    // Publish only a successful update; metadata/signing errors leave the caller intact.
    auto psbtx = psbt;
    complete = false;
    size_t signed_count{0};
    if (input_errors) input_errors->clear();
    if (sign) {
        sighash_type = sighash_type.value_or(SIGHASH_ALL);
    } else if (sighash_type) {
        const auto error = DeclarePSBTSighash(psbtx, *sighash_type, script_verify_flags);
        if (error != PSBTError::OK) return error;
    }
    if (n_signed) {
        *n_signed = 0;
    }
    LOCK(cs_wallet);
    // Get all of the previous transactions
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        const CTxIn& txin = psbtx.tx->vin[i];
        PSBTInput& input = psbtx.inputs.at(i);

        // Final fields and a supplied output summary must not prevent checking
        // a known previous transaction, even if the summary claims to be witness.
        if (!input.non_witness_utxo) {
            const Txid& txhash = txin.prevout.hash;
            const auto it = mapWallet.find(txhash);
            if (it != mapWallet.end()) {
                const CWalletTx& wtx = it->second;
                // We only need the non_witness_utxo, which is a superset of the witness_utxo.
                input.non_witness_utxo = wtx.tx;
            }
        }
    }

    for (size_t i = 0; i < psbtx.inputs.size(); ++i) {
        if (!psbtx.inputs[i].IsUTXOConsistent(psbtx.tx->vin[i].prevout)) return PSBTError::UTXO_MISMATCH;
    }

    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbtx);
    // Prepare all enrolled input/output solving data before any external device
    // sees the request. Manager iteration order must not omit change metadata.
    if (sign && IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
            if (const auto error = spk_man->FillPSBT(psbtx, txdata, sighash_type, false, nullptr, false, include_pqhd_origins, script_verify_flags)) return error;
        }
    }

    // Check every manager before any signs or contacts a device. A manager
    // could otherwise finalize another manager's cached partial signature, or
    // a later manager's conflicting target follow an earlier device request.
    if (sign) {
        std::optional<PSBTError> refusal;
        for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
            const auto error = spk_man->CheckPSBTSigningIntent(psbtx, txdata, *sighash_type, script_verify_flags, input_errors);
            if (error && !refusal) refusal = error;
        }
        if (refusal) return refusal;
    }

    // Fill in information from ScriptPubKeyMans
    std::optional<PSBTError> refusal;
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        int n_signed_this_spkm = 0;
        const auto error{spk_man->FillPSBT(psbtx, txdata, sighash_type, sign, &n_signed_this_spkm, finalize, include_pqhd_origins, script_verify_flags, input_errors)};
        if (error) {
            if (!refusal) refusal = error;
        }

        if (n_signed) {
            signed_count += n_signed_this_spkm;
        }
    }

    if (input_errors) {
        std::sort(input_errors->begin(), input_errors->end(), [](const auto& a, const auto& b) { return a.input < b.input; });
        input_errors->erase(std::unique(input_errors->begin(), input_errors->end(), [](const auto& a, const auto& b) { return a.input == b.input; }), input_errors->end());
    }
    if (refusal) return refusal;

    RemoveUnnecessaryTransactions(psbtx, script_verify_flags);

    // Complete if every input is now signed
    complete = true;
    for (size_t i = 0; i < psbtx.inputs.size(); ++i) {
        complete &= PSBTInputSignedAndVerified(psbtx, i, &txdata, script_verify_flags);
    }

    psbt = std::move(psbtx);
    if (n_signed) *n_signed = signed_count;
    return {};
}

SigningResult CWallet::SignMessage(const std::string& message, const PKHash& pkhash, std::string& str_sig) const
{
    SignatureData sigdata;
    CScript script_pub_key = GetScriptForDestination(pkhash);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script_pub_key, sigdata)) {
            LOCK(cs_wallet);  // DescriptorScriptPubKeyMan calls IsLocked which can lock cs_wallet in a deadlocking order
            return spk_man_pair.second->SignMessage(message, pkhash, str_sig);
        }
    }
    return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
}

OutputType CWallet::TransactionChangeType(const std::optional<OutputType>& change_type, const std::vector<CRecipient>& vecSend) const
{
    // If -changetype is specified, always use that change type.
    if (change_type) {
        return *change_type;
    }

    // if m_default_address_type is legacy, use legacy address as change.
    if (m_default_address_type == OutputType::LEGACY) {
        return OutputType::LEGACY;
    }

    bool any_wpkh{false};
    bool any_wsh512{false};
    bool any_sh{false};
    bool any_pkh{false};

    for (const auto& recipient : vecSend) {
        if (std::get_if<WitnessV0KeyHash>(&recipient.dest)) {
            any_wpkh = true;
        } else if (std::get_if<WitnessV1ScriptHash512>(&recipient.dest)) {
            any_wsh512 = true;
        } else if (std::get_if<ScriptHash>(&recipient.dest)) {
            any_sh = true;
        } else if (std::get_if<PKHash>(&recipient.dest)) {
            any_pkh = true;
        }
    }

    const bool has_bech32_spkman(GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/true));
    if (has_bech32_spkman && any_wpkh) {
        // Currently wpkh is the only type supported by the BECH32 spkman
        return OutputType::BECH32;
    }
    const bool has_bech32pq_spkman(GetScriptPubKeyMan(OutputType::BECH32PQ, /*internal=*/true));
    if (has_bech32pq_spkman && any_wsh512) {
        return OutputType::BECH32PQ;
    }
    const bool has_p2sh_segwit_spkman(GetScriptPubKeyMan(OutputType::P2SH_SEGWIT, /*internal=*/true));
    if (has_p2sh_segwit_spkman && any_sh) {
        // Currently sh_wpkh is the only type supported by the P2SH_SEGWIT spkman
        // As of 2021 about 80% of all SH are wrapping WPKH, so use that
        return OutputType::P2SH_SEGWIT;
    }
    const bool has_legacy_spkman(GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/true));
    if (has_legacy_spkman && any_pkh) {
        // Currently pkh is the only type supported by the LEGACY spkman
        return OutputType::LEGACY;
    }

    if (has_bech32_spkman) {
        return OutputType::BECH32;
    }
    if (has_bech32pq_spkman) {
        return OutputType::BECH32PQ;
    }
    // else use m_default_address_type for change
    return m_default_address_type;
}

void CWallet::CommitTransaction(CTransactionRef tx, mapValue_t mapValue, std::vector<std::pair<std::string, std::string>> orderForm)
{
    LOCK(cs_wallet);
    WalletLogPrintf("CommitTransaction:\n%s\n", util::RemoveSuffixView(tx->ToString(), "\n"));

    // Add tx to wallet, because if it has change it's also ours,
    // otherwise just for transaction history.
    CWalletTx* wtx = AddToWallet(tx, TxStateInactive{}, [&](CWalletTx& wtx, bool new_tx) {
        CHECK_NONFATAL(wtx.mapValue.empty());
        CHECK_NONFATAL(wtx.vOrderForm.empty());
        wtx.mapValue = std::move(mapValue);
        wtx.vOrderForm = std::move(orderForm);
        return true;
    });

    // wtx can only be null if the db write failed.
    if (!wtx) {
        throw std::runtime_error(std::string(__func__) + ": Wallet db error, transaction commit failed");
    }

    // Notify that old coins are spent
    for (const CTxIn& txin : tx->vin) {
        CWalletTx &coin = mapWallet.at(txin.prevout.hash);
        coin.MarkDirty();
        NotifyTransactionChanged(coin.GetHash(), CT_UPDATED);
    }

    if (!fBroadcastTransactions) {
        // Don't submit tx to the mempool
        return;
    }

    std::string err_string;
    if (!SubmitTxMemoryPoolAndRelay(*wtx, err_string, true)) {
        WalletLogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", err_string);
        // TODO: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
    }
}

DBErrors CWallet::LoadWallet()
{
    LOCK(cs_wallet);

    Assert(m_spk_managers.empty());
    Assert(m_wallet_flags == 0);
    DBErrors nLoadWalletRet = WalletBatch(GetDatabase()).LoadWallet(this);
    if (nLoadWalletRet == DBErrors::NEED_REWRITE)
    {
        if (GetDatabase().Rewrite())
        {
            for (const auto& spk_man_pair : m_spk_managers) {
                spk_man_pair.second->RewriteDB();
            }
        }
    }

    if (m_spk_managers.empty()) {
        assert(m_external_spk_managers.empty());
        assert(m_internal_spk_managers.empty());
    }

    if (nLoadWalletRet == DBErrors::LOAD_OK && IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) && m_pqhd_policy) {
        // Reconciliation rolls back to the state loaded from existing records,
        // including their birth times. A fatal load discards the wallet object.
        WalletBatch batch(GetDatabase());
        if (!batch.TxnBegin()) {
            WalletLogPrintf("Error: failed to start db txn for PQHD policy reconciliation on load\n");
            return DBErrors::CORRUPT;
        }
        const uint64_t wallet_flags_before = m_wallet_flags;
        auto sync_result = SyncActiveScriptPubKeyMansWithPQHDPolicy(batch, /*create_missing_descriptors=*/true,
                                                                 /*preserve_active=*/true, /*defer_locked_creation=*/true);
        if (!sync_result) {
            m_wallet_flags = wallet_flags_before;
            (void)batch.TxnAbort();
            WalletLogPrintf("Error: failed to reconcile active SPKMs with PQHD policy on load: %s\n",
                            util::ErrorString(sync_result).original);
            return DBErrors::CORRUPT;
        }
        if (!batch.TxnCommit()) {
            m_wallet_flags = wallet_flags_before;
            (void)batch.TxnAbort();
            WalletLogPrintf("Error: failed to commit db txn for PQHD policy reconciliation on load\n");
            return DBErrors::CORRUPT;
        }
        m_deferred_pqhd_descriptors = *sync_result;
    }

    return nLoadWalletRet;
}

util::Result<void> CWallet::RemoveTxs(std::vector<Txid>& txs_to_remove)
{
    AssertLockHeld(cs_wallet);
    bilingual_str str_err;  // future: make RunWithinTxn return a util::Result
    bool was_txn_committed = RunWithinTxn(GetDatabase(), /*process_desc=*/"remove transactions", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        util::Result<void> result{RemoveTxs(batch, txs_to_remove)};
        if (!result) str_err = util::ErrorString(result);
        return result.has_value();
    });
    if (!str_err.empty()) return util::Error{str_err};
    if (!was_txn_committed) return util::Error{_("Error starting/committing db txn for wallet transactions removal process")};
    return {}; // all good
}

util::Result<void> CWallet::RemoveTxs(WalletBatch& batch, std::vector<Txid>& txs_to_remove)
{
    AssertLockHeld(cs_wallet);
    if (!batch.HasActiveTxn()) return util::Error{strprintf(_("The transactions removal process can only be executed within a db txn"))};

    // Check for transaction existence and remove entries from disk
    std::vector<decltype(mapWallet)::const_iterator> erased_txs;
    bilingual_str str_err;
    for (const Txid& hash : txs_to_remove) {
        auto it_wtx = mapWallet.find(hash);
        if (it_wtx == mapWallet.end()) {
            return util::Error{strprintf(_("Transaction %s does not belong to this wallet"), hash.GetHex())};
        }
        if (!batch.EraseTx(hash)) {
            return util::Error{strprintf(_("Failure removing transaction: %s"), hash.GetHex())};
        }
        erased_txs.emplace_back(it_wtx);
    }

    // Register callback to update the memory state only when the db txn is actually dumped to disk
    batch.RegisterTxnListener({.on_commit=[&, erased_txs]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        // Update the in-memory state and notify upper layers about the removals
        for (const auto& it : erased_txs) {
            const Txid hash{it->first};
            wtxOrdered.erase(it->second.m_it_wtxOrdered);
            for (const auto& txin : it->second.tx->vin) {
                const auto [begin, end] = mapTxSpends.equal_range(txin.prevout);
                for (auto spend = begin; spend != end;) {
                    if (spend->second == hash) {
                        spend = mapTxSpends.erase(spend);
                    } else {
                        ++spend;
                    }
                }
            }
            for (unsigned int i = 0; i < it->second.tx->vout.size(); ++i) {
                m_txos.erase(COutPoint(hash, i));
            }
            mapWallet.erase(it);
            NotifyTransactionChanged(hash, CT_DELETED);
        }

        MarkDirty();
    }, .on_abort={}});

    return {};
}

bool CWallet::SetAddressBookWithDB(WalletBatch& batch, const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& new_purpose)
{
    LOCK(cs_wallet);
    auto it = m_address_book.find(address);
    const bool updated = it != m_address_book.end() && !it->second.IsChange();
    CAddressBookData record = it != m_address_book.end() ? it->second : CAddressBookData{};
    record.SetLabel(strName);
    if (new_purpose) record.purpose = new_purpose;
    const auto encoded = EncodeDestination(address);
    if ((new_purpose && !batch.WritePurpose(encoded, PurposeToString(*new_purpose))) ||
        !batch.WriteName(encoded, strName)) return false;
    auto publish = [this, address, record, strName, updated]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        m_address_book[address] = record;
        const bool is_mine = IsMine(address);
        NotifyAddressBookChanged(address, strName, is_mine,
                                 record.purpose.value_or(is_mine ? AddressPurpose::RECEIVE : AddressPurpose::SEND),
                                 updated ? CT_UPDATED : CT_NEW);
    };
    if (batch.HasActiveTxn()) batch.RegisterTxnListener({.on_commit = publish, .on_abort = {}});
    else publish();
    return true;
}

bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& purpose)
{
    WalletBatch batch(GetDatabase());
    return SetAddressBookWithDB(batch, address, strName, purpose);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    LOCK(cs_wallet);
    return RunWithinTxn(GetDatabase(), /*process_desc=*/"address book entry removal", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        return DelAddressBookWithDB(batch, address);
    });
}

bool CWallet::DelAddressBookWithDB(WalletBatch& batch, const CTxDestination& address)
{
    AssertLockHeld(cs_wallet);
    assert(batch.HasActiveTxn());
    const std::string& dest = EncodeDestination(address);
    // If we want to delete receiving addresses, we should avoid calling EraseAddressData because it will delete the previously_spent value. Could instead just erase the label so it becomes a change address, and keep the data.
    // NOTE: This isn't a problem for sending addresses because they don't have any data that needs to be kept.
    // When adding new address data, it should be considered here whether to retain or delete it.
    if (IsMine(address)) {
        WalletLogPrintf("%s called with IsMine address, NOT SUPPORTED. Please report this bug! %s\n", __func__, CLIENT_BUGREPORT);
        return false;
    }
    // Delete data rows associated with this address
    if (!batch.EraseAddressData(address)) {
        WalletLogPrintf("Error: cannot erase address book entry data\n");
        return false;
    }

    // Delete purpose entry
    if (!batch.ErasePurpose(dest)) {
        WalletLogPrintf("Error: cannot erase address book entry purpose\n");
        return false;
    }

    // Delete name entry
    if (!batch.EraseName(dest)) {
        WalletLogPrintf("Error: cannot erase address book entry name\n");
        return false;
    }

    // Publish the removal only after the surrounding transaction commits.
    batch.RegisterTxnListener({.on_commit = [this, address]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        m_address_book.erase(address);
        NotifyAddressBookChanged(address, "", /*is_mine=*/false, AddressPurpose::SEND, CT_DELETED);
    }, .on_abort = {}});
    return true;
}

size_t CWallet::KeypoolCountExternalKeys() const
{
    AssertLockHeld(cs_wallet);

    unsigned int count = 0;
    for (auto spk_man : m_external_spk_managers) {
        count += spk_man.second->GetKeyPoolSize();
    }

    return count;
}

unsigned int CWallet::GetKeyPoolSize() const
{
    AssertLockHeld(cs_wallet);

    unsigned int count = 0;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        count += spk_man->GetKeyPoolSize();
    }
    return count;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    LOCK(cs_wallet);
    const auto managers = GetActiveScriptPubKeyMans();
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return RunWithinTxn(GetDatabase(), "wallet keypool refill", [&](WalletBatch& batch) {
            for (auto* manager : managers) {
                auto* descriptor = dynamic_cast<DescriptorScriptPubKeyMan*>(manager);
                if (!descriptor || !descriptor->TopUpWithDB(batch, kpSize)) return false;
            }
            return true;
        });
    }
    bool res = true;
    for (auto* manager : managers) res &= manager->TopUp(kpSize);
    return res;
}

util::Result<CTxDestination> CWallet::GetNewDestination(const OutputType type, const std::string label)
{
    return GetNewDestination(type, label, std::nullopt);
}

static std::optional<bilingual_str> SchemeOverrideError(std::optional<uint8_t> scheme_override,
                                                       const Consensus::Params& params,
                                                       int target_height)
{
    if (!scheme_override) return std::nullopt;
    const auto* scheme = pq::SchemeFromPrefix(*scheme_override);
    if (scheme == nullptr) {
        return _("Unknown PQ scheme prefix.");
    }
    if (!pq::IsSchemeAllowedAtHeight(scheme->id, params, target_height)) {
        return strprintf(_("Scheme %s is not allowed before auxpow activation (height %d)."),
                         scheme->name, params.nAuxpowStartHeight);
    }
    return std::nullopt;
}

static std::optional<bilingual_str> OutputTypePolicyError(OutputType type,
                                                          const Consensus::Params& params,
                                                          int target_height)
{
    if (type != OutputType::BECH32PQ) return std::nullopt;
    if (target_height >= params.nAuxpowStartHeight) return std::nullopt;
    return strprintf(_("Output type %s is not allowed before auxpow activation (height %d)."),
                     FormatOutputType(type), params.nAuxpowStartHeight);
}

util::Result<CTxDestination> CWallet::GetNewDestination(const OutputType type, const std::string label, std::optional<uint8_t> scheme_override)
{
    LOCK(cs_wallet);
    auto spk_man = GetScriptPubKeyMan(type, /*internal=*/false, scheme_override);
    if (!spk_man) {
        if (auto type_error = OutputTypePolicyError(type, Params().GetConsensus(), GetTargetHeightForOutputs())) {
            return util::Error{*type_error};
        }
        if (auto scheme_error = SchemeOverrideError(scheme_override, Params().GetConsensus(), GetTargetHeightForOutputs())) {
            return util::Error{*scheme_error};
        }
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    auto op_dest = spk_man->GetNewDestination(type);
    if (op_dest) {
        SetAddressBook(*op_dest, label, AddressPurpose::RECEIVE);
    }

    return op_dest;
}

util::Result<CTxDestination> CWallet::GetNewChangeDestination(const OutputType type)
{
    return GetNewChangeDestination(type, std::nullopt);
}

util::Result<CTxDestination> CWallet::GetNewChangeDestination(const OutputType type, std::optional<uint8_t> scheme_override)
{
    LOCK(cs_wallet);

    ReserveDestination reservedest(this, type, scheme_override);
    auto op_dest = reservedest.GetReservedDestination(true);
    if (op_dest) reservedest.KeepDestination();

    return op_dest;
}

void CWallet::MarkDestinationsDirty(const std::set<CTxDestination>& destinations) {
    for (auto& entry : mapWallet) {
        CWalletTx& wtx = entry.second;
        if (wtx.m_is_cache_empty) continue;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            CTxDestination dst;
            if (ExtractDestination(wtx.tx->vout[i].scriptPubKey, dst) && destinations.count(dst)) {
                wtx.MarkDirty();
                break;
            }
        }
    }
}

void CWallet::ForEachAddrBookEntry(const ListAddrBookFunc& func) const
{
    AssertLockHeld(cs_wallet);
    for (const std::pair<const CTxDestination, CAddressBookData>& item : m_address_book) {
        const auto& entry = item.second;
        func(item.first, entry.GetLabel(), entry.IsChange(), entry.purpose);
    }
}

std::vector<CTxDestination> CWallet::ListAddrBookAddresses(const std::optional<AddrBookFilter>& _filter) const
{
    AssertLockHeld(cs_wallet);
    std::vector<CTxDestination> result;
    AddrBookFilter filter = _filter ? *_filter : AddrBookFilter();
    ForEachAddrBookEntry([&result, &filter](const CTxDestination& dest, const std::string& label, bool is_change, const std::optional<AddressPurpose>& purpose) {
        // Filter by change
        if (filter.ignore_change && is_change) return;
        // Filter by label
        if (filter.m_op_label && *filter.m_op_label != label) return;
        // All good
        result.emplace_back(dest);
    });
    return result;
}

std::set<std::string> CWallet::ListAddrBookLabels(const std::optional<AddressPurpose> purpose) const
{
    AssertLockHeld(cs_wallet);
    std::set<std::string> label_set;
    ForEachAddrBookEntry([&](const CTxDestination& _dest, const std::string& _label,
                             bool _is_change, const std::optional<AddressPurpose>& _purpose) {
        if (_is_change) return;
        if (!purpose || purpose == _purpose) {
            label_set.insert(_label);
        }
    });
    return label_set;
}

util::Result<CTxDestination> ReserveDestination::GetReservedDestination(bool internal)
{
    LOCK(pwallet->cs_wallet);
    fInternal = internal;
    m_spk_man = pwallet->GetScriptPubKeyMan(type, internal, m_scheme_override);
    if (!m_spk_man) {
        if (auto type_error = OutputTypePolicyError(type, Params().GetConsensus(), pwallet->GetTargetHeightForOutputs())) {
            return util::Error{*type_error};
        }
        if (auto scheme_error = SchemeOverrideError(m_scheme_override, Params().GetConsensus(), pwallet->GetTargetHeightForOutputs())) {
            return util::Error{*scheme_error};
        }
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    if (nIndex == -1) {
        int64_t index;
        auto op_address = m_spk_man->GetReservedDestination(type, internal, index);
        if (!op_address) return op_address;
        nIndex = index;
        address = *op_address;
    }
    return address;
}

void ReserveDestination::KeepDestination()
{
    if (nIndex != -1) {
        m_spk_man->KeepDestination(nIndex, type);
    }
    nIndex = -1;
    address = CNoDestination();
}

void ReserveDestination::ReturnDestination()
{
    if (nIndex != -1) {
        m_spk_man->ReturnDestination(nIndex, fInternal, address);
    }
    nIndex = -1;
    address = CNoDestination();
}

util::Result<void> CWallet::DisplayAddress(const CTxDestination& dest)
{
    CScript scriptPubKey = GetScriptForDestination(dest);
    for (const auto& spk_man : GetScriptPubKeyMans(scriptPubKey)) {
        auto signer_spk_man = dynamic_cast<ExternalSignerScriptPubKeyMan *>(spk_man);
        if (signer_spk_man == nullptr) {
            continue;
        }
        auto signer{ExternalSignerScriptPubKeyMan::GetExternalSigner()};
        if (!signer) throw std::runtime_error(util::ErrorString(signer).original);
        return signer_spk_man->DisplayAddress(dest, *signer);
    }
    return util::Error{_("There is no ScriptPubKeyManager for this address")};
}

void CWallet::LoadLockedCoin(const COutPoint& coin, bool persistent)
{
    AssertLockHeld(cs_wallet);
    auto [it, inserted] = m_locked_coins.emplace(coin, persistent);
    // Promote temporary locks without downgrading an existing persistent lock.
    if (!inserted && persistent) it->second = true;
}

bool CWallet::LockCoin(const COutPoint& output, bool persist)
{
    AssertLockHeld(cs_wallet);
    if (persist) {
        WalletBatch batch(GetDatabase());
        if (!batch.WriteLockedUTXO(output)) return false;
    }
    LoadLockedCoin(output, persist);
    return true;
}

bool CWallet::UnlockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet);
    auto locked_coin_it = m_locked_coins.find(output);
    if (locked_coin_it != m_locked_coins.end()) {
        bool persisted = locked_coin_it->second;
        if (persisted) {
            WalletBatch batch(GetDatabase());
            if (!batch.EraseLockedUTXO(output)) return false;
        }
        m_locked_coins.erase(locked_coin_it);
    }
    return true;
}

bool CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet);
    bool success = true;
    WalletBatch batch(GetDatabase());
    for (auto it = m_locked_coins.begin(); it != m_locked_coins.end();) {
        if (it->second && !batch.EraseLockedUTXO(it->first)) {
            success = false;
            ++it;
        } else {
            it = m_locked_coins.erase(it);
        }
    }
    return success;
}

bool CWallet::IsLockedCoin(const COutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return m_locked_coins.count(output) > 0;
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet);
    for (const auto& [coin, _] : m_locked_coins) {
        vOutpts.push_back(coin);
    }
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a transaction during a rescanning process, assign all its
 *   (not already known) transactions' timestamps to the block time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx, bool rescanning_old_block) const
{
    std::optional<uint256> block_hash;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        block_hash = conf->confirmed_block_hash;
    } else if (auto* conf = wtx.state<TxStateBlockConflicted>()) {
        block_hash = conf->conflicting_block_hash;
    }

    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (block_hash) {
        int64_t blocktime;
        int64_t block_max_time;
        if (chain().findBlock(*block_hash, FoundBlock().time(blocktime).maxTime(block_max_time))) {
            if (rescanning_old_block) {
                nTimeSmart = block_max_time;
            } else {
                int64_t latestNow = wtx.nTimeReceived;
                int64_t latestEntry = 0;

                // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                int64_t latestTolerated = latestNow + 300;
                const TxItems& txOrdered = wtxOrdered;
                for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                    CWalletTx* const pwtx = it->second;
                    if (pwtx == &wtx) {
                        continue;
                    }
                    int64_t nSmartTime;
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                    if (nSmartTime <= latestTolerated) {
                        latestEntry = nSmartTime;
                        if (nSmartTime > latestNow) {
                            latestNow = nSmartTime;
                        }
                        break;
                    }
                }

                nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
            }
        } else {
            WalletLogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), block_hash->ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::SetAddressPreviouslySpent(WalletBatch& batch, const CTxDestination& dest, bool used)
{
    if (std::get_if<CNoDestination>(&dest))
        return false;

    if (!used) {
        if (auto* data{common::FindKey(m_address_book, dest)}) data->previously_spent = false;
        return batch.WriteAddressPreviouslySpent(dest, false);
    }

    LoadAddressPreviouslySpent(dest);
    return batch.WriteAddressPreviouslySpent(dest, true);
}

void CWallet::LoadAddressPreviouslySpent(const CTxDestination& dest)
{
    m_address_book[dest].previously_spent = true;
}

void CWallet::LoadAddressReceiveRequest(const CTxDestination& dest, const std::string& id, const std::string& request)
{
    m_address_book[dest].receive_requests[id] = request;
}

bool CWallet::IsAddressPreviouslySpent(const CTxDestination& dest) const
{
    if (auto* data{common::FindKey(m_address_book, dest)}) return data->previously_spent;
    return false;
}

std::vector<std::string> CWallet::GetAddressReceiveRequests() const
{
    std::vector<std::string> values;
    for (const auto& [dest, entry] : m_address_book) {
        for (const auto& [id, request] : entry.receive_requests) {
            values.emplace_back(request);
        }
    }
    return values;
}

bool CWallet::SetAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id, const std::string& value)
{
    if (!batch.WriteAddressReceiveRequest(dest, id, value)) return false;
    m_address_book[dest].receive_requests[id] = value;
    return true;
}

bool CWallet::EraseAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id)
{
    if (!batch.EraseAddressReceiveRequest(dest, id)) return false;
    m_address_book[dest].receive_requests.erase(id);
    return true;
}

static util::Result<fs::path> GetWalletPath(const std::string& name)
{
    // Do some checking on wallet path. It should be either a:
    //
    // 1. Path where a directory can be created.
    // 2. Path to an existing directory.
    // 3. Path to a symlink to a directory.
    // 4. For backwards compatibility, the name of a data file in -walletdir.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(name));
    fs::file_type path_type = fs::symlink_status(wallet_path).type();
    if (!(path_type == fs::file_type::not_found || path_type == fs::file_type::directory ||
          (path_type == fs::file_type::symlink && fs::is_directory(wallet_path)) ||
          (path_type == fs::file_type::regular && fs::PathFromString(name).filename() == fs::PathFromString(name)))) {
        return util::Error{Untranslated(strprintf(
              "Invalid -wallet path '%s'. -wallet path should point to a directory where wallet.dat and "
              "database/log.?????????? files can be stored, a location where such a directory could be created, "
              "or (for backwards compatibility) the name of an existing data file in -walletdir (%s)",
              name, fs::quoted(fs::PathToString(GetWalletDir()))))};
    }
    return wallet_path;
}

std::unique_ptr<WalletDatabase> MakeWalletDatabase(const std::string& name, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error_string)
{
    const auto& wallet_path = GetWalletPath(name);
    if (!wallet_path) {
        error_string = util::ErrorString(wallet_path);
        status = DatabaseStatus::FAILED_BAD_PATH;
        return nullptr;
    }
    return MakeDatabase(*wallet_path, options, status, error_string);
}

std::shared_ptr<CWallet> CWallet::Create(WalletContext& context, const std::string& name, std::unique_ptr<WalletDatabase> database, uint64_t wallet_creation_flags, bilingual_str& error, std::vector<bilingual_str>& warnings, RestoreScanInfo* restore_info)
{
    interfaces::Chain* chain = context.chain;
    ArgsManager& args = *Assert(context.args);
    const std::string& walletFile = database->Filename();

    const auto start{SteadyClock::now()};
    // TODO: Can't use std::make_shared because we need a custom deleter but
    // should be possible to use std::allocate_shared.
    std::shared_ptr<CWallet> walletInstance(new CWallet(chain, name, std::move(database)), FlushAndDeleteWallet);
    walletInstance->m_keypool_size = std::max(args.GetIntArg("-keypool", DEFAULT_KEYPOOL_SIZE), int64_t{1});
    if (walletInstance->m_keypool_size > std::numeric_limits<int32_t>::max()) {
        error = Untranslated("Keypool size exceeds wallet descriptor index limit");
        return nullptr;
    }
    walletInstance->m_notify_tx_changed_script = args.GetArg("-walletnotify", "");

    // Reconciliation needs the current issuance height, but must not advance
    // the persisted best-block marker used to determine the rescan start.
    if (chain) {
        walletInstance->m_target_height_for_outputs.store(chain->getHeight().value_or(-1) + 1, std::memory_order_relaxed);
    }

    // Load wallet
    bool rescan_required = false;
    DBErrors nLoadWalletRet = walletInstance->LoadWallet();
    if (nLoadWalletRet != DBErrors::LOAD_OK) {
        if (nLoadWalletRet == DBErrors::CORRUPT) {
            error = strprintf(_("Error loading %s: Wallet corrupted"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NONCRITICAL_ERROR)
        {
            warnings.push_back(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                           " or address metadata may be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DBErrors::TOO_NEW) {
            error = strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, CLIENT_NAME);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED) {
            error = strprintf(_("Error loading %s: External signer wallet being loaded without external signer support compiled"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NEED_REWRITE)
        {
            error = strprintf(_("Wallet needed to be rewritten: restart %s to complete"), CLIENT_NAME);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::NEED_RESCAN) {
            warnings.push_back(strprintf(_("Error reading %s! Transaction data may be missing or incorrect."
                                           " Rescanning wallet."), walletFile));
            rescan_required = true;
        } else if (nLoadWalletRet == DBErrors::UNKNOWN_DESCRIPTOR) {
            error = strprintf(_("Unrecognized descriptor found. Loading wallet %s\n\n"
                                "The wallet might have been created on a newer version.\n"
                                "Please try running the latest software version.\n"), walletFile);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::UNEXPECTED_LEGACY_ENTRY) {
            error = strprintf(_("Unexpected legacy entry in descriptor wallet found. Loading wallet %s\n\n"
                                "The wallet might have been tampered with or created with malicious intent.\n"), walletFile);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::LEGACY_WALLET) {
            error = strprintf(_("Error loading %s: Wallet is a legacy wallet. Please migrate to a descriptor wallet using the migration tool (migratewallet RPC)."), walletFile);
            return nullptr;
        } else {
            error = strprintf(_("Error loading %s"), walletFile);
            return nullptr;
        }
    }

    // This wallet is in its first run if there are no ScriptPubKeyMans and it isn't blank or no privkeys
    const bool fFirstRun = walletInstance->m_spk_managers.empty() &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET);
    if (fFirstRun)
    {
        // An existing legacy database can contain no keys or scripts, for
        // example after interrupted creation. Loading it must not enter the
        // descriptor-only new-wallet path or silently generate replacement keys.
        if (!(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
            error = strprintf(_("Error loading %s: Wallet is empty and does not have the blank wallet flag set."), walletFile);
            return nullptr;
        }
        LOCK(walletInstance->cs_wallet);

        // Init with passed flags.
        walletInstance->InitWalletFlags(wallet_creation_flags);

        // Only descriptor wallets can be created
        assert(walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

        struct WalletCreationProgressGuard {
            CWallet* wallet{nullptr};
            ~WalletCreationProgressGuard()
            {
                if (wallet) wallet->FinishWalletCreationProgress();
            }
            void Start(CWallet& wallet_in, uint64_t total_steps)
            {
                wallet_in.StartWalletCreationProgress(total_steps);
                wallet = &wallet_in;
            }
            void Finish()
            {
                if (!wallet) return;
                wallet->FinishWalletCreationProgress();
                wallet = nullptr;
            }
        };
        WalletCreationProgressGuard progress_guard;

        // PQ keypool prefill can take a long time; expose determinate progress in the GUI.
        if (walletInstance->HaveChain()) {
            const uint64_t total_steps =
                2ULL * static_cast<uint64_t>(OUTPUT_TYPES.size()) *
                static_cast<uint64_t>(std::max<int64_t>(walletInstance->m_keypool_size, 1));
            progress_guard.Start(*walletInstance, total_steps);
        }

        if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) || !(wallet_creation_flags & (WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET))) {
            walletInstance->SetupDescriptorScriptPubKeyMans();
        }

        progress_guard.Finish();

        if (chain) {
            std::optional<int> tip_height = chain->getHeight();
            if (tip_height) {
                walletInstance->SetLastBlockProcessed(*tip_height, chain->getBlockHash(*tip_height));
            }
        }
    } else if (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS) {
        // Make it impossible to disable private keys after creation
        error = strprintf(_("Error loading %s: Private keys can only be disabled during creation"), walletFile);
        return nullptr;
    } else if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
            if (spk_man->HavePrivateKeys()) {
                warnings.push_back(strprintf(_("Warning: Private keys detected in wallet {%s} with disabled private keys"), walletFile));
                break;
            }
        }
    }

    if (!args.GetArg("-addresstype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-addresstype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown address type '%s'"), args.GetArg("-addresstype", ""));
            return nullptr;
        }
        walletInstance->m_default_address_type = parsed.value();
    }

    if (!args.GetArg("-changetype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-changetype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown change type '%s'"), args.GetArg("-changetype", ""));
            return nullptr;
        }
        walletInstance->m_default_change_type = parsed.value();
    }

    if (const auto arg{args.GetArg("-mintxfee")}) {
        std::optional<CAmount> min_tx_fee = ParseMoney(*arg);
        if (!min_tx_fee) {
            error = AmountErrMsg("mintxfee", *arg);
            return nullptr;
        } else if (min_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-mintxfee") + Untranslated(" ") +
                               _("This is the minimum transaction fee you pay on every transaction."));
        }

        walletInstance->m_min_fee = CFeeRate{min_tx_fee.value()};
    }

    if (const auto arg{args.GetArg("-maxapsfee")}) {
        const std::string& max_aps_fee{*arg};
        if (max_aps_fee == "-1") {
            walletInstance->m_max_aps_fee = -1;
        } else if (std::optional<CAmount> max_fee = ParseMoney(max_aps_fee)) {
            if (max_fee.value() > HIGH_APS_FEE) {
                warnings.push_back(AmountHighWarn("-maxapsfee") + Untranslated(" ") +
                                  _("This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection."));
            }
            walletInstance->m_max_aps_fee = max_fee.value();
        } else {
            error = AmountErrMsg("maxapsfee", max_aps_fee);
            return nullptr;
        }
    }

    if (const auto arg{args.GetArg("-fallbackfee")}) {
        std::optional<CAmount> fallback_fee = ParseMoney(*arg);
        if (!fallback_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-fallbackfee", *arg);
            return nullptr;
        } else if (fallback_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-fallbackfee") + Untranslated(" ") +
                               _("This is the transaction fee you may pay when fee estimates are not available."));
        }
        walletInstance->m_fallback_fee = CFeeRate{fallback_fee.value()};
    }

    // Disable fallback fee in case value was set to 0, enable if non-null value
    walletInstance->m_allow_fallback_fee = walletInstance->m_fallback_fee.GetFeePerK() != 0;

    if (const auto arg{args.GetArg("-discardfee")}) {
        std::optional<CAmount> discard_fee = ParseMoney(*arg);
        if (!discard_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-discardfee", *arg);
            return nullptr;
        } else if (discard_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-discardfee") + Untranslated(" ") +
                               _("This is the transaction fee you may discard if change is smaller than dust at this level"));
        }
        walletInstance->m_discard_rate = CFeeRate{discard_fee.value()};
    }

    if (const auto arg{args.GetArg("-paytxfee")}) {
        warnings.push_back(_("-paytxfee is deprecated and will be fully removed in v2.0."));

        std::optional<CAmount> pay_tx_fee = ParseMoney(*arg);
        if (!pay_tx_fee) {
            error = AmountErrMsg("paytxfee", *arg);
            return nullptr;
        } else if (pay_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-paytxfee") + Untranslated(" ") +
                               _("This is the transaction fee you will pay if you send a transaction."));
        }

        walletInstance->m_pay_tx_fee = CFeeRate{pay_tx_fee.value(), 1000};

        if (chain && walletInstance->m_pay_tx_fee < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least %s)"),
                "-paytxfee", *arg, chain->relayMinFee().ToString());
            return nullptr;
        }
    }

    if (const auto arg{args.GetArg("-maxtxfee")}) {
        std::optional<CAmount> max_fee = ParseMoney(*arg);
        if (!max_fee) {
            error = AmountErrMsg("maxtxfee", *arg);
            return nullptr;
        } else if (max_fee.value() > HIGH_MAX_TX_FEE) {
            warnings.push_back(strprintf(_("%s is set very high! Fees this large could be paid on a single transaction."), "-maxtxfee"));
        }

        if (chain && CFeeRate{max_fee.value(), 1000} < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least the minrelay fee of %s to prevent stuck transactions)"),
                "-maxtxfee", *arg, chain->relayMinFee().ToString());
            return nullptr;
        }

        walletInstance->m_default_max_tx_fee = max_fee.value();
    }

    if (const auto arg{args.GetArg("-consolidatefeerate")}) {
        if (std::optional<CAmount> consolidate_feerate = ParseMoney(*arg)) {
            walletInstance->m_consolidate_feerate = CFeeRate(*consolidate_feerate);
        } else {
            error = AmountErrMsg("consolidatefeerate", *arg);
            return nullptr;
        }
    }

    if (chain && chain->relayMinFee().GetFeePerK() > HIGH_TX_FEE_PER_KB) {
        warnings.push_back(AmountHighWarn("-minrelaytxfee") + Untranslated(" ") +
                           _("The wallet will avoid paying less than the minimum relay fee."));
    }

    walletInstance->m_confirm_target = args.GetIntArg("-txconfirmtarget", DEFAULT_TX_CONFIRM_TARGET);
    walletInstance->m_spend_zero_conf_change = args.GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);
    walletInstance->m_signal_rbf = args.GetBoolArg("-walletrbf", DEFAULT_WALLET_RBF);

    walletInstance->WalletLogPrintf("Wallet completed loading in %15dms\n", Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    // Cache the first key time
    std::optional<int64_t> time_first_key;
    for (auto spk_man : walletInstance->GetAllScriptPubKeyMans()) {
        int64_t time = spk_man->GetTimeFirstKey();
        if (!time_first_key || time < *time_first_key) time_first_key = time;
    }
    if (time_first_key) walletInstance->MaybeUpdateBirthTime(*time_first_key);

    if (chain && !AttachChain(walletInstance, *chain, rescan_required, error, warnings, restore_info)) {
        walletInstance->m_chain_notifications_handler.reset(); // Reset this pointer so that the wallet will actually be unloaded
        return nullptr;
    }

    {
        LOCK(walletInstance->cs_wallet);
        walletInstance->SetBroadcastTransactions(args.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));
        walletInstance->WalletLogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        walletInstance->WalletLogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        walletInstance->WalletLogPrintf("m_address_book.size() = %u\n",  walletInstance->m_address_book.size());
    }

    return walletInstance;
}

bool CWallet::AttachChain(const std::shared_ptr<CWallet>& walletInstance, interfaces::Chain& chain, const bool rescan_required, bilingual_str& error, std::vector<bilingual_str>& warnings, RestoreScanInfo* restore_info)
{
    LOCK(walletInstance->cs_wallet);
    // allow setting the chain if it hasn't been set already but prevent changing it
    assert(!walletInstance->m_chain || walletInstance->m_chain == &chain);
    walletInstance->m_chain = &chain;
    walletInstance->m_attaching_chain = true;

    // Unless allowed, ensure wallet files are not reused across chains:
    if (!gArgs.GetBoolArg("-walletcrosschain", DEFAULT_WALLETCROSSCHAIN)) {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator) && locator.vHave.size() > 0 && chain.getHeight()) {
            // Wallet is assumed to be from another chain, if genesis block in the active
            // chain differs from the genesis block known to the wallet.
            if (chain.getBlockHash(0) != locator.vHave.back()) {
                error = Untranslated("Wallet files should not be reused across chains. Restart tidecoind with -walletcrosschain to override.");
                return false;
            }
        }
    }

    // Register wallet with validationinterface. It's done before rescan to avoid
    // missing block connections during the rescan.
    // Because of the wallet lock being held, block connection notifications are going to
    // be pending on the validation-side until lock release. Blocks that are connected while the
    // rescan is ongoing will not be processed in the rescan but with the block connected notifications,
    // so the wallet will only be completeley synced after the notifications delivery.
    // Keep registration local until attachment succeeds. An exception during
    // replay must release the shared wallet reference and database connection,
    // just like an ordinary failure return does.
    auto notifications_handler{walletInstance->chain().handleNotifications(walletInstance)};

    const bool warn_on_restore{restore_info && walletInstance->IsCrypted() &&
        !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
        (walletInstance->HasPQHDSeeds() || walletInstance->HaveCryptedKeys())};
    if (restore_info) restore_info->encrypted_with_private_keys = warn_on_restore;

    // A required full rescan ignores the locator even if we read it for the warning.
    int rescan_height = 0;
    bool have_replay_checkpoint{false};
    if (!rescan_required || warn_on_restore) {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator)) {
            if (!rescan_required) {
                if (const std::optional<int> fork_height = chain.findLocatorFork(locator)) {
                    rescan_height = *fork_height;
                    have_replay_checkpoint = !locator.IsNull();
                }
            }
            if (warn_on_restore) {
                // findLocatorFork can fall back to genesis without a match.
                // Locators list blocks from newest to oldest.
                for (const uint256& hash : locator.vHave) {
                    bool active{false};
                    int height;
                    if (chain.findBlock(hash, FoundBlock().inActiveChain(active).height(height)) && active) {
                        restore_info->height = height;
                        break;
                    }
                }
            }
        }
    }

    const std::optional<int> tip_height = chain.getHeight();
    if (tip_height) {
        walletInstance->SetLastBlockProcessedInMem(*tip_height, chain.getBlockHash(*tip_height));
        if (warn_on_restore && chain.havePruned()) {
            restore_info->missing_blocks = !chain.hasBlocks(walletInstance->GetLastBlockHash(), restore_info->height.value_or(0));
        }
    } else {
        walletInstance->SetLastBlockProcessedInMem(-1, uint256());
    }

    if (tip_height && *tip_height != rescan_height)
    {
        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        std::optional<int64_t> time_first_key = walletInstance->m_birth_time.load();
        // A stored checkpoint may have been rewound by an explicit historical
        // scan. The caller's requested history takes precedence over birthdays;
        // otherwise a failed old observation could be skipped again on reload.
        if (time_first_key && !have_replay_checkpoint) {
            FoundBlock found = FoundBlock().height(rescan_height);
            chain.findFirstBlockWithTimeAndHeight(*time_first_key - TIMESTAMP_WINDOW, rescan_height, found);
            if (!found.found) {
                // We were unable to find a block that had a time more recent than our earliest timestamp
                // or a height higher than the wallet was synced to, indicating that the wallet is newer than the
                // current chain tip. Skip rescanning in this case.
                rescan_height = *tip_height;
            }
        }

        // Technically we could execute the code below in any case, but performing the
        // `while` loop below can make startup very slow, so only check blocks on disk
        // if necessary.
        if (chain.havePruned() || chain.hasAssumedValidChain()) {
            int block_height = *tip_height;
            while (block_height > 0 && chain.haveBlockOnDisk(block_height - 1) && rescan_height != block_height) {
                --block_height;
            }

            if (rescan_height != block_height) {
                // We can't rescan beyond blocks we don't have data for, stop and throw an error.
                // This might happen if a user uses an old wallet within a pruned node
                // or if they ran -disablewallet for a longer time, then decided to re-enable
                // Exit early and print an error.
                // It also may happen if an assumed-valid chain is in use and therefore not
                // all block data is available.
                // If a block is pruned after this check, we will load the wallet,
                // but fail the rescan with a generic error.

                error = chain.havePruned() ?
                     _("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of a pruned node)") :
                     strprintf(_(
                        "Error loading wallet. Wallet requires blocks to be downloaded, "
                        "and software does not currently support loading wallets while "
                        "blocks are being downloaded out of order when using assumeutxo "
                        "snapshots. Wallet should be able to load successfully after "
                        "node sync reaches height %s"), block_height);
                return false;
            }
        }

        chain.initMessage(_("Rescanning…"));
        walletInstance->WalletLogPrintf("Rescanning last %i blocks (from block %i)...\n", *tip_height - rescan_height, rescan_height);

        {
            WalletRescanReserver reserver(*walletInstance);
            if (!reserver.reserve()) {
                error = _("Failed to acquire rescan reserver during wallet initialization");
                return false;
            }
            ScanResult scan_res = walletInstance->ScanForWalletTransactions(chain.getBlockHash(rescan_height), rescan_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/true);
            if (ScanResult::SUCCESS != scan_res.status) {
                error = _("Failed to rescan the wallet during initialization");
                return false;
            }
            // Set and update the best block record
            // Set last block scanned as the last block processed as it may be different in case of a reorg.
            // Also save the best block locator because rescanning only updates it intermittently.
            walletInstance->SetLastBlockProcessed(*scan_res.last_scanned_height, scan_res.last_scanned_block);
        }
    }

    walletInstance->m_attaching_chain = false;
    walletInstance->WriteBestBlock();
    walletInstance->m_chain_notifications_handler = std::move(notifications_handler);
    return true;
}

const CAddressBookData* CWallet::FindAddressBookEntry(const CTxDestination& dest, bool allow_change) const
{
    const auto& address_book_it = m_address_book.find(dest);
    if (address_book_it == m_address_book.end()) return nullptr;
    if ((!allow_change) && address_book_it->second.IsChange()) {
        return nullptr;
    }
    return &address_book_it->second;
}

void CWallet::postInitProcess()
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ResubmitWalletTransactions(/*relay=*/false, /*force=*/true);

    // Update wallet transactions with current mempool transactions.
    WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
}

bool CWallet::BackupWallet(const std::string& strDest) const
{
    WITH_LOCK(cs_wallet, WriteBestBlock());
    return GetDatabase().Backup(strDest);
}

int CWallet::GetTxDepthInMainChain(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        assert(conf->confirmed_block_height >= 0);
        return GetLastBlockHeight() - conf->confirmed_block_height + 1;
    } else if (auto* conf = wtx.state<TxStateBlockConflicted>()) {
        assert(conf->conflicting_block_height >= 0);
        return -1 * (GetLastBlockHeight() - conf->conflicting_block_height + 1);
    } else {
        return 0;
    }
}

int CWallet::GetTxBlocksToMaturity(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    if (!wtx.IsCoinBase()) {
        return 0;
    }
    int chain_depth = GetTxDepthInMainChain(wtx);
    assert(chain_depth >= 0); // coinbase tx should not be conflicted
    return std::max(0, (COINBASE_MATURITY+1) - chain_depth);
}

bool CWallet::IsTxImmatureCoinBase(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    // note GetBlocksToMaturity is 0 for non-coinbase tx
    return GetTxBlocksToMaturity(wtx) > 0;
}

bool CWallet::IsCrypted() const
{
    return HasEncryptionKeys();
}

bool CWallet::IsLocked() const
{
    if (!IsCrypted()) {
        return false;
    }
    LOCK(cs_wallet);
    return vMasterKey.empty();
}

bool CWallet::Lock()
{
    AbortDescriptorExpansion();
    if (!IsCrypted())
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        if (!vMasterKey.empty()) {
            memory_cleanse(vMasterKey.data(), vMasterKey.size() * sizeof(decltype(vMasterKey)::value_type));
            vMasterKey.clear();
        }
    }

    NotifyStatusChanged(this);
    return true;
}

bool CWallet::ValidatePQHDCaches(const CKeyingMaterial* candidate_key)
{
    AssertLockHeld(cs_wallet);
    struct SeedProvider final : SigningProvider {
        std::map<uint256, pqhd::SecureSeed32> seeds;
        std::optional<pqhd::SecureSeed32> GetPQHDSeed(const uint256& id) const override {
            const auto it = seeds.find(id);
            if (it == seeds.end()) return std::nullopt;
            std::optional<pqhd::SecureSeed32> copy{std::in_place};
            if (!copy->Set(it->second.Span())) return std::nullopt;
            return copy;
        }
    } provider;
    for (const auto& [id, state] : m_pqhd_seeds) {
        auto seed = state.encrypted && candidate_key ? DecryptPQHDSeed(*candidate_key, id, state.crypted_seed) : GetPQHDSeed(id);
        if (seed) provider.seeds.emplace(id, std::move(*seed));
    }
    DescriptorScriptPubKeyMan::VerifiedPQHDKeys verified;
    std::vector<DescriptorScriptPubKeyMan*> managers;
    for (const auto& [_, manager] : m_spk_managers) {
        auto* desc = dynamic_cast<DescriptorScriptPubKeyMan*>(manager.get());
        if (!desc) continue;
        LOCK(desc->cs_desc_man);
        if (!desc->IsCacheUsable()) return false;
        if (desc->IsCacheVerified()) continue;
        bool available = true;
        for (const auto& id : desc->m_wallet_descriptor.descriptor->GetPQHDSeedIDs()) {
            if (!provider.seeds.contains(id)) available = false;
        }
        if (!available) continue; // Locked or seedless: trust structurally valid persisted public data.
        if (!desc->VerifyCache(provider, verified)) {
            desc->m_cache_state = DescriptorScriptPubKeyMan::CacheState::INVALID;
            desc->m_map_signing_providers.clear();
            WalletLogPrintf("PQHD cache does not match wallet seed; refusing use without rewriting records\n");
            return false;
        }
        managers.push_back(desc);
    }
    for (auto* manager : managers) {
        LOCK(manager->cs_desc_man);
        manager->m_cache_state = DescriptorScriptPubKeyMan::CacheState::VERIFIED;
    }
    return true;
}

bool CWallet::Unlock(const CKeyingMaterial& vMasterKeyIn)
{
    if (vMasterKeyIn.size() != WALLET_CRYPTO_KEY_SIZE) return false;
    {
        LOCK(cs_wallet);
        // PQHD seeds are stored separately from descriptor private keys. Check
        // every seed before publishing the candidate key or changing a
        // passphrase; an empty descriptor key map is not authentication.
        for (const auto& [seed_id, state] : m_pqhd_seeds) {
            if (!state.encrypted || !DecryptPQHDSeed(vMasterKeyIn, seed_id, state.crypted_seed)) {
                return false;
            }
        }
        for (const auto& spk_man_pair : m_spk_managers) {
            if (!spk_man_pair.second->CheckDecryptionKey(vMasterKeyIn)) {
                return false;
            }
        }
        if (!ValidatePQHDCaches(&vMasterKeyIn)) {
            throw std::runtime_error("PQHD cache does not match wallet seed; wallet may be corrupted");
        }
        vMasterKey = vMasterKeyIn;
        if (m_deferred_pqhd_descriptors) {
            try {
                if (!RunWithinTxn(GetDatabase(), "deferred PQHD descriptor creation", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                        const auto result = SyncActiveScriptPubKeyMansWithPQHDPolicy(batch, /*create_missing_descriptors=*/true, /*preserve_active=*/true);
                        if (!result) throw std::runtime_error(util::ErrorString(result).original);
                        return true;
                    })) {
                    throw std::runtime_error("Unable to commit deferred PQHD descriptors");
                }
                m_deferred_pqhd_descriptors = false;
            } catch (...) {
                // Creation is rolled back by the batch. Keep the retry pending
                // and do not publish an unlocked wallet after a failed retry.
                CleanseAndClearVector(vMasterKey);
                throw;
            }
        }
    }
    NotifyStatusChanged(this);
    return true;
}

std::set<ScriptPubKeyMan*> CWallet::GetActiveScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_man = GetScriptPubKeyMan(t, internal);
            if (spk_man) {
                spk_mans.insert(spk_man);
            }
        }
    }
    return spk_mans;
}

bool CWallet::IsActiveScriptPubKeyMan(const ScriptPubKeyMan& spkm) const
{
    for (const auto& [_, ext_spkm] : m_external_spk_managers) {
        if (ext_spkm == &spkm) return true;
    }
    for (const auto& [_, int_spkm] : m_internal_spk_managers) {
        if (int_spkm == &spkm) return true;
    }
    return false;
}

std::set<ScriptPubKeyMan*> CWallet::GetAllScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (const auto& spk_man_pair : m_spk_managers) {
        spk_mans.insert(spk_man_pair.second.get());
    }
    return spk_mans;
}

DescriptorScriptPubKeyMan* CWallet::FindPQHDDescriptorForPath(const OutputType& type,
                                                              bool internal,
                                                              const uint256& seed_id,
                                                              uint8_t scheme_prefix) const
{
    AssertLockHeld(cs_wallet);

    const uint32_t scheme_u32 = scheme_prefix;
    auto matches = [&](DescriptorScriptPubKeyMan* desc_spk_man) -> bool {
        if (desc_spk_man == nullptr) return false;
        WalletDescriptor wallet_desc;
        {
            LOCK(desc_spk_man->cs_desc_man);
            wallet_desc = desc_spk_man->GetWalletDescriptor();
        }
        if (!wallet_desc.descriptor) return false;
        const auto out_type = wallet_desc.descriptor->GetOutputType();
        if (!out_type || *out_type != type) return false;
        const auto info = wallet_desc.descriptor->GetPQHDKeyPathInfo();
        if (!info || !info->is_range) return false;
        if (info->seed_id != seed_id) return false;
        if (info->path.size() != 5) return false;

        const auto masked = [](uint32_t v) { return v & 0x7FFFFFFFUL; };
        if (masked(info->path[0]) != PQHDPurposeForOutputType(type)) return false;
        if (masked(info->path[1]) != Params().PQHDCoinType()) return false;
        if (masked(info->path[2]) != scheme_u32) return false;
        if (masked(info->path[3]) != 0U) return false;
        if (masked(info->path[4]) != (internal ? 1U : 0U)) return false;
        return true;
    };

    if (auto* active_desc = dynamic_cast<DescriptorScriptPubKeyMan*>(GetScriptPubKeyMan(type, internal))) {
        if (matches(active_desc)) return active_desc;
    }

    for (const auto& [_, spk_man] : m_spk_managers) {
        if (auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man.get())) {
            if (matches(desc_spk_man)) return desc_spk_man;
        }
    }

    return nullptr;
}

util::Result<DescriptorScriptPubKeyMan*> CWallet::CreatePQHDDescriptorForPathWithDb(WalletBatch& batch,
                                                                                      const OutputType& type,
                                                                                      bool internal,
                                                                                      const uint256& seed_id,
                                                                                      uint8_t scheme_prefix,
                                                                                      int target_height)
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        return static_cast<DescriptorScriptPubKeyMan*>(nullptr);
    }
    if (!HavePQHDSeed(seed_id)) {
        return static_cast<DescriptorScriptPubKeyMan*>(nullptr);
    }
    if (IsCrypted() && IsLocked()) {
        return static_cast<DescriptorScriptPubKeyMan*>(nullptr);
    }

    try {
        WalletDescriptor w_desc = GeneratePQHDWalletDescriptor(seed_id, scheme_prefix, type, internal, Params().GetConsensus(), target_height);
        auto spk_manager = std::make_unique<DescriptorScriptPubKeyMan>(*this, m_keypool_size);
        if (IsCrypted()) {
            if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, &batch)) {
                return util::Error{Untranslated("Could not encrypt PQHD descriptor")};
            }
        }
        const uint256 id = w_desc.id;
        if (auto existing = m_spk_managers.find(id); existing != m_spk_managers.end()) {
            auto* existing_desc = dynamic_cast<DescriptorScriptPubKeyMan*>(existing->second.get());
            if (existing_desc) return existing_desc;
            return util::Error{Untranslated("Conflicting script pubkey manager id while creating PQHD descriptor")};
        }
        if (!spk_manager->SetupDescriptor(batch, std::move(w_desc))) {
            return util::Error{Untranslated("Could not set up PQHD descriptor keypool")};
        }
        auto* created = spk_manager.get();
        AddScriptPubKeyManWithDb(batch, id, std::move(spk_manager));
        if (batch.HasActiveTxn()) {
            batch.RegisterTxnListener({
                .on_commit = {},
                .on_abort = [this, id]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                    RemoveScriptPubKeyMan(id);
                },
            });
        }
        return created;
    } catch (const std::exception& e) {
        return util::Error{Untranslated(e.what())};
    }
}

PQHDResult<bool> CWallet::SyncActiveScriptPubKeyMansWithPQHDPolicy(WalletBatch& batch,
                                                                      bool create_missing_descriptors, bool preserve_active,
                                                                      bool defer_locked_creation)
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || !m_pqhd_policy) {
        return false;
    }
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        return false;
    }

    const uint256 receive_seed_id = m_pqhd_policy->default_seed_id;
    const uint256 change_seed_id = m_pqhd_policy->default_change_seed_id;
    const uint8_t receive_scheme = m_pqhd_policy->default_receive_scheme;
    const uint8_t change_scheme = m_pqhd_policy->default_change_scheme;
    if (receive_seed_id.IsNull() || change_seed_id.IsNull()) {
        return util::Error{Untranslated("PQHD default seed id is not set")};
    }
    if (!HavePQHDSeed(receive_seed_id) || !HavePQHDSeed(change_seed_id)) {
        return util::Error{Untranslated("PQHD default seed id not found in wallet")};
    }

    const int target_height = GetTargetHeightForOutputs();
    const Consensus::Params& consensus = Params().GetConsensus();
    const auto* receive_scheme_info = pq::SchemeFromPrefix(receive_scheme);
    const auto* change_scheme_info = pq::SchemeFromPrefix(change_scheme);
    if (receive_scheme_info == nullptr || change_scheme_info == nullptr) {
        return util::Error{Untranslated("PQHD default scheme id is unknown")};
    }
    bool deferred{false};
    for (bool internal : {false, true}) {
        const uint8_t scheme_prefix = internal ? change_scheme : receive_scheme;
        const uint256 seed_id = internal ? change_seed_id : receive_seed_id;
        for (OutputType type : OUTPUT_TYPES) {
            // Reload preserves explicit active imports. Only missing bindings
            // are filled from policy; explicit policy changes replace bindings.
            if (preserve_active) {
                if (auto* active = GetScriptPubKeyMan(type, internal)) {
                    const auto* manager = dynamic_cast<DescriptorScriptPubKeyMan*>(active);
                    if (!manager) return util::Error{Untranslated("Invalid active descriptor manager")};
                    LOCK(manager->cs_desc_man);
                    const auto descriptor = manager->GetPublicDescriptor();
                    if (!descriptor->IsSingleType() || descriptor->GetOutputType() != type) {
                        return util::Error{Untranslated("Active descriptor does not match its output type")};
                    }
                    continue;
                }
            }
            DescriptorScriptPubKeyMan* desired = FindPQHDDescriptorForPath(type, internal, seed_id, scheme_prefix);
            // Keep existing policy bindings even below activation. Do not
            // generate a missing ineligible descriptor; issuance remains gated.
            const auto* scheme = internal ? change_scheme_info : receive_scheme_info;
            if (!desired && (!pq::IsSchemeAllowedAtHeight(scheme->id, consensus, target_height) ||
                             (type == OutputType::BECH32PQ && target_height < consensus.nAuxpowStartHeight))) continue;
            if (desired == nullptr && create_missing_descriptors) {
                // Policy/seed validity and existing active bindings are checked
                // above even while locked. Only missing key derivation waits.
                if (IsLocked()) {
                    if (!defer_locked_creation) {
                        return {util::Error{Untranslated("Wallet must be unlocked to create PQHD descriptors")}, PQHDErrorCode::UnlockNeeded};
                    }
                    deferred = true;
                    continue;
                }
                auto create_result = CreatePQHDDescriptorForPathWithDb(batch, type, internal, seed_id, scheme_prefix, target_height);
                if (!create_result) {
                    return util::Error{util::ErrorString(create_result)};
                }
                desired = *create_result;
            }
            if (desired == nullptr) {
                return util::Error{Untranslated(strprintf("Missing PQHD descriptor for output=%s internal=%s",
                                                          FormatOutputType(type), internal ? "true" : "false"))};
            }

            auto* active = GetScriptPubKeyMan(type, internal);
            if (active != desired) {
                try {
                    AddActiveScriptPubKeyManWithDb(batch, desired->GetID(), type, internal);
                } catch (const std::exception& e) {
                    return util::Error{Untranslated(e.what())};
                }
            }
        }
    }

    return deferred;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const OutputType& type, bool internal) const
{
    const std::map<OutputType, ScriptPubKeyMan*>& spk_managers = internal ? m_internal_spk_managers : m_external_spk_managers;
    std::map<OutputType, ScriptPubKeyMan*>::const_iterator it = spk_managers.find(type);
    if (it == spk_managers.end()) {
        return nullptr;
    }
    return it->second;
}

std::optional<CScript> CWallet::GetChangeScriptForPreview(OutputType type, std::optional<uint8_t> scheme_override) const
{
    AssertLockHeld(cs_wallet);
    if (OutputTypePolicyError(type, Params().GetConsensus(), GetTargetHeightForOutputs())) return {};
    ScriptPubKeyMan* manager = scheme_override ? nullptr : GetScriptPubKeyMan(type, /*internal=*/true);
    if (!manager) {
        if (!m_pqhd_policy) return {};
        const uint8_t scheme = scheme_override.value_or(m_pqhd_policy->default_change_scheme);
        const auto* info = pq::SchemeFromPrefix(scheme);
        if (!info || !pq::IsSchemeAllowedAtHeight(info->id, Params().GetConsensus(), GetTargetHeightForOutputs())) return {};
        manager = FindPQHDDescriptorForPath(type, /*internal=*/true, m_pqhd_policy->default_change_seed_id, scheme);
    }
    auto* descriptor = dynamic_cast<DescriptorScriptPubKeyMan*>(manager);
    if (!descriptor) return {};
    LOCK(descriptor->cs_desc_man);
    const auto data = descriptor->GetWalletDescriptor();
    std::vector<CScript> scripts;
    FlatSigningProvider provider;
    if (!descriptor->ExpandPublicFromCache(data.next_index, scripts, provider) || scripts.size() != 1) return {};
    return scripts.front();
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const OutputType& type, bool internal, std::optional<uint8_t> scheme_override) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    AssertLockHeld(cs_wallet);
    const int target_height = GetTargetHeightForOutputs();

    if (!scheme_override) {
        // Respect explicit active imports. If this output type has no binding
        // (for example, it just became eligible after activation), use policy
        // defaults to find or create its descriptor as before.
        if (auto* active = GetScriptPubKeyMan(type, internal)) return active;
        if (m_pqhd_policy) {
            scheme_override = internal ? m_pqhd_policy->default_change_scheme : m_pqhd_policy->default_receive_scheme;
        }
        if (!scheme_override) return nullptr;
    }

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }

    // Keep auxpow-gated output types on the regular wallet error path instead of
    // falling through to descriptor generation, which uses exceptions for setup failures.
    if (OutputTypePolicyError(type, Params().GetConsensus(), target_height)) {
        return nullptr;
    }

    const auto* scheme = pq::SchemeFromPrefix(*scheme_override);
    if (scheme == nullptr) {
        return nullptr;
    }

    if (!pq::IsSchemeAllowedAtHeight(scheme->id, Params().GetConsensus(), target_height)) {
        return nullptr;
    }

    const auto policy = GetPQHDPolicy();
    if (!policy) {
        return nullptr;
    }

    const uint256 seed_id = internal ? policy->default_change_seed_id : policy->default_seed_id;
    if (auto* desc_spk_man = FindPQHDDescriptorForPath(type, internal, seed_id, *scheme_override)) {
        return desc_spk_man;
    }

    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        return nullptr;
    }
    if (!HavePQHDSeed(seed_id)) {
        return nullptr;
    }
    if (IsCrypted() && IsLocked()) {
        return nullptr;
    }

    const std::string progress_title = strprintf("[%s] %s", DisplayName(), _("Generating PQHD descriptor..."));
    const uint64_t total_steps = static_cast<uint64_t>(std::max<int64_t>(m_keypool_size, 1));
    StartWalletCreationProgress(total_steps, progress_title);
    try {
        constexpr const char* func_name = __func__;
        WalletBatch batch(GetDatabase());
        if (!batch.TxnBegin()) {
            throw std::runtime_error(std::string(func_name) + ": cannot create db transaction for PQHD descriptor creation");
        }
        const auto rollback_and_throw = [&](const std::string& message) {
            (void)batch.TxnAbort();
            throw std::runtime_error(std::string(func_name) + ": " + message);
        };
        auto create_result = CreatePQHDDescriptorForPathWithDb(batch, type, internal, seed_id, *scheme_override, target_height);
        if (!create_result) {
            rollback_and_throw(util::ErrorString(create_result).original);
        }
        if (!batch.TxnCommit()) {
            rollback_and_throw("cannot commit db transaction for PQHD descriptor creation");
        }
        FinishWalletCreationProgress();
        return *create_result;
    } catch (...) {
        FinishWalletCreationProgress();
        throw;
    }
}

std::set<ScriptPubKeyMan*> CWallet::GetScriptPubKeyMans(const CScript& script) const
{
    std::set<ScriptPubKeyMan*> spk_mans;

    // Search the cache for relevant SPKMs instead of iterating m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        spk_mans.insert(it->second.begin(), it->second.end());
    }
    SignatureData sigdata;
    Assume(std::all_of(spk_mans.begin(), spk_mans.end(), [&script, &sigdata](ScriptPubKeyMan* spkm) { return spkm->CanProvide(script, sigdata); }));

    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const uint256& id) const
{
    if (m_spk_managers.count(id) > 0) {
        return m_spk_managers.at(id).get();
    }
    return nullptr;
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script) const
{
    SignatureData sigdata;
    return GetSolvingProvider(script, sigdata);
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script, SignatureData& sigdata) const
{
    // Search the cache for relevant SPKMs instead of iterating m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        // All spkms for a given script must already be able to make a SigningProvider for the script, so just return the first one.
        Assume(it->second.at(0)->CanProvide(script, sigdata));
        return it->second.at(0)->GetSolvingProvider(script);
    }

    return nullptr;
}

std::optional<uint8_t> CWallet::GetAddressSchemePrefix(const CTxDestination& dest) const EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    AssertLockHeld(cs_wallet);

    const CScript script = GetScriptForDestination(dest);
    std::optional<uint8_t> scheme_prefix;
    std::set<ScriptPubKeyMan*> checked_spk_mans;

    const auto assign_scheme = [&](uint8_t prefix) -> bool {
        if (pq::SchemeFromPrefix(prefix) == nullptr) return true;
        if (scheme_prefix && *scheme_prefix != prefix) return false;
        scheme_prefix = prefix;
        return true;
    };

    const auto inspect_spk_man = [&](ScriptPubKeyMan& spk_man) -> bool {
        checked_spk_mans.insert(&spk_man);

        if (const auto meta = spk_man.GetMetadata(dest)) {
            if (meta->has_pqhd_origin && meta->pqhd_path.size() > 2) {
                const uint32_t scheme_in_path = meta->pqhd_path[2] & 0x7FFFFFFFU;
                if (scheme_in_path <= std::numeric_limits<uint8_t>::max()) {
                    if (!assign_scheme(static_cast<uint8_t>(scheme_in_path))) return false;
                }
            }
        }

        std::unique_ptr<SigningProvider> provider = spk_man.GetSolvingProvider(script);
        if (!provider) return true;

        const auto infer_from_keyid = [&](const CKeyID& keyid) -> bool {
            CPubKey pubkey;
            if (provider->GetPubKey(keyid, pubkey) && pubkey.IsValid() && pubkey.size() > 0) {
                return assign_scheme(pubkey[0]);
            }
            return true;
        };

        if (const auto* pkhash = std::get_if<PKHash>(&dest)) {
            return infer_from_keyid(ToKeyID(*pkhash));
        }
        if (const auto* wpkh = std::get_if<WitnessV0KeyHash>(&dest)) {
            return infer_from_keyid(ToKeyID(*wpkh));
        }
        return true;
    };

    for (const auto spk_man : GetScriptPubKeyMans(script)) {
        if (!inspect_spk_man(*spk_man)) return std::nullopt;
    }
    if (scheme_prefix) return scheme_prefix;

    for (const auto& [_, spk_man] : m_spk_managers) {
        if (checked_spk_mans.count(spk_man.get()) != 0) continue;
        if (!inspect_spk_man(*spk_man)) return std::nullopt;
    }

    return scheme_prefix;
}

std::vector<WalletDescriptor> CWallet::GetWalletDescriptors(const CScript& script) const EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    AssertLockHeld(cs_wallet);
    std::vector<WalletDescriptor> descs;
    for (const auto spk_man: GetScriptPubKeyMans(script)) {
        if (const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
            LOCK(desc_spk_man->cs_desc_man);
            descs.push_back(desc_spk_man->GetWalletDescriptor());
        }
    }

    if (!descs.empty()) return descs;

    // Historical wallet-owned addresses may not be present in m_cached_spks,
    // so fall back to an exact script match against loaded descriptor managers.
    for (const auto& [_, spk_man] : m_spk_managers) {
        const auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man.get());
        if (!desc_spk_man) continue;
        const auto script_pub_keys = desc_spk_man->GetScriptPubKeys();
        if (script_pub_keys.count(script) == 0) continue;
        LOCK(desc_spk_man->cs_desc_man);
        descs.push_back(desc_spk_man->GetWalletDescriptor());
    }

    return descs;
}

LegacyDataSPKM* CWallet::GetLegacyDataSPKM() const
{
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }
    auto it = m_internal_spk_managers.find(OutputType::LEGACY);
    if (it == m_internal_spk_managers.end()) return nullptr;
    return dynamic_cast<LegacyDataSPKM*>(it->second);
}

void CWallet::AddScriptPubKeyManWithDb(WalletBatch& batch, const uint256& id, std::unique_ptr<ScriptPubKeyMan> spkm_man)
{
    // Add spkm_man to m_spk_managers before calling any method
    // that might access it.
    const auto& spkm = m_spk_managers[id] = std::move(spkm_man);
    const int64_t time_first_key = spkm->GetTimeFirstKey();

    // Defer birth time updates until transaction commit so failed txns do not
    // mutate wallet in-memory state.
    if (batch.HasActiveTxn()) {
        batch.RegisterTxnListener({
            .on_commit = [this, time_first_key]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                MaybeUpdateBirthTime(time_first_key);
            },
            .on_abort = {},
        });
        return;
    }

    MaybeUpdateBirthTime(time_first_key);
}

void CWallet::AddScriptPubKeyMan(const uint256& id, std::unique_ptr<ScriptPubKeyMan> spkm_man)
{
    WalletBatch batch(GetDatabase());
    AddScriptPubKeyManWithDb(batch, id, std::move(spkm_man));
}

void CWallet::RemoveScriptPubKeyMan(const uint256& id)
{
    AssertLockHeld(cs_wallet);
    const auto spkm_it = m_spk_managers.find(id);
    if (spkm_it == m_spk_managers.end()) return;

    ScriptPubKeyMan* spkm{spkm_it->second.get()};

    const auto remove_active = [&](std::map<OutputType, ScriptPubKeyMan*>& active_spkms) {
        for (auto it = active_spkms.begin(); it != active_spkms.end();) {
            if (it->second == spkm) {
                it = active_spkms.erase(it);
            } else {
                ++it;
            }
        }
    };
    remove_active(m_external_spk_managers);
    remove_active(m_internal_spk_managers);

    for (auto cache_it = m_cached_spks.begin(); cache_it != m_cached_spks.end();) {
        auto& spkms = cache_it->second;
        spkms.erase(std::remove(spkms.begin(), spkms.end(), spkm), spkms.end());
        if (spkms.empty()) {
            cache_it = m_cached_spks.erase(cache_it);
        } else {
            ++cache_it;
        }
    }

    m_spk_managers.erase(spkm_it);
}

LegacyDataSPKM* CWallet::GetOrCreateLegacyDataSPKM()
{
    SetupLegacyScriptPubKeyMan();
    return GetLegacyDataSPKM();
}

void CWallet::SetupLegacyScriptPubKeyMan()
{
    if (!m_internal_spk_managers.empty() || !m_external_spk_managers.empty() || !m_spk_managers.empty() || IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return;
    }

    Assert(m_database->Format() == "bdb_ro" || m_database->Format() == "mock");
    std::unique_ptr<ScriptPubKeyMan> spk_manager = std::make_unique<LegacyDataSPKM>(*this);

    for (const auto& type : LEGACY_OUTPUT_TYPES) {
        m_internal_spk_managers[type] = spk_manager.get();
        m_external_spk_managers[type] = spk_manager.get();
    }
    uint256 id = spk_manager->GetID();
    AddScriptPubKeyMan(id, std::move(spk_manager));
}

bool CWallet::WithEncryptionKey(std::function<bool (const CKeyingMaterial&)> cb) const
{
    LOCK(cs_wallet);
    return cb(vMasterKey);
}

bool CWallet::HasEncryptionKeys() const
{
    return !mapMasterKeys.empty();
}

bool CWallet::HasPQHDSeeds() const
{
    return !m_pqhd_seed_ids.Empty();
}

std::optional<pqhd::SecureSeed32> CWallet::GetPQHDSeed(const uint256& seed_id) const
{
    LOCK(cs_wallet);
    const auto it = m_pqhd_seeds.find(seed_id);
    if (it == m_pqhd_seeds.end()) return std::nullopt;

    const PQHDSeedState& state = it->second;
    if (!state.encrypted) {
        // Defense in depth: encrypted wallets should not expose plaintext seed
        // material while locked, even if DB records are malformed/tampered.
        if (IsCrypted() && vMasterKey.empty()) return std::nullopt;
        std::optional<pqhd::SecureSeed32> out;
        out.emplace();
        if (!out->Set(std::span<const uint8_t>(state.seed.data(), state.seed.size()))) return std::nullopt;
        return out;
    }

    if (IsLocked()) return std::nullopt;

    return DecryptPQHDSeed(vMasterKey, seed_id, state.crypted_seed);
}

bool CWallet::HaveCryptedKeys() const
{
    for (const auto& spkm : GetAllScriptPubKeyMans()) {
        if (spkm->HaveCryptedKeys()) return true;
    }
    return false;
}

void CWallet::ConnectScriptPubKeyManNotifiers()
{
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        spk_man->NotifyCanGetAddressesChanged.connect(NotifyCanGetAddressesChanged);
        spk_man->NotifyFirstKeyTimeChanged.connect(std::bind(&CWallet::MaybeUpdateBirthTime, this, std::placeholders::_2));
    }
}

DescriptorScriptPubKeyMan& CWallet::LoadDescriptorScriptPubKeyMan(uint256 id, WalletDescriptor& desc)
{
    DescriptorScriptPubKeyMan* spk_manager;
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        spk_manager = new ExternalSignerScriptPubKeyMan(*this, desc, m_keypool_size);
    } else {
        spk_manager = new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size);
    }
    AddScriptPubKeyMan(id, std::unique_ptr<ScriptPubKeyMan>(spk_manager));
    return *spk_manager;
}

void CWallet::SetupOwnDescriptorScriptPubKeyMans(WalletBatch& batch)
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        throw std::runtime_error("Private PQHD seeds are disabled for this wallet");
    }
    assert(batch.HasActiveTxn());

    // Create a PQHD seed and default policy for descriptor wallets.
    pqhd::SecureSeed32 master_seed;
    GetStrongRandBytes(master_seed.MutableSpan());

    // Store SeedID32 as a uint256 using the standard uint256 hex representation.
    // The helper normalizes endianness so seed_id.ToString() matches canonical SeedID32 hex.
    const uint256 seed_id{pqhd::ComputeSeedID32AsUint256(master_seed.Span())};
    if (HavePQHDSeed(seed_id)) throw std::runtime_error("Generated PQHD seed already exists in wallet");
    // Derivation needs the seed during setup. Its temporary publication must be
    // undone along with the database writes if any later step fails.
    batch.RegisterTxnListener({
        .on_commit = {},
        .on_abort = [this, seed_id, birth = GetBirthTime()]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
            m_pqhd_seeds.erase(seed_id);
            m_pqhd_seed_ids.Erase(seed_id);
            m_birth_time = birth;
        },
    });

    if (IsCrypted()) {
        if (IsLocked()) {
            throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup encrypted PQHD seed");
        }
        CKeyingMaterial plaintext_seed{master_seed.Span().begin(), master_seed.Span().end()};
        std::vector<unsigned char> crypted_seed;
        if (!EncryptSecret(vMasterKey, plaintext_seed, seed_id, crypted_seed)) {
            CleanseAndClearVector(plaintext_seed);
            throw std::runtime_error(std::string(__func__) + ": encrypting PQHD seed failed");
        }
        CleanseAndClearVector(plaintext_seed);
        PQHDCryptedSeed seed_record;
        seed_record.nCreateTime = GetTime();
        seed_record.crypted_seed = std::move(crypted_seed);
        if (!batch.WriteCryptedPQHDSeed(seed_id, seed_record)) {
            throw std::runtime_error(std::string(__func__) + ": writing encrypted PQHD seed failed");
        }
        if (!LoadPQHDCryptedSeed(seed_id, PQHDCryptedSeed(seed_record))) {
            throw std::runtime_error("Could not load new encrypted PQHD seed");
        }
    } else {
        PQHDSeed seed_record;
        seed_record.nCreateTime = GetTime();
        seed_record.seed.assign(master_seed.Span().begin(), master_seed.Span().end());
        if (!batch.WritePQHDSeed(seed_id, seed_record)) {
            throw std::runtime_error(std::string(__func__) + ": writing PQHD seed failed");
        }
        if (!LoadPQHDSeed(seed_id, PQHDSeed(seed_record))) {
            throw std::runtime_error("Could not load new PQHD seed");
        }
    }

    PQHDPolicy policy;
    policy.default_receive_scheme = static_cast<uint8_t>(pq::SchemeId::FALCON_512);
    policy.default_change_scheme = policy.default_receive_scheme;
    policy.default_seed_id = seed_id;
    policy.default_change_seed_id = seed_id;
    if (!batch.WritePQHDPolicy(policy)) {
        throw std::runtime_error(std::string(__func__) + ": writing PQHD policy failed");
    }
    batch.RegisterTxnListener({
        .on_commit = [this, policy]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
            LoadPQHDPolicy(PQHDPolicy(policy));
        },
        .on_abort = {},
    });

    const Consensus::Params& consensus = Params().GetConsensus();
    const int target_height = GetTargetHeightForOutputs();

    // Setup default ScriptPubKeyMans backed by PQHD descriptors.
    for (bool internal : {false, true}) {
        const uint8_t scheme_prefix = internal ? policy.default_change_scheme : policy.default_receive_scheme;
        const uint256 seed_for_descriptor = internal ? policy.default_change_seed_id : policy.default_seed_id;
        for (OutputType t : OUTPUT_TYPES) {
            // Don't create descriptors for output types that are not yet active under
            // current consensus rules (e.g. witness v1 PQ outputs pre-auxpow).
            if (t == OutputType::BECH32PQ && target_height < consensus.nAuxpowStartHeight) continue;
            auto manager = CreatePQHDDescriptorForPathWithDb(batch, t, internal, seed_for_descriptor, scheme_prefix, target_height);
            if (!manager) throw std::runtime_error(util::ErrorString(manager).original);
            if (!*manager) throw std::runtime_error("Could not create default PQHD descriptor");
            AddActiveScriptPubKeyManWithDb(batch, (*manager)->GetID(), t, internal);
        }
    }
}

void CWallet::SetupDescriptorScriptPubKeyMans()
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        if (!RunWithinTxn(GetDatabase(), /*process_desc=*/"setup descriptors", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet){
            SetupOwnDescriptorScriptPubKeyMans(batch);
            return true;
        })) throw std::runtime_error("Error: cannot process db transaction for descriptors setup");
    } else {
        auto signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();
        if (!signer) throw std::runtime_error(util::ErrorString(signer).original);

        // TODO: add account parameter
        int account = 0;
        UniValue signer_res = signer->GetDescriptors(account);

        if (!signer_res.isObject()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");

        WalletBatch batch(GetDatabase());
        if (!batch.TxnBegin()) throw std::runtime_error("Error: cannot create db transaction for descriptors import");

        for (bool internal : {false, true}) {
            const UniValue& descriptor_vals = signer_res.find_value(internal ? "internal" : "receive");
            if (!descriptor_vals.isArray()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
            std::set<OutputType> imported_output_types;
            for (const UniValue& desc_val : descriptor_vals.get_array().getValues()) {
                const std::string& desc_str = desc_val.getValStr();
                FlatSigningProvider keys;
                std::string desc_error;
                auto descs = Parse(desc_str, keys, desc_error, false);
                if (descs.empty()) {
                    throw std::runtime_error(std::string(__func__) + ": Invalid descriptor \"" + desc_str + "\" (" + desc_error + ")");
                }
                if (!keys.keys.empty()) throw std::runtime_error("External signer must return public descriptors only");
                for (auto& desc : descs) {
                    if (desc->IsRange() || !desc->GetPQHDKeyPaths().empty()) {
                        throw std::runtime_error("External signer must provision fixed public descriptors; PQHD seed identifiers cannot derive public keys");
                    }
                    const auto out_type = desc->GetOutputType();
                    if (!out_type) continue;
                    if (!imported_output_types.emplace(*out_type).second) {
                        throw std::runtime_error(std::string(__func__) + ": duplicate active descriptor output type from external signer");
                    }
                    auto spk_manager = std::unique_ptr<ExternalSignerScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this, m_keypool_size));
                    if (!spk_manager->SetupDescriptor(batch, std::move(desc))) {
                        throw std::runtime_error(std::string(__func__) + ": Could not set up external signer descriptor keypool");
                    }
                    uint256 id = spk_manager->GetID();
                    AddScriptPubKeyManWithDb(batch, id, std::move(spk_manager));
                    AddActiveScriptPubKeyManWithDb(batch, id, *out_type, internal);
                }
            }
            if (imported_output_types.empty()) {
                throw std::runtime_error(std::string(__func__) + ": external signer returned no usable descriptors");
            }
        }

        // Ensure imported descriptors are committed to disk
        if (!batch.TxnCommit()) throw std::runtime_error("Error: cannot commit db transaction for descriptors import");
    }
}

void CWallet::AddActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal, WalletBatch* transaction)
{
    if (transaction) return AddActiveScriptPubKeyManWithDb(*transaction, id, type, internal);
    WalletBatch batch(GetDatabase());
    return AddActiveScriptPubKeyManWithDb(batch, id, type, internal);
}

void CWallet::AddActiveScriptPubKeyManWithDb(WalletBatch& batch, uint256 id, OutputType type, bool internal)
{
    if (!batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(type), id, internal)) {
        throw std::runtime_error(std::string(__func__) + ": writing active ScriptPubKeyMan id failed");
    }
    if (batch.HasActiveTxn()) {
        batch.RegisterTxnListener({
            .on_commit = [this, id, type, internal]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                LoadActiveScriptPubKeyMan(id, type, internal);
            },
            .on_abort = {},
        });
        return;
    }
    LoadActiveScriptPubKeyMan(id, type, internal);
}

void CWallet::LoadActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    // Activating ScriptPubKeyManager for a given output and change type is incompatible with legacy wallets.
    // Legacy wallets have only one ScriptPubKeyManager and it's active for all output and change types.
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    WalletLogPrintf("Setting spkMan to active: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
    auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
    auto& spk_mans_other = internal ? m_external_spk_managers : m_internal_spk_managers;
    auto spk_man = m_spk_managers.at(id).get();
    spk_mans[type] = spk_man;

    const auto it = spk_mans_other.find(type);
    if (it != spk_mans_other.end() && it->second == spk_man) {
        spk_mans_other.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

void CWallet::DeactivateScriptPubKeyMan(uint256 id, OutputType type, bool internal, WalletBatch* transaction)
{
    if (!transaction) {
        if (!RunWithinTxn(GetDatabase(), "deactivate descriptor", [&](WalletBatch& batch) {
                DeactivateScriptPubKeyMan(id, type, internal, &batch);
                return true;
            })) throw std::runtime_error("Cannot commit descriptor deactivation");
        return;
    }
    auto spk_man = GetScriptPubKeyMan(type, internal);
    if (spk_man != nullptr && spk_man->GetID() == id) {
        if (!transaction->EraseActiveScriptPubKeyMan(static_cast<uint8_t>(type), internal)) {
            throw std::runtime_error("Cannot persist descriptor deactivation");
        }
        transaction->RegisterTxnListener({.on_commit = [this, type, internal]() {
            auto& managers = internal ? m_internal_spk_managers : m_external_spk_managers;
            managers.erase(type);
            NotifyCanGetAddressesChanged();
        }, .on_abort = {}});
    }
}

DescriptorScriptPubKeyMan* CWallet::GetDescriptorScriptPubKeyMan(const WalletDescriptor& desc) const
{
    auto spk_man_pair = m_spk_managers.find(desc.id);

    if (spk_man_pair != m_spk_managers.end()) {
        // Try to downcast to DescriptorScriptPubKeyMan then check if the descriptors match
        DescriptorScriptPubKeyMan* spk_manager = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair->second.get());
        if (spk_manager != nullptr && spk_manager->HasWalletDescriptor(desc)) {
            return spk_manager;
        }
    }

    return nullptr;
}

std::optional<bool> CWallet::IsInternalScriptPubKeyMan(ScriptPubKeyMan* spk_man) const
{
    // only active ScriptPubKeyMan can be internal
    if (!GetActiveScriptPubKeyMans().count(spk_man)) {
        return std::nullopt;
    }

    const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
    if (!desc_spk_man) {
        throw std::runtime_error(std::string(__func__) + ": unexpected ScriptPubKeyMan type.");
    }

    LOCK(desc_spk_man->cs_desc_man);
    const auto& type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
    assert(type.has_value());

    return GetScriptPubKeyMan(*type, /* internal= */ true) == desc_spk_man;
}

util::Result<std::reference_wrapper<DescriptorScriptPubKeyMan>> CWallet::AddWalletDescriptor(WalletDescriptor& desc, const FlatSigningProvider& signing_provider, const std::string& label, bool internal, WalletBatch* transaction)
{
    AssertLockHeld(cs_wallet);
    if (!transaction) {
        std::optional<util::Result<std::reference_wrapper<DescriptorScriptPubKeyMan>>> result;
        if (!RunWithinTxn(GetDatabase(), "import descriptor", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                result.emplace(AddWalletDescriptor(desc, signing_provider, label, internal, &batch));
                return result->has_value();
            })) {
            if (result && !result->has_value()) return util::Error{util::ErrorString(*result)};
            return util::Error{_("Could not commit descriptor import")};
        }
        return std::move(*result);
    }
    WalletBatch& batch = *transaction;
    assert(batch.HasActiveTxn());
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || !desc.HasValidRange()) {
        return util::Error{_("Invalid descriptor wallet or range")};
    }
    if (!signing_provider.keys.empty() && IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        return util::Error{_("Private keys are disabled for this wallet")};
    }
    if (!signing_provider.keys.empty() && IsLocked()) {
        return util::Error{_("Unlock the wallet before importing private keys")};
    }
    auto* spk_man = GetDescriptorScriptPubKeyMan(desc);
    if (spk_man) {
        if (auto result = spk_man->UpdateWalletDescriptor(desc, &batch); !result) return util::Error{util::ErrorString(result)};
    } else {
        std::unique_ptr<DescriptorScriptPubKeyMan> created;
        if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
            created = std::make_unique<ExternalSignerScriptPubKeyMan>(*this, desc, m_keypool_size);
        } else {
            created = std::make_unique<DescriptorScriptPubKeyMan>(*this, desc, m_keypool_size);
        }
        spk_man = created.get();
        const auto id = spk_man->GetID();
        AddScriptPubKeyManWithDb(batch, id, std::move(created));
        batch.RegisterTxnListener({.on_commit = {}, .on_abort = [this, id]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) { RemoveScriptPubKeyMan(id); }});
    }
    {
        LOCK(spk_man->cs_desc_man);
        spk_man->RegisterMutationRollback(batch);
        for (const auto& [key_id, key] : signing_provider.keys) {
            if (!spk_man->AddDescriptorKeyWithDB(batch, key, key.GetPubKey())) return util::Error{_("Could not store descriptor key")};
        }
    }
    if (!spk_man->IsCacheVerified() && !ValidatePQHDCaches()) return util::Error{_("Descriptor cache does not match seed")};
    if (!spk_man->TopUpWithDB(batch, /*size=*/0, /*expand_range=*/false)) return util::Error{_("Cannot expand descriptor over the requested range; required seeds or cached public keys are unavailable")};
    if (!desc.descriptor->IsRange() && !internal) {
        for (const auto& script : spk_man->GetScriptPubKeys()) {
            CTxDestination dest;
            if (ExtractDestination(script, dest) && !SetAddressBookWithDB(batch, dest, label, AddressPurpose::RECEIVE)) {
                return util::Error{_("Could not store descriptor label")};
            }
        }
    }
    batch.RegisterTxnListener({.on_commit = [this] { MarkDirty(); }, .on_abort = {}});
    return std::reference_wrapper(*spk_man);
}

bool CWallet::MigrateToSQLite(bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    WalletLogPrintf("Migrating wallet storage database from BerkeleyDB to SQLite.\n");

    if (m_database->Format() == "sqlite") {
        error = _("Error: This wallet already uses SQLite");
        return false;
    }

    // Get all of the records for DB type migration
    std::unique_ptr<DatabaseBatch> batch = m_database->MakeBatch();
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    std::vector<std::pair<SerializeData, SerializeData>> records;
    if (!cursor) {
        error = _("Error: Unable to begin reading all records in the database");
        return false;
    }
    DatabaseCursor::Status status = DatabaseCursor::Status::FAIL;
    while (true) {
        DataStream ss_key{};
        DataStream ss_value{};
        status = cursor->Next(ss_key, ss_value);
        if (status != DatabaseCursor::Status::MORE) {
            break;
        }
        SerializeData key(ss_key.begin(), ss_key.end());
        SerializeData value(ss_value.begin(), ss_value.end());
        records.emplace_back(key, value);
    }
    cursor.reset();
    batch.reset();
    if (status != DatabaseCursor::Status::DONE) {
        error = _("Error: Unable to read all records in the database");
        return false;
    }

    // Close this database and delete the file
    fs::path db_path = fs::PathFromString(m_database->Filename());
    m_database->Close();
    fs::remove(db_path);

    // Generate the path for the location of the migrated wallet
    // Wallets that are plain files rather than wallet directories will be migrated to be wallet directories.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(m_name));

    // Make new DB
    DatabaseOptions opts;
    opts.require_create = true;
    opts.require_format = DatabaseFormat::SQLITE;
    DatabaseStatus db_status;
    std::unique_ptr<WalletDatabase> new_db = MakeDatabase(wallet_path, opts, db_status, error);
    assert(new_db); // This is to prevent doing anything further with this wallet. The original file was deleted, but a backup exists.
    m_database.reset();
    m_database = std::move(new_db);

    // Write existing records into the new DB
    batch = m_database->MakeBatch();
    bool began = batch->TxnBegin();
    assert(began); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    for (const auto& [key, value] : records) {
        if (!batch->Write(std::span{key}, std::span{value})) {
            batch->TxnAbort();
            m_database->Close();
            fs::remove(m_database->Filename());
            assert(false); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
        }
    }
    bool committed = batch->TxnCommit();
    assert(committed); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    return true;
}

std::optional<MigrationData> CWallet::GetDescriptorsForLegacy(bilingual_str& error) const
{
    AssertLockHeld(cs_wallet);

    LegacyDataSPKM* legacy_spkm = GetLegacyDataSPKM();
    if (!Assume(legacy_spkm)) {
        // This shouldn't happen
        error = Untranslated(STR_INTERNAL_BUG("Error: Legacy wallet data missing"));
        return std::nullopt;
    }

    std::optional<MigrationData> res = legacy_spkm->MigrateToDescriptor();
    if (res == std::nullopt) {
        error = _("Error: Unable to produce descriptors for this legacy wallet. Make sure to provide the wallet's passphrase if it is encrypted.");
        return std::nullopt;
    }
    return res;
}

util::Result<void> CWallet::ApplyMigrationData(WalletBatch& local_wallet_batch, MigrationData& data)
{
    AssertLockHeld(cs_wallet);

    LegacyDataSPKM* legacy_spkm = GetLegacyDataSPKM();
    if (!Assume(legacy_spkm)) {
        // This shouldn't happen
        return util::Error{Untranslated(STR_INTERNAL_BUG("Error: Legacy wallet data missing"))};
    }

    // Note: when the legacy wallet has no spendable scripts, it must be empty at the end of the process.
    bool has_spendable_material = !data.desc_spkms.empty();

    // Get all invalid or non-watched scripts that will not be migrated
    std::set<CTxDestination> not_migrated_dests;
    for (const auto& script : legacy_spkm->GetNotMineScriptPubKeys()) {
        CTxDestination dest;
        if (ExtractDestination(script, dest)) not_migrated_dests.emplace(dest);
    }

    // When the legacy wallet has no spendable scripts, the main wallet will be empty, leaving its script cache empty as well.
    // The watch-only and/or solvable wallet(s) will contain the scripts in their respective caches.
    if (!data.desc_spkms.empty()) Assume(!m_cached_spks.empty());
    if (!data.watch_descs.empty()) Assume(!data.watchonly_wallet->m_cached_spks.empty());
    if (!data.solvable_descs.empty()) Assume(!data.solvable_wallet->m_cached_spks.empty());

    for (auto& desc_spkm : data.desc_spkms) {
        if (m_spk_managers.count(desc_spkm->GetID()) > 0) {
            return util::Error{_("Error: Duplicate descriptors created during migration. Your wallet may be corrupted.")};
        }
        uint256 id = desc_spkm->GetID();
        AddScriptPubKeyManWithDb(local_wallet_batch, id, std::move(desc_spkm));
    }

    // Remove the LegacyScriptPubKeyMan from disk
    if (!legacy_spkm->DeleteRecordsWithDB(local_wallet_batch)) {
        return util::Error{_("Error: cannot remove legacy wallet records")};
    }

    // Remove the LegacyScriptPubKeyMan from memory
    m_spk_managers.erase(legacy_spkm->GetID());
    m_external_spk_managers.clear();
    m_internal_spk_managers.clear();

    // Setup new descriptors (only if we are migrating any key material)
    SetWalletFlagWithDB(local_wallet_batch, WALLET_FLAG_DESCRIPTORS);
    if (has_spendable_material && !IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        // Setup with a new PQHD seed for future address generation.
        SetupOwnDescriptorScriptPubKeyMans(local_wallet_batch);
    }

    // Get best block locator so that we can copy it to the watchonly and solvables
    CBlockLocator best_block_locator;
    // Key-only recovery can legitimately omit the locator. Empty locators let
    // chain attachment rescan; malformed records and backend failures are errors.
    if (!local_wallet_batch.ReadBestBlockForMigration(best_block_locator)) {
        return util::Error{_("Error: Unable to read wallet's best block locator record")};
    }

    // Update m_txos to match the descriptors remaining in this wallet
    m_txos.clear();
    RefreshAllTXOs();

    // Check if the transactions in the wallet are still ours. Either they belong here, or they belong in the watchonly wallet.
    // We need to go through these in the tx insertion order so that lookups to spends works.
    std::vector<Txid> txids_to_delete;
    std::unique_ptr<WalletBatch> watchonly_batch;
    if (data.watchonly_wallet) {
        watchonly_batch = std::make_unique<WalletBatch>(data.watchonly_wallet->GetDatabase());
        if (!watchonly_batch->TxnBegin()) return util::Error{strprintf(_("Error: database transaction cannot be executed for wallet %s"), data.watchonly_wallet->GetName())};
        // Copy the next tx order pos to the watchonly wallet
        LOCK(data.watchonly_wallet->cs_wallet);
        data.watchonly_wallet->nOrderPosNext = nOrderPosNext;
        watchonly_batch->WriteOrderPosNext(data.watchonly_wallet->nOrderPosNext);
        // Preserve the scan position; an empty locator requires rescanning on load.
        if (!watchonly_batch->WriteBestBlock(best_block_locator)) {
            return util::Error{_("Error: Unable to write watchonly wallet best block locator record")};
        }
    }
    std::unique_ptr<WalletBatch> solvables_batch;
    if (data.solvable_wallet) {
        solvables_batch = std::make_unique<WalletBatch>(data.solvable_wallet->GetDatabase());
        if (!solvables_batch->TxnBegin()) return util::Error{strprintf(_("Error: database transaction cannot be executed for wallet %s"), data.solvable_wallet->GetName())};
        // Preserve the scan position; an empty locator requires rescanning on load.
        if (!solvables_batch->WriteBestBlock(best_block_locator)) {
            return util::Error{_("Error: Unable to write solvable wallet best block locator record")};
        }
    }
    for (const auto& [_pos, wtx] : wtxOrdered) {
        // Check it is the watchonly wallet's
        // solvable_wallet doesn't need to be checked because transactions for those scripts weren't being watched for
        bool is_mine = IsMine(*wtx->tx) || IsFromMe(*wtx->tx);
        if (data.watchonly_wallet) {
            LOCK(data.watchonly_wallet->cs_wallet);
            if (data.watchonly_wallet->IsMine(*wtx->tx) || data.watchonly_wallet->IsFromMe(*wtx->tx)) {
                // Add to watchonly wallet
                const Txid& hash = wtx->GetHash();
                const CWalletTx& to_copy_wtx = *wtx;
                if (!data.watchonly_wallet->LoadToWallet(hash, [&](CWalletTx& ins_wtx, bool new_tx) EXCLUSIVE_LOCKS_REQUIRED(data.watchonly_wallet->cs_wallet) {
                    if (!new_tx) return false;
                    ins_wtx.SetTx(to_copy_wtx.tx);
                    ins_wtx.CopyFrom(to_copy_wtx);
                    return true;
                })) {
                    return util::Error{strprintf(_("Error: Could not add watchonly tx %s to watchonly wallet"), wtx->GetHash().GetHex())};
                }
                watchonly_batch->WriteTx(data.watchonly_wallet->mapWallet.at(hash));
                // Mark as to remove from the migrated wallet only if it does not also belong to it
                if (!is_mine) {
                    txids_to_delete.push_back(hash);
                }
                continue;
            }
        }
        if (!is_mine) {
            // Both not ours and not in the watchonly wallet
            return util::Error{strprintf(_("Error: Transaction %s in wallet cannot be identified to belong to migrated wallets"), wtx->GetHash().GetHex())};
        }
    }

    // Do the removes
    if (txids_to_delete.size() > 0) {
        if (auto res = RemoveTxs(local_wallet_batch, txids_to_delete); !res) {
            return util::Error{_("Error: Could not delete watchonly transactions. ") + util::ErrorString(res)};
        }
    }

    // Pair external wallets with their corresponding db handler
    std::vector<std::pair<std::shared_ptr<CWallet>, std::unique_ptr<WalletBatch>>> wallets_vec;
    if (data.watchonly_wallet) wallets_vec.emplace_back(data.watchonly_wallet, std::move(watchonly_batch));
    if (data.solvable_wallet) wallets_vec.emplace_back(data.solvable_wallet, std::move(solvables_batch));

    // Write address book entry to disk
    auto func_store_addr = [](WalletBatch& batch, const CTxDestination& dest, const CAddressBookData& entry) {
        auto address{EncodeDestination(dest)};
        if (entry.purpose) batch.WritePurpose(address, PurposeToString(*entry.purpose));
        if (entry.label) batch.WriteName(address, *entry.label);
        for (const auto& [id, request] : entry.receive_requests) {
            batch.WriteAddressReceiveRequest(dest, id, request);
        }
        if (entry.previously_spent) batch.WriteAddressPreviouslySpent(dest, true);
    };

    // Check the address book data in the same way we did for transactions
    std::vector<CTxDestination> dests_to_delete;
    for (const auto& [dest, record] : m_address_book) {
        // Ensure "receive" entries that are no longer part of the original wallet are transferred to another wallet
        // Entries for everything else ("send") will be cloned to all wallets.
        bool require_transfer = record.purpose == AddressPurpose::RECEIVE && !IsMine(dest);
        bool copied = false;
        for (auto& [wallet, batch] : wallets_vec) {
            LOCK(wallet->cs_wallet);
            if (require_transfer && !wallet->IsMine(dest)) continue;

            // Copy the entire address book entry
            wallet->m_address_book[dest] = record;
            func_store_addr(*batch, dest, record);

            copied = true;
            // Only delete 'receive' records that are no longer part of the original wallet
            if (require_transfer) {
                dests_to_delete.push_back(dest);
                break;
            }
        }

        // Fail immediately if we ever found an entry that was ours and cannot be transferred
        // to any of the created wallets (watch-only, solvable).
        // Means that no inferred descriptor maps to the stored entry. Which mustn't happen.
        if (require_transfer && !copied) {

            // Skip invalid/non-watched scripts that will not be migrated
            if (not_migrated_dests.count(dest) > 0) {
                dests_to_delete.push_back(dest);
                continue;
            }

            return util::Error{_("Error: Address book data in wallet cannot be identified to belong to migrated wallets")};
        }
    }

    // Persist external wallets address book entries
    for (auto& [wallet, batch] : wallets_vec) {
        if (!batch->TxnCommit()) {
            return util::Error{strprintf(_("Error: Unable to write data to disk for wallet %s"), wallet->GetName())};
        }
    }

    // Remove the things to delete in this wallet
    if (dests_to_delete.size() > 0) {
        for (const auto& dest : dests_to_delete) {
            if (!DelAddressBookWithDB(local_wallet_batch, dest)) {
                return util::Error{_("Error: Unable to remove watchonly address book data")};
            }
        }
    }

    // If there was no key material in the main wallet, there should be no records on it anymore.
    // This wallet will be discarded at the end of the process. Only wallets that contain the
    // migrated records will be presented to the user.
    if (!has_spendable_material) {
        // Both removals are published at commit. Each existing record is visited
        // once above, so every record must have been scheduled for deletion.
        if (m_address_book.size() != dests_to_delete.size()) return util::Error{_("Error: Not all address book records were migrated")};
        if (mapWallet.size() != txids_to_delete.size()) return util::Error{_("Error: Not all transaction records were migrated")};
    }

    return {}; // all good
}

bool CWallet::CanGrindR() const
{
    return !IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
}

bool DoMigration(CWallet& wallet, WalletContext& context, bilingual_str& error, MigrationResult& res) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    // Get all of the descriptors from the legacy wallet
    std::optional<MigrationData> data = wallet.GetDescriptorsForLegacy(error);
    if (data == std::nullopt) return false;

    // Create the watchonly and solvable wallets if necessary
    if (data->watch_descs.size() > 0 || data->solvable_descs.size() > 0) {
        DatabaseOptions options;
        options.require_existing = false;
        options.require_create = true;
        options.require_format = DatabaseFormat::SQLITE;

        WalletContext empty_context;
        empty_context.args = context.args;

        // Make the wallets
        options.create_flags = WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_DESCRIPTORS;
        if (wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
            options.create_flags |= WALLET_FLAG_AVOID_REUSE;
        }
        if (wallet.IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
            options.create_flags |= WALLET_FLAG_KEY_ORIGIN_METADATA;
        }
        if (data->watch_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the watched scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = (wallet.GetName().empty() ? "default_wallet" : wallet.GetName()) + "_watchonly";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->watchonly_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->watchonly_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.watchonly_wallet = data->watchonly_wallet;
            LOCK(data->watchonly_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->watch_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::vector<std::unique_ptr<Descriptor>> descs = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(descs.size() == 1); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor or a multipath descriptors
                assert(!descs.at(0)->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(descs.at(0)), creation_time, 0, 0, 0);
                if (auto spkm_res = data->watchonly_wallet->AddWalletDescriptor(w_desc, keys, "", false); !spkm_res) {
                    throw std::runtime_error(util::ErrorString(spkm_res).original);
                }
            }
        }
        if (data->solvable_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the unwatched solvable scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = (wallet.GetName().empty() ? "default_wallet" : wallet.GetName()) + "_solvables";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->solvable_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->solvable_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.solvables_wallet = data->solvable_wallet;
            LOCK(data->solvable_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->solvable_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::vector<std::unique_ptr<Descriptor>> descs = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(descs.size() == 1); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor or a multipath descriptors
                assert(!descs.at(0)->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(descs.at(0)), creation_time, 0, 0, 0);
                if (auto spkm_res = data->solvable_wallet->AddWalletDescriptor(w_desc, keys, "", false); !spkm_res) {
                    throw std::runtime_error(util::ErrorString(spkm_res).original);
                }
            }
        }
    }

    // Add the descriptors to wallet, remove LegacyScriptPubKeyMan, and cleanup txs and address book data
    return RunWithinTxn(wallet.GetDatabase(), /*process_desc=*/"apply migration process", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet){
        if (auto res_migration = wallet.ApplyMigrationData(batch, *data); !res_migration) {
            error = util::ErrorString(res_migration);
            return false;
        }
        wallet.WalletLogPrintf("Wallet migration complete.\n");
        return true;
    });
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(const std::string& wallet_name, const SecureString& passphrase, WalletContext& context)
{
    std::vector<bilingual_str> warnings;
    bilingual_str error;

    // The only kind of wallets that could be loaded are descriptor ones, which don't need to be migrated.
    if (auto wallet = GetWallet(context, wallet_name)) {
        assert(wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));
        return util::Error{_("Error: This wallet is already a descriptor wallet")};
    } else {
        // Check if the wallet is BDB
        const auto& wallet_path = GetWalletPath(wallet_name);
        if (!wallet_path) {
            return util::Error{util::ErrorString(wallet_path)};
        }
        if (!fs::exists(*wallet_path)) {
            return util::Error{_("Error: Wallet does not exist")};
        }
        if (!IsBDBFile(BDBDataFile(*wallet_path))) {
            return util::Error{_("Error: This wallet is already a descriptor wallet")};
        }
    }

    // Load the wallet but only in the context of this function.
    // No signals should be connected nor should anything else be aware of this wallet
    WalletContext empty_context;
    empty_context.args = context.args;
    DatabaseOptions options;
    options.require_existing = true;
    options.require_format = DatabaseFormat::BERKELEY_RO;
    DatabaseStatus status;
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
    if (!database) {
        return util::Error{Untranslated("Wallet file verification failed.") + Untranslated(" ") + error};
    }

    // Make the local wallet
    std::shared_ptr<CWallet> local_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
    if (!local_wallet) {
        return util::Error{Untranslated("Wallet loading failed.") + Untranslated(" ") + error};
    }

    return MigrateLegacyToDescriptor(std::move(local_wallet), passphrase, context);
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(std::shared_ptr<CWallet> local_wallet, const SecureString& passphrase, WalletContext& context)
{
    MigrationResult res;
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;

    const std::string wallet_name = local_wallet->GetName();

    // Before anything else, check if there is something to migrate.
    if (local_wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return util::Error{_("Error: This wallet is already a descriptor wallet")};
    }

    // Make a backup of the DB in the wallet's directory with a unique filename
    // using the wallet name and current timestamp. The backup filename is based
    // on the name of the parent directory containing the wallet data in most
    // cases, but in the case where the wallet name is a path to a data file,
    // the name of the data file is used, and in the case where the wallet name
    // is blank, "default_wallet" is used.
    const std::string backup_prefix = wallet_name.empty() ? "default_wallet" : [&] {
        // fs::weakly_canonical resolves relative specifiers and remove trailing slashes.
        const auto legacy_wallet_path = fs::weakly_canonical(GetWalletDir() / fs::PathFromString(wallet_name));
        return fs::PathToString(legacy_wallet_path.filename());
    }();

    fs::path backup_path;
    const int64_t backup_time{GetTime()};
    for (int i = 0; /* no condition */; ++i) {
        const std::string suffix{i == 0 ? "" : strprintf("_%d", i)};
        const fs::path backup_filename{fs::PathFromString(strprintf("%s_%d%s.legacy.bak", backup_prefix, backup_time, suffix))};
        backup_path = fsbridge::AbsPathJoin(GetWalletDir(), backup_filename);
        if (!fs::exists(backup_path)) break;
    }
    if (!local_wallet->BackupWallet(fs::PathToString(backup_path))) {
        return util::Error{_("Error: Unable to make a backup of your wallet")};
    }
    res.backup_path = backup_path;

    bool success = false;

    // Unlock the wallet if needed
    if (local_wallet->IsLocked() && !local_wallet->Unlock(passphrase)) {
        if (passphrase.find('\0') == std::string::npos) {
            return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase was not provided or was incorrect.")};
        } else {
            return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase entered was incorrect. "
                                            "The passphrase contains a null character (ie - a zero byte). "
                                            "If this passphrase was set with a version of this software prior to 25.0, "
                                            "please try again with only the characters up to — but not including — "
                                            "the first null character.")};
        }
    }

    // Indicates whether the current wallet is empty after migration.
    // Notes:
    // When non-empty: the local wallet becomes the main spendable wallet.
    // When empty: The local wallet is excluded from the result, as the
    //             user does not expect an empty spendable wallet after
    //             migrating only watch-only scripts.
    bool empty_local_wallet = false;
    std::set<fs::path> preexisting_wallet_dirs;
    const std::string migration_prefix{wallet_name.empty() ? "default_wallet" : wallet_name};
    for (const auto& name : {wallet_name, migration_prefix + "_watchonly", migration_prefix + "_solvables"}) {
        const auto path{fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(name))};
        if (fs::is_directory(path)) preexisting_wallet_dirs.insert(fs::weakly_canonical(path));
    }

    {
        LOCK(local_wallet->cs_wallet);
        // First change to using SQLite
        if (!local_wallet->MigrateToSQLite(error)) return util::Error{error};

        // Do the migration of keys and scripts for non-empty wallets, and cleanup if it fails
        if (HasLegacyRecords(*local_wallet)) {
            success = DoMigration(*local_wallet, context, error, res);
            // No scripts mean empty wallet after migration
            empty_local_wallet = local_wallet->GetAllScriptPubKeyMans().empty();
        } else {
            // Make sure that descriptors flag is actually set
            local_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            success = true;
        }
    }

    // In case of loading failure, we need to remember the wallet dirs to remove.
    // A `set` is used as it may be populated with the same wallet directory paths multiple times,
    // both before and after loading. This ensures the set is complete even if one of the wallets
    // fails to load.
    std::set<fs::path> wallet_dirs;
    std::set<fs::path> wallet_files;
    std::vector<std::string> auxiliary_wallet_names;
    if (success) {
        for (const auto& wallet : {res.watchonly_wallet, res.solvables_wallet}) {
            if (wallet) auxiliary_wallet_names.push_back(wallet->GetName());
        }
        Assume(!res.wallet); // We will set it here.
        // Check if the local wallet is empty after migration
        if (empty_local_wallet) {
            // This wallet has no records. We can safely remove it.
            std::vector<fs::path> paths_to_remove = local_wallet->GetDatabase().Files();
            local_wallet.reset();
            for (const auto& path_to_remove : paths_to_remove) fs::remove(path_to_remove);
        }

        // Migration successful, load all the migrated wallets.
        for (std::shared_ptr<CWallet>* wallet_ptr : {&local_wallet, &res.watchonly_wallet, &res.solvables_wallet}) {
            if (success && *wallet_ptr) {
                std::shared_ptr<CWallet>& wallet = *wallet_ptr;
                // Save db path and load wallet
                wallet_dirs.insert(fs::PathFromString(wallet->GetDatabase().Filename()).parent_path());
                for (const auto& path : wallet->GetDatabase().Files()) {
                    wallet_files.insert(path);
                }
                assert(wallet.use_count() == 1);
                std::string wallet_name = wallet->GetName();
                wallet.reset();
                wallet = LoadWallet(context, wallet_name, /*load_on_start=*/std::nullopt, options, status, error, warnings);
                success = (wallet != nullptr);

                // When no wallet is set, set the main wallet.
                if (success && !res.wallet) {
                    res.wallet_name = wallet->GetName();
                    res.wallet = std::move(wallet);
                }
            }
        }
    }
    if (!success) {
        // Make list of wallets to cleanup
        std::vector<std::shared_ptr<CWallet>> created_wallets;
        // The first successfully loaded wallet may already have moved into res.
        if (res.wallet) created_wallets.push_back(std::move(res.wallet));
        if (local_wallet) created_wallets.push_back(std::move(local_wallet));
        if (res.watchonly_wallet) created_wallets.push_back(std::move(res.watchonly_wallet));
        if (res.solvables_wallet) created_wallets.push_back(std::move(res.solvables_wallet));

        // Get the files/dirs to remove after unloading
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            wallet_dirs.emplace(fs::PathFromString(w->GetDatabase().Filename()).parent_path());
            for (const auto& path : w->GetDatabase().Files()) {
                wallet_files.insert(path);
            }
        }

        // Unload the wallets
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            if (w->HaveChain()) {
                // Unloading for wallets that were loaded for normal use
                // Migration has not changed startup settings yet. Preserve any
                // preexisting entry, including when a later wallet fails to load.
                if (!RemoveWallet(context, w, /*load_on_start=*/std::nullopt)) {
                    error += _("\nUnable to cleanup failed migration");
                    return util::Error{error};
                }
                WaitForDeleteWallet(std::move(w));
            } else {
                // Unloading for wallets in local context
                assert(w.use_count() == 1);
                w.reset();
            }
        }

        // Delete the wallet files, then remove empty directories
        std::error_code ec;
        for (const fs::path& path : wallet_files) {
            fs::remove(path, ec);
        }
        for (const fs::path& dir : wallet_dirs) {
            if (!preexisting_wallet_dirs.contains(fs::weakly_canonical(dir)) && fs::is_empty(dir, ec)) {
                fs::remove(dir, ec);
            }
        }

        // Restore the backup
        // Convert the backup file to the wallet db file by renaming it and moving it into the wallet's directory.
        bilingual_str restore_error;
        const auto& ptr_wallet = RestoreWallet(context, backup_path, wallet_name, /*load_on_start=*/std::nullopt, status, restore_error, warnings, /*load_after_restore=*/false);
        if (!restore_error.empty()) {
            error += restore_error + _("\nUnable to restore backup of wallet.");
            return util::Error{error};
        }
        // Verify that the legacy wallet is not loaded after restoring from the backup.
        assert(!ptr_wallet);

        return util::Error{error};
    }
    // Only register auxiliary wallets after every migrated wallet has loaded and
    // rescanned. Failed migration then leaves startup settings untouched.
    for (const auto& name : auxiliary_wallet_names) {
        UpdateWalletSetting(*context.chain, name, /*load_on_startup=*/true, warnings);
    }
    res.warnings = std::move(warnings);
    return res;
}

void CWallet::CacheNewScriptPubKeys(const std::set<CScript>& spks, ScriptPubKeyMan* spkm)
{
    for (const auto& script : spks) {
        m_cached_spks[script].push_back(spkm);
    }
}

void CWallet::TopUpCallback(const std::set<CScript>& spks, ScriptPubKeyMan* spkm)
{
    // Update scriptPubKey cache
    CacheNewScriptPubKeys(spks, spkm);
}

std::optional<CKey> CWallet::GetKey(const CKeyID& keyid) const
{
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    for (const auto& spkm : GetAllScriptPubKeyMans()) {
        const DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        assert(desc_spkm);
        if (std::optional<CKey> key = desc_spkm->GetKey(keyid)) {
            return key;
        }
    }
    return std::nullopt;
}

void CWallet::RequireWalletRecovery()
{
    if (!m_recovery_required.exchange(true)) {
        WalletLogPrintf("Wallet update failed; preserving scan checkpoint and disabling address issuance until reload and recovery\n");
    }
}

void CWallet::WriteBestBlock() const
{
    AssertLockHeld(cs_wallet);

    // The observed tip can be ahead of an unsuccessful wallet update. Preserve
    // the last durable checkpoint so reload replays the missing history. This
    // must also apply to backup/unload and to failed or interrupted attachment.
    if (IsWalletRecoveryRequired() || m_attaching_chain || IsScanning()) return;

    if (!m_last_block_processed.IsNull()) {
        CBlockLocator loc;
        chain().findBlock(m_last_block_processed, FoundBlock().locator(loc));

        if (!loc.IsNull()) {
            WalletBatch batch(GetDatabase());
            batch.WriteBestBlock(loc);
        }
    }
}

void CWallet::RefreshTXOsFromTx(const CWalletTx& wtx)
{
    AssertLockHeld(cs_wallet);
    for (uint32_t i = 0; i < wtx.tx->vout.size(); ++i) {
        const CTxOut& txout = wtx.tx->vout.at(i);
        if (!IsMine(txout)) continue;
        COutPoint outpoint(wtx.GetHash(), i);
        if (m_txos.contains(outpoint)) {
        } else {
            m_txos.emplace(outpoint, WalletTXO{wtx, txout});
        }
    }
}

void CWallet::RefreshAllTXOs()
{
    AssertLockHeld(cs_wallet);
    for (const auto& [_, wtx] : mapWallet) {
        RefreshTXOsFromTx(wtx);
    }
}

std::optional<WalletTXO> CWallet::GetTXO(const COutPoint& outpoint) const
{
    AssertLockHeld(cs_wallet);
    const auto& it = m_txos.find(outpoint);
    if (it == m_txos.end()) {
        return std::nullopt;
    }
    return it->second;
}
} // namespace wallet
