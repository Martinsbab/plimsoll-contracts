//! Reporter registry: decides which addresses may post reserve reports and
//! supply snapshots to the coverage ledger, and in which role.
#![no_std]

use plimsoll_types::{
    PendingReporter, PendingUpgrade, RegistryRole, ReporterEntry, ReporterInfo, ReporterMetadata,
    Role, DEFAULT_MAX_REPORTERS_PER_ASSET, INSTANCE_EXTEND_TO, INSTANCE_THRESHOLD,
    PERSISTENT_EXTEND_TO, PERSISTENT_THRESHOLD, UPGRADE_DELAY_LEDGERS,
};
use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    panic_with_error, token::TokenClient, Address, Bytes, BytesN, ContractExecutable, Env, String,
    Symbol, Vec,
};

const MAX_NAME_LEN: u32 = 64;
const MAX_WEBSITE_URI_LEN: u32 = 256;
const MAX_CONTACT_HASH_LEN: u32 = 64;
/// Maximum number of reporters returned in a single `reporters` call.
const MAX_REPORTERS_PAGE_LIMIT: u32 = 100;
/// Holding period (in seconds) within which distinct watcher disputes accrue
/// toward `dispute_quorum` (24 hours).
pub const DISPUTE_HOLDING_PERIOD_SECS: u64 = 86_400;
/// Most category tags a reporter may self-assign at once.
const MAX_TAGS: u32 = 5;
/// Contract version. Increment on every behavioural change.
const VERSION: u32 = 1;

/// Automated reporter scoring (issue #324).
/// Trailing ledger window in which posts count toward posting frequency.
pub const SCORE_FREQUENCY_WINDOW_LEDGERS: u32 = 17_280;
/// Number of accepted posts in the window that earns the full frequency part.
pub const SCORE_FREQUENCY_CAP: u32 = 100;
/// Maximum automated score, in basis points (100%).
pub const SCORE_MAX: u32 = 10_000;
/// Weight of accuracy in the score, in basis points (60%).
pub const SCORE_ACCURACY_WEIGHT_BPS: u32 = 6_000;
/// Weight of posting frequency in the score, in basis points (40%).
pub const SCORE_FREQUENCY_WEIGHT_BPS: u32 = 4_000;

// Contract metadata for `stellar contract info meta`
contractmeta!(key = "description", val = "Plimsoll Reporter Registry");
contractmeta!(
    key = "repository",
    val = "https://github.com/plimsoll-protocol/plimsoll-contracts"
);

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Admin,
    StakeAsset,
    MinStakeStroops,
    Reporter(Address),
    ReporterIndex,
    /// Unix-timestamp at which the reporter's registration expires.
    Expiry(Address),
    ReporterDisplayName(Address),
    Metadata(Address),
    Stake(Address),
    PendingUpgrade,
    /// Explicit access tier assigned to an address via `assign_role`.
    AccessRole(Address),
    MaxReporters,
    DisputeQuorum,
    Dispute(BytesN<32>),
    PendingReporter(Address),
    /// A reporter's self-assigned category tags.
    Tags(Address),
    /// Reverse index: reporters currently holding a given category tag.
    Category(Symbol),
    /// The coverage-ledger contract trusted to report post/retract outcomes
    /// for reputation scoring.
    Ledger,
    /// A reporter's legacy +1/-1 reputation score.
    Score(Address),
    DisplayName(Address),
    /// Every reporter ever registered and not since revoked, in registration
    /// order. Append-only, so stored keys keep their discriminants.
    Reporters,
    /// Automated posting frequency and accuracy statistics (issue #324).
    ReporterStats(Address),
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DisputeStatus {
    Held = 1,
    Rejected = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeRecord {
    pub report_id: BytesN<32>,
    pub watchers: Vec<Address>,
    pub opened_at: u64,
    pub status: DisputeStatus,
}

/// Counters behind a reporter's automated score (issue #324).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterStats {
    pub accepted_reports: u32,
    pub rejected_reports: u32,
    pub recent_reports: u32,
    pub window_started_ledger: u32,
    pub last_report_ledger: u32,
    pub score: u32,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RegistryError {
    ReporterNotFound = 1,
    InvalidName = 2,
    UpgradeNotProposed = 3,
    UpgradeDelayNotElapsed = 4,
    InvalidMetadata = 5,
    InvalidStakeAmount = 6,
    InsufficientStake = 7,
    InvalidMaxReporters = 8,
    EmptyBatch = 9,
    InvalidQuorum = 10,
    DuplicateDispute = 11,
    DisputeAlreadyRejected = 12,
    HoldingPeriodElapsed = 13,
    InvalidConfirmWindow = 14,
    PendingRegistrationNotFound = 15,
    RegistrationExpired = 16,
    TooManyTags = 17,
    UntrustedLedger = 18,
    ReporterAlreadyRegistered = 19,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterExpirySet {
    #[topic]
    pub reporter: Address,
    pub expires_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterSet {
    #[topic]
    pub reporter: Address,
    pub role: Role,
    pub name: String,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterRegistrationProposed {
    #[topic]
    pub reporter: Address,
    pub role: Role,
    pub name: String,
    pub expires_at_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterRegistrationConfirmed {
    #[topic]
    pub reporter: Address,
    pub role: Role,
    pub name: String,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterRegistrationExpired {
    #[topic]
    pub reporter: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterMetadataUpdated {
    #[topic]
    pub reporter: Address,
    pub name: Option<Symbol>,
    pub website_uri: Option<String>,
    pub contact_hash: Option<Bytes>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterRevoked {
    #[topic]
    pub reporter: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeRequirementSet {
    #[topic]
    pub stake_asset: Address,
    pub min_stake_stroops: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StakeChanged {
    #[topic]
    pub reporter: Address,
    pub old_stake: i128,
    pub new_stake: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminTransferred {
    #[topic]
    pub new_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaxReportersSet {
    #[topic]
    pub max: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterTagsUpdated {
    #[topic]
    pub reporter: Address,
    pub tags: Vec<Symbol>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerSet {
    #[topic]
    pub ledger: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReputationChanged {
    #[topic]
    pub reporter: Address,
    pub old_score: i32,
    pub new_score: i32,
}

/// Published after every automated score recalculation (issue #324).
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReporterScoreUpdated {
    #[topic]
    pub reporter: Address,
    pub score: u32,
    pub accuracy_bps: u32,
    pub frequency_bps: u32,
    pub accepted_reports: u32,
    pub rejected_reports: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeProposed {
    #[topic]
    pub wasm_hash: BytesN<32>,
    pub executable_at_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeExecuted {
    #[topic]
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpgradeCancelled {
    #[topic]
    pub wasm_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleAssigned {
    #[topic]
    pub assignee: Address,
    pub tier: RegistryRole,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleRevoked {
    #[topic]
    pub assignee: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeQuorumSet {
    pub quorum: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportDisputed {
    #[topic]
    pub report_id: BytesN<32>,
    pub watcher: Address,
    pub dispute_count: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportRejected {
    #[topic]
    pub report_id: BytesN<32>,
    pub dispute_count: u32,
}

#[contract]
pub struct ReporterRegistry;

fn admin(env: &Env) -> Address {
    env.storage()
        .instance()
        .get(&DataKey::Admin)
        .unwrap_or_else(|| panic_with_error!(env, RegistryError::ReporterNotFound))
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_THRESHOLD, INSTANCE_EXTEND_TO);
}

fn pending(env: &Env) -> Option<PendingUpgrade> {
    env.storage().instance().get(&DataKey::PendingUpgrade)
}

/// Addresses the registry has entries for, in registration order.
fn reporters(env: &Env) -> Vec<Address> {
    let key = DataKey::Reporters;
    let index = env.storage().persistent().get::<_, Vec<Address>>(&key);
    if index.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    index.unwrap_or_else(|| Vec::new(env))
}

/// Store the index, or remove it when empty so an empty registry leaves
/// nothing behind.
fn write_reporters(env: &Env, index: &Vec<Address>) {
    let key = DataKey::Reporters;
    if index.is_empty() {
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, index);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
}

fn index_add(env: &Env, reporter: &Address) {
    let mut index = reporters(env);
    if !index.contains(reporter) {
        index.push_back(reporter.clone());
        write_reporters(env, &index);
    }
}

fn index_remove(env: &Env, reporter: &Address) {
    let mut index = reporters(env);
    if let Some(position) = index.first_index_of(reporter) {
        index.remove(position);
        write_reporters(env, &index);
    }
}

fn meets_minimum_stake(env: &Env, reporter: &Address) -> bool {
    let minimum = env
        .storage()
        .instance()
        .get::<_, i128>(&DataKey::MinStakeStroops)
        .unwrap_or(0);
    if minimum == 0 {
        return true;
    }
    let asset = match env
        .storage()
        .instance()
        .get::<_, Address>(&DataKey::StakeAsset)
    {
        Some(asset) => asset,
        None => return false,
    };
    TokenClient::new(env, &asset).balance(reporter) >= minimum
}

fn configured_max_reporters(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get::<_, u32>(&DataKey::MaxReporters)
        .unwrap_or(DEFAULT_MAX_REPORTERS_PER_ASSET)
}

fn require_registered(env: &Env, reporter: &Address) {
    if !env
        .storage()
        .persistent()
        .has(&DataKey::Reporter(reporter.clone()))
    {
        panic_with_error!(env, RegistryError::ReporterNotFound);
    }
}

fn read_stake(env: &Env, reporter: &Address) -> i128 {
    let key = DataKey::Stake(reporter.clone());
    let stake = env.storage().persistent().get::<_, i128>(&key);
    if stake.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    stake.unwrap_or(0)
}

fn write_stake(env: &Env, reporter: &Address, old_stake: i128, new_stake: i128) {
    let key = DataKey::Stake(reporter.clone());
    if new_stake == 0 {
        env.storage().persistent().remove(&key);
    } else {
        env.storage().persistent().set(&key, &new_stake);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    bump_instance(env);
    StakeChanged {
        reporter: reporter.clone(),
        old_stake,
        new_stake,
    }
    .publish(env);
}

fn read_score(env: &Env, reporter: &Address) -> i32 {
    let key = DataKey::Score(reporter.clone());
    let score = env.storage().persistent().get::<_, i32>(&key);
    if score.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    score.unwrap_or(0)
}

/// Load a reporter's automated scoring counters, extending their TTL.
fn read_stats(env: &Env, reporter: &Address) -> Option<ReporterStats> {
    let key = DataKey::ReporterStats(reporter.clone());
    let stats = env.storage().persistent().get::<_, ReporterStats>(&key);
    if stats.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    stats
}

fn write_stats(env: &Env, reporter: &Address, stats: &ReporterStats) {
    let key = DataKey::ReporterStats(reporter.clone());
    env.storage().persistent().set(&key, stats);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
}

/// Compute the automated score (issue #324).
fn compute_score(accepted: u32, rejected: u32, recent: u32) -> (u32, u32, u32) {
    let total = accepted.saturating_add(rejected);
    let accuracy_bps = if total == 0 {
        SCORE_MAX
    } else {
        ((accepted as u64 * SCORE_MAX as u64) / total as u64) as u32
    };
    let capped_recent = recent.min(SCORE_FREQUENCY_CAP) as u64;
    let frequency_bps =
        ((capped_recent * SCORE_MAX as u64) / SCORE_FREQUENCY_CAP as u64) as u32;
    let weighted = accuracy_bps as u64 * SCORE_ACCURACY_WEIGHT_BPS as u64
        + frequency_bps as u64 * SCORE_FREQUENCY_WEIGHT_BPS as u64;
    let score = (weighted / SCORE_MAX as u64) as u32;
    (score, accuracy_bps, frequency_bps)
}

fn read_tags(env: &Env, reporter: &Address) -> Vec<Symbol> {
    let key = DataKey::Tags(reporter.clone());
    let tags = env.storage().persistent().get::<_, Vec<Symbol>>(&key);
    if tags.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    tags.unwrap_or_else(|| Vec::new(env))
}

fn write_tags(env: &Env, reporter: &Address, tags: &Vec<Symbol>) {
    let key = DataKey::Tags(reporter.clone());
    if tags.is_empty() {
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, tags);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
}

fn read_category(env: &Env, tag: &Symbol) -> Vec<Address> {
    let key = DataKey::Category(tag.clone());
    let list = env.storage().persistent().get::<_, Vec<Address>>(&key);
    if list.is_some() {
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    }
    list.unwrap_or_else(|| Vec::new(env))
}

fn write_category(env: &Env, tag: &Symbol, list: &Vec<Address>) {
    let key = DataKey::Category(tag.clone());
    if list.is_empty() {
        env.storage().persistent().remove(&key);
        return;
    }
    env.storage().persistent().set(&key, list);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
}

fn add_to_category(env: &Env, tag: &Symbol, reporter: &Address) {
    let mut list = read_category(env, tag);
    if !list.contains(reporter) {
        list.push_back(reporter.clone());
        write_category(env, tag, &list);
    }
}

fn remove_from_category(env: &Env, tag: &Symbol, reporter: &Address) {
    let mut list = read_category(env, tag);
    if let Some(position) = list.first_index_of(reporter) {
        list.remove(position);
        write_category(env, tag, &list);
    }
}

fn require_valid_name(env: &Env, name: &String) {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        panic_with_error!(env, RegistryError::InvalidName);
    }
}

fn require_valid_metadata(
    env: &Env,
    website_uri: &Option<String>,
    contact_hash: &Option<Bytes>,
) {
    if let Some(uri) = website_uri.as_ref() {
        if uri.is_empty() || uri.len() > MAX_WEBSITE_URI_LEN {
            panic_with_error!(env, RegistryError::InvalidMetadata);
        }
    }
    if let Some(hash) = contact_hash.as_ref() {
        if hash.is_empty() || hash.len() > MAX_CONTACT_HASH_LEN {
            panic_with_error!(env, RegistryError::InvalidMetadata);
        }
    }
}

/// Add a reporter, or change an existing reporter's role and name. Used by
/// both the single and the batch entry point, so the two can never drift.
fn write_reporter(env: &Env, reporter: &Address, role: Role, name: &String) {
    let key = DataKey::Reporter(reporter.clone());
    let added_at = env
        .storage()
        .persistent()
        .get::<_, ReporterInfo>(&key)
        .map(|existing| existing.added_at)
        .unwrap_or_else(|| env.ledger().timestamp());
    let info = ReporterInfo {
        role,
        name: name.clone(),
        added_at,
    };
    env.storage().persistent().set(&key, &info);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    index_add(env, reporter);
    ReporterSet {
        reporter: reporter.clone(),
        role,
        name: name.clone(),
    }
    .publish(env);
}

/// Activate a pending registration: move it to `Reporter`, add it to the
/// index and publish the confirmation event.
fn activate_pending(env: &Env, reporter: Address, pending_entry: PendingReporter) {
    let key = DataKey::Reporter(reporter.clone());
    let added_at = env
        .storage()
        .persistent()
        .get::<_, ReporterInfo>(&key)
        .map(|existing| existing.added_at)
        .unwrap_or_else(|| env.ledger().timestamp());
    let info = ReporterInfo {
        role: pending_entry.role,
        name: pending_entry.name.clone(),
        added_at,
    };
    env.storage().persistent().set(&key, &info);
    env.storage()
        .persistent()
        .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
    index_add(env, &reporter);
    ReporterRegistrationConfirmed {
        reporter,
        role: pending_entry.role,
        name: pending_entry.name,
    }
    .publish(env);
}

#[contractimpl]
impl ReporterRegistry {
    /// Initialises the registry with `admin` as the sole administrator.
    pub fn __constructor(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        bump_instance(&env);
    }

    pub fn admin(env: Env) -> Address {
        admin(&env)
    }

    pub fn set_stake_requirement(env: Env, stake_asset: Address, min_stake_stroops: i128) {
        admin(&env).require_auth();
        if min_stake_stroops < 0 {
            panic_with_error!(&env, RegistryError::InvalidStakeAmount);
        }
        env.storage()
            .instance()
            .set(&DataKey::StakeAsset, &stake_asset);
        env.storage()
            .instance()
            .set(&DataKey::MinStakeStroops, &min_stake_stroops);
        bump_instance(&env);
        StakeRequirementSet {
            stake_asset,
            min_stake_stroops,
        }
        .publish(&env);
    }

    pub fn min_stake_stroops(env: Env) -> i128 {
        env.storage()
            .instance()
            .get(&DataKey::MinStakeStroops)
            .unwrap_or(0)
    }

    pub fn has_minimum_stake(env: Env, reporter: Address) -> bool {
        meets_minimum_stake(&env, &reporter)
    }

    /// Self-registration as a supply poster.
    pub fn register_supply_poster(env: Env, reporter: Address, name: String) {
        reporter.require_auth();
        require_valid_name(&env, &name);
        if env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(reporter.clone()))
        {
            panic_with_error!(&env, RegistryError::ReporterAlreadyRegistered);
        }
        if !meets_minimum_stake(&env, &reporter) {
            panic_with_error!(&env, RegistryError::InsufficientStake);
        }
        write_reporter(&env, &reporter, Role::SupplyPoster, &name);
        bump_instance(&env);
    }

    /// Create a pending reporter registration that must be confirmed before
    /// `expires_at_ledger`.
    pub fn register_reporter(
        env: Env,
        reporter: Address,
        role: Role,
        name: String,
        confirm_window_ledgers: u32,
    ) {
        admin(&env).require_auth();
        require_valid_name(&env, &name);
        if confirm_window_ledgers == 0 {
            panic_with_error!(&env, RegistryError::InvalidConfirmWindow);
        }
        let expires_at_ledger = env
            .ledger()
            .sequence()
            .saturating_add(confirm_window_ledgers);
        let key = DataKey::PendingReporter(reporter.clone());
        let entry = PendingReporter {
            role,
            name: name.clone(),
            expires_at_ledger,
        };
        env.storage().persistent().set(&key, &entry);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterRegistrationProposed {
            reporter,
            role,
            name,
            expires_at_ledger,
        }
        .publish(&env);
    }

    /// Confirm a pending reporter registration. Must be called by the reporter
    /// themselves before `expires_at_ledger`.
    pub fn confirm_registration(env: Env, reporter: Address) {
        reporter.require_auth();
        let pending_key = DataKey::PendingReporter(reporter.clone());
        let entry = env
            .storage()
            .persistent()
            .get::<_, PendingReporter>(&pending_key)
            .unwrap_or_else(|| {
                panic_with_error!(&env, RegistryError::PendingRegistrationNotFound)
            });
        if env.ledger().sequence() > entry.expires_at_ledger {
            panic_with_error!(&env, RegistryError::RegistrationExpired);
        }
        env.storage().persistent().remove(&pending_key);
        activate_pending(&env, reporter, entry);
        bump_instance(&env);
    }

    /// Remove an expired pending registration. Returns true when removed.
    pub fn cleanup_expired_registration(env: Env, reporter: Address) -> bool {
        let key = DataKey::PendingReporter(reporter.clone());
        let Some(entry) = env.storage().persistent().get::<_, PendingReporter>(&key) else {
            return false;
        };
        if env.ledger().sequence() <= entry.expires_at_ledger {
            return false;
        }
        env.storage().persistent().remove(&key);
        bump_instance(&env);
        ReporterRegistrationExpired { reporter }.publish(&env);
        true
    }

    /// Read a pending registration if one exists and has not expired.
    pub fn get_pending_reporter(env: Env, reporter: Address) -> Option<PendingReporter> {
        let key = DataKey::PendingReporter(reporter);
        let entry = env.storage().persistent().get::<_, PendingReporter>(&key)?;
        if env.ledger().sequence() > entry.expires_at_ledger {
            return None;
        }
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        Some(entry)
    }

    /// Add a reporter, or change an existing reporter's role and name.
    pub fn set_reporter(env: Env, reporter: Address, role: Role, name: String) {
        admin(&env).require_auth();
        require_valid_name(&env, &name);
        write_reporter(&env, &reporter, role, &name);
        bump_instance(&env);
    }

    /// Add or change many reporters in one transaction.
    pub fn batch_register(env: Env, reporters: Vec<ReporterEntry>) {
        admin(&env).require_auth();
        if reporters.is_empty() {
            panic_with_error!(&env, RegistryError::EmptyBatch);
        }
        for entry in reporters.iter() {
            require_valid_name(&env, &entry.name);
        }
        for entry in reporters.iter() {
            write_reporter(&env, &entry.reporter, entry.role, &entry.name);
        }
        bump_instance(&env);
    }

    /// Approve several pending registrations at once (issue #312).
    /// All-or-nothing: every address must have a live pending registration.
    pub fn batch_approve_reporters(env: Env, reporters: Vec<Address>) -> u32 {
        admin(&env).require_auth();
        if reporters.is_empty() {
            panic_with_error!(&env, RegistryError::EmptyBatch);
        }

        let sequence = env.ledger().sequence();
        for reporter in reporters.iter() {
            let pending_key = DataKey::PendingReporter(reporter.clone());
            let entry = env
                .storage()
                .persistent()
                .get::<_, PendingReporter>(&pending_key)
                .unwrap_or_else(|| {
                    panic_with_error!(&env, RegistryError::PendingRegistrationNotFound)
                });
            if sequence > entry.expires_at_ledger {
                panic_with_error!(&env, RegistryError::RegistrationExpired);
            }
        }

        let mut approved = 0u32;
        let mut seen: Vec<Address> = Vec::new(&env);
        for reporter in reporters.iter() {
            if seen.contains(&reporter) {
                continue;
            }
            seen.push_back(reporter.clone());
            let pending_key = DataKey::PendingReporter(reporter.clone());
            let entry = env
                .storage()
                .persistent()
                .get::<_, PendingReporter>(&pending_key)
                .unwrap_or_else(|| {
                    panic_with_error!(&env, RegistryError::PendingRegistrationNotFound)
                });
            env.storage().persistent().remove(&pending_key);
            activate_pending(&env, reporter, entry);
            approved = approved.saturating_add(1);
        }
        bump_instance(&env);
        approved
    }

    /// Remove a reporter and all associated entries.
    pub fn revoke(env: Env, reporter: Address) {
        admin(&env).require_auth();
        require_registered(&env, &reporter);
        deregister_one(&env, reporter);
        bump_instance(&env);
    }

    /// Revoke every registered reporter in `addresses`; unknown addresses are
    /// skipped.
    pub fn batch_deregister(env: Env, addresses: Vec<Address>) {
        admin(&env).require_auth();
        for address in addresses.iter() {
            if env
                .storage()
                .persistent()
                .has(&DataKey::Reporter(address.clone()))
            {
                deregister_one(&env, address);
            }
        }
        bump_instance(&env);
    }

    pub fn top_up_stake(env: Env, reporter: Address, amount: i128) -> i128 {
        admin(&env).require_auth();
        require_registered(&env, &reporter);
        if amount <= 0 {
            panic_with_error!(&env, RegistryError::InvalidStakeAmount);
        }
        let old_stake = read_stake(&env, &reporter);
        let new_stake = old_stake
            .checked_add(amount)
            .unwrap_or_else(|| panic_with_error!(&env, RegistryError::InvalidStakeAmount));
        write_stake(&env, &reporter, old_stake, new_stake);
        new_stake
    }

    pub fn reduce_stake(env: Env, reporter: Address, amount: i128) -> i128 {
        admin(&env).require_auth();
        require_registered(&env, &reporter);
        if amount <= 0 {
            panic_with_error!(&env, RegistryError::InvalidStakeAmount);
        }
        let old_stake = read_stake(&env, &reporter);
        if amount > old_stake {
            panic_with_error!(&env, RegistryError::InsufficientStake);
        }
        let new_stake = old_stake - amount;
        write_stake(&env, &reporter, old_stake, new_stake);
        new_stake
    }

    pub fn stake_of(env: Env, reporter: Address) -> i128 {
        read_stake(&env, &reporter)
    }

    pub fn update_reporter_metadata(
        env: Env,
        reporter: Address,
        name: Option<Symbol>,
        website_uri: Option<String>,
        contact_hash: Option<Bytes>,
    ) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        require_valid_metadata(&env, &website_uri, &contact_hash);

        let key = DataKey::Metadata(reporter.clone());
        if name.is_none() && website_uri.is_none() && contact_hash.is_none() {
            env.storage().persistent().remove(&key);
        } else {
            let metadata = ReporterMetadata {
                name: name.clone(),
                website_uri: website_uri.clone(),
                contact_hash: contact_hash.clone(),
            };
            env.storage().persistent().set(&key, &metadata);
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        bump_instance(&env);
        ReporterMetadataUpdated {
            reporter,
            name,
            website_uri,
            contact_hash,
        }
        .publish(&env);
    }

    pub fn get_reporter_metadata(env: Env, reporter: Address) -> Option<ReporterMetadata> {
        let key = DataKey::Metadata(reporter);
        let metadata = env.storage().persistent().get::<_, ReporterMetadata>(&key);
        if metadata.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        metadata
    }

    /// Rotate a reporter's website URI alone, preserving name and contact hash.
    pub fn update_reporter_uri(env: Env, reporter: Address, new_uri: String) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        let uri = Some(new_uri.clone());
        require_valid_metadata(&env, &uri, &None);

        let key = DataKey::Metadata(reporter.clone());
        let existing = env
            .storage()
            .persistent()
            .get::<_, ReporterMetadata>(&key)
            .unwrap_or(ReporterMetadata {
                name: None,
                website_uri: None,
                contact_hash: None,
            });
        let metadata = ReporterMetadata {
            name: existing.name,
            website_uri: Some(new_uri),
            contact_hash: existing.contact_hash,
        };
        env.storage().persistent().set(&key, &metadata);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterMetadataUpdated {
            reporter,
            name: metadata.name,
            website_uri: metadata.website_uri,
            contact_hash: metadata.contact_hash,
        }
        .publish(&env);
    }

    /// Replace a reporter's self-assigned category tags.
    pub fn update_reporter_tags(env: Env, reporter: Address, tags: Vec<Symbol>) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        if tags.len() > MAX_TAGS {
            panic_with_error!(&env, RegistryError::TooManyTags);
        }
        let old_tags = read_tags(&env, &reporter);
        for tag in old_tags.iter() {
            remove_from_category(&env, &tag, &reporter);
        }
        for tag in tags.iter() {
            add_to_category(&env, &tag, &reporter);
        }
        write_tags(&env, &reporter, &tags);
        bump_instance(&env);
        ReporterTagsUpdated { reporter, tags }.publish(&env);
    }

    pub fn get_reporter_tags(env: Env, reporter: Address) -> Vec<Symbol> {
        read_tags(&env, &reporter)
    }

    pub fn get_reporters_by_category(env: Env, tag: Symbol) -> Vec<Address> {
        read_category(&env, &tag)
    }

    pub fn set_reporter_name(env: Env, reporter: Address, name: Symbol) {
        reporter.require_auth();
        require_registered(&env, &reporter);
        let key = DataKey::DisplayName(reporter);
        env.storage().persistent().set(&key, &name);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
    }

    pub fn get_reporter_name(env: Env, reporter: Address) -> Option<Symbol> {
        let key = DataKey::DisplayName(reporter);
        let name = env.storage().persistent().get::<_, Symbol>(&key);
        if name.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        name
    }

    pub fn role_of(env: Env, reporter: Address) -> Option<Role> {
        Self::get_reporter(env, reporter).map(|info| info.role)
    }

    pub fn get_reporter(env: Env, reporter: Address) -> Option<ReporterInfo> {
        let key = DataKey::Reporter(reporter);
        let info = env.storage().persistent().get::<_, ReporterInfo>(&key);
        if info.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        info
    }

    /// Count reporters with a live registration.
    pub fn reporter_count(env: Env) -> u32 {
        let index = reporters(&env);
        let mut count = 0u32;
        for reporter in index.iter() {
            if env
                .storage()
                .persistent()
                .has(&DataKey::Reporter(reporter.clone()))
            {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Page through the reporter index.
    pub fn reporters(env: Env, start: u32, limit: u32) -> Vec<Address> {
        let index = reporters(&env);
        let mut page = Vec::new(&env);
        let capped = limit.min(MAX_REPORTERS_PAGE_LIMIT);
        if start >= index.len() {
            return page;
        }
        let end = start.saturating_add(capped).min(index.len());
        let mut i = start;
        while i < end {
            if let Some(address) = index.get(i) {
                page.push_back(address);
            }
            i += 1;
        }
        page
    }

    pub fn set_expiry(env: Env, reporter: Address, expires_at: u64) {
        admin(&env).require_auth();
        require_registered(&env, &reporter);
        let key = DataKey::Expiry(reporter.clone());
        env.storage().persistent().set(&key, &expires_at);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        ReporterExpirySet {
            reporter,
            expires_at,
        }
        .publish(&env);
    }

    pub fn is_reporter_active(env: Env, reporter: Address) -> bool {
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(reporter.clone()))
        {
            return false;
        }
        let key = DataKey::Expiry(reporter);
        if let Some(expires_at) = env.storage().persistent().get::<_, u64>(&key) {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
            env.ledger().timestamp() < expires_at
        } else {
            true
        }
    }

    pub fn max_reporters(env: Env) -> u32 {
        configured_max_reporters(&env)
    }

    pub fn set_max_reporters(env: Env, max: u32) {
        admin(&env).require_auth();
        if max == 0 {
            panic_with_error!(&env, RegistryError::InvalidMaxReporters);
        }
        env.storage().instance().set(&DataKey::MaxReporters, &max);
        bump_instance(&env);
        MaxReportersSet { max }.publish(&env);
    }

    pub fn transfer_admin(env: Env, new_admin: Address) {
        admin(&env).require_auth();
        new_admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
        bump_instance(&env);
        AdminTransferred { new_admin }.publish(&env);
    }

    pub fn propose_upgrade(env: Env, wasm_hash: BytesN<32>) {
        admin(&env).require_auth();
        let executable_at_ledger = env
            .ledger()
            .sequence()
            .saturating_add(UPGRADE_DELAY_LEDGERS);
        env.storage().instance().set(
            &DataKey::PendingUpgrade,
            &PendingUpgrade {
                wasm_hash: wasm_hash.clone(),
                executable_at_ledger,
            },
        );
        bump_instance(&env);
        UpgradeProposed {
            wasm_hash,
            executable_at_ledger,
        }
        .publish(&env);
    }

    pub fn execute_upgrade(env: Env) {
        admin(&env).require_auth();
        let proposed = match pending(&env) {
            Some(proposed) => proposed,
            None => panic_with_error!(&env, RegistryError::UpgradeNotProposed),
        };
        if env.ledger().sequence() < proposed.executable_at_ledger {
            panic_with_error!(&env, RegistryError::UpgradeDelayNotElapsed);
        }
        env.storage().instance().remove(&DataKey::PendingUpgrade);
        bump_instance(&env);
        UpgradeExecuted {
            wasm_hash: proposed.wasm_hash.clone(),
        }
        .publish(&env);
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(proposed.wasm_hash));
    }

    pub fn cancel_upgrade(env: Env) {
        admin(&env).require_auth();
        let proposed = match pending(&env) {
            Some(proposed) => proposed,
            None => panic_with_error!(&env, RegistryError::UpgradeNotProposed),
        };
        env.storage().instance().remove(&DataKey::PendingUpgrade);
        bump_instance(&env);
        UpgradeCancelled {
            wasm_hash: proposed.wasm_hash,
        }
        .publish(&env);
    }

    pub fn pending_upgrade(env: Env) -> Option<PendingUpgrade> {
        let proposed = pending(&env);
        if proposed.is_some() {
            bump_instance(&env);
        }
        proposed
    }

    pub fn version(_env: Env) -> u32 {
        VERSION
    }

    pub fn assign_role(env: Env, assignee: Address, tier: RegistryRole) {
        admin(&env).require_auth();
        let key = DataKey::AccessRole(assignee.clone());
        env.storage().persistent().set(&key, &tier);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);
        RoleAssigned { assignee, tier }.publish(&env);
    }

    pub fn revoke_role(env: Env, assignee: Address) {
        admin(&env).require_auth();
        env.storage()
            .persistent()
            .remove(&DataKey::AccessRole(assignee.clone()));
        bump_instance(&env);
        RoleRevoked { assignee }.publish(&env);
    }

    pub fn access_tier(env: Env, address: Address) -> Option<RegistryRole> {
        let key = DataKey::AccessRole(address.clone());
        if let Some(tier) = env
            .storage()
            .persistent()
            .get::<_, RegistryRole>(&key)
        {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
            return Some(tier);
        }
        if env
            .storage()
            .persistent()
            .has(&DataKey::Reporter(address))
        {
            return Some(RegistryRole::Reporter);
        }
        None
    }

    pub fn set_dispute_quorum(env: Env, quorum: u32) {
        admin(&env).require_auth();
        if quorum == 0 {
            panic_with_error!(&env, RegistryError::InvalidQuorum);
        }
        env.storage()
            .instance()
            .set(&DataKey::DisputeQuorum, &quorum);
        bump_instance(&env);
        DisputeQuorumSet { quorum }.publish(&env);
    }

    pub fn dispute_quorum(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::DisputeQuorum)
            .unwrap_or(1)
    }

    pub fn dispute_report(env: Env, watcher: Address, report_id: BytesN<32>) -> DisputeStatus {
        watcher.require_auth();
        let now = env.ledger().timestamp();
        let key = DataKey::Dispute(report_id.clone());
        let mut record = match env.storage().persistent().get::<_, DisputeRecord>(&key) {
            Some(existing) => {
                if existing.status == DisputeStatus::Rejected {
                    panic_with_error!(&env, RegistryError::DisputeAlreadyRejected);
                }
                if now
                    > existing
                        .opened_at
                        .saturating_add(DISPUTE_HOLDING_PERIOD_SECS)
                {
                    panic_with_error!(&env, RegistryError::HoldingPeriodElapsed);
                }
                if existing.watchers.contains(&watcher) {
                    panic_with_error!(&env, RegistryError::DuplicateDispute);
                }
                existing
            }
            None => DisputeRecord {
                report_id: report_id.clone(),
                watchers: Vec::new(&env),
                opened_at: now,
                status: DisputeStatus::Held,
            },
        };

        record.watchers.push_back(watcher.clone());
        let dispute_count = record.watchers.len();
        let quorum = Self::dispute_quorum(env.clone());
        if dispute_count >= quorum {
            record.status = DisputeStatus::Rejected;
        }
        env.storage().persistent().set(&key, &record);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);

        ReportDisputed {
            report_id: report_id.clone(),
            watcher,
            dispute_count,
        }
        .publish(&env);

        if record.status == DisputeStatus::Rejected {
            ReportRejected {
                report_id,
                dispute_count,
            }
            .publish(&env);
        }
        record.status
    }

    pub fn get_dispute(env: Env, report_id: BytesN<32>) -> Option<DisputeRecord> {
        let key = DataKey::Dispute(report_id);
        let record = env.storage().persistent().get::<_, DisputeRecord>(&key);
        if record.is_some() {
            env.storage()
                .persistent()
                .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        }
        record
    }

    /// Name the coverage-ledger contract trusted to report outcomes.
    pub fn set_ledger(env: Env, ledger: Address) {
        admin(&env).require_auth();
        env.storage().instance().set(&DataKey::Ledger, &ledger);
        bump_instance(&env);
        LedgerSet { ledger }.publish(&env);
    }

    pub fn ledger(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::Ledger)
    }

    /// Record a report outcome and refresh the reporter's automated score
    /// (issue #324). Callable only by the trusted coverage-ledger contract.
    pub fn record_report_outcome(env: Env, ledger: Address, reporter: Address, accepted: bool) {
        let trusted: Option<Address> = env.storage().instance().get(&DataKey::Ledger);
        if trusted != Some(ledger.clone()) {
            panic_with_error!(&env, RegistryError::UntrustedLedger);
        }
        ledger.require_auth();
        require_registered(&env, &reporter);

        let now_ledger = env.ledger().sequence();
        let mut stats = read_stats(&env, &reporter).unwrap_or(ReporterStats {
            accepted_reports: 0,
            rejected_reports: 0,
            recent_reports: 0,
            window_started_ledger: now_ledger,
            last_report_ledger: now_ledger,
            score: 0,
        });

        let window_end = stats
            .window_started_ledger
            .saturating_add(SCORE_FREQUENCY_WINDOW_LEDGERS);
        if now_ledger > window_end {
            stats.window_started_ledger = now_ledger;
            stats.recent_reports = 0;
        }

        if accepted {
            stats.accepted_reports = stats.accepted_reports.saturating_add(1);
            stats.recent_reports = stats.recent_reports.saturating_add(1);
        } else {
            stats.rejected_reports = stats.rejected_reports.saturating_add(1);
        }
        stats.last_report_ledger = now_ledger;
        let (score, accuracy_bps, frequency_bps) = compute_score(
            stats.accepted_reports,
            stats.rejected_reports,
            stats.recent_reports,
        );
        stats.score = score;
        write_stats(&env, &reporter, &stats);

        let old_score = read_score(&env, &reporter);
        let new_score = if accepted {
            old_score.saturating_add(1)
        } else {
            old_score.saturating_sub(1)
        };
        let key = DataKey::Score(reporter.clone());
        env.storage().persistent().set(&key, &new_score);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_THRESHOLD, PERSISTENT_EXTEND_TO);
        bump_instance(&env);

        ReputationChanged {
            reporter: reporter.clone(),
            old_score,
            new_score,
        }
        .publish(&env);
        ReporterScoreUpdated {
            reporter,
            score,
            accuracy_bps,
            frequency_bps,
            accepted_reports: stats.accepted_reports,
            rejected_reports: stats.rejected_reports,
        }
        .publish(&env);
    }

    pub fn get_reporter_score(env: Env, reporter: Address) -> i32 {
        read_score(&env, &reporter)
    }

    /// Automated score in basis points (`0..=10_000`).
    pub fn reporter_score(env: Env, reporter: Address) -> u32 {
        read_stats(&env, &reporter).map(|s| s.score).unwrap_or(0)
    }

    pub fn get_reporter_stats(env: Env, reporter: Address) -> Option<ReporterStats> {
        read_stats(&env, &reporter)
    }
}

fn deregister_one(env: &Env, reporter: Address) {
    let key = DataKey::Reporter(reporter.clone());
    env.storage().persistent().remove(&key);
    index_remove(env, &reporter);
    env.storage()
        .persistent()
        .remove(&DataKey::Metadata(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::DisplayName(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::ReporterDisplayName(reporter.clone()));
    env.storage().persistent().remove(&DataKey::Expiry(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::PendingReporter(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::Score(reporter.clone()));
    env.storage()
        .persistent()
        .remove(&DataKey::ReporterStats(reporter.clone()));

    let tags = read_tags(env, &reporter);
    for tag in tags.iter() {
        remove_from_category(env, &tag, &reporter);
    }
    env.storage().persistent().remove(&DataKey::Tags(reporter.clone()));

    let stake_key = DataKey::Stake(reporter.clone());
    if let Some(old_stake) = env.storage().persistent().get::<_, i128>(&stake_key) {
        env.storage().persistent().remove(&stake_key);
        if old_stake > 0 {
            StakeChanged {
                reporter: reporter.clone(),
                old_stake,
                new_stake: 0,
            }
            .publish(env);
        }
    }
    ReporterRevoked { reporter }.publish(env);
}

#[cfg(test)]
mod test;
