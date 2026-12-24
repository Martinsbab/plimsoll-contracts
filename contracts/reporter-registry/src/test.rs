extern crate std;

use super::*;
use plimsoll_types::RegistryRole;
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    token::StellarAssetClient,
    vec, Address, Bytes, BytesN, Env, String, Symbol, Vec,
};

const T0: u64 = 1_700_000_000;

fn setup() -> (Env, Address, ReporterRegistryClient<'static>) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(T0);
    env.ledger().set_sequence_number(1);
    let admin = Address::generate(&env);
    let id = env.register(ReporterRegistry, (admin.clone(),));
    let client = ReporterRegistryClient::new(&env, &id);
    (env, admin, client)
}

fn registered(env: &Env, client: &ReporterRegistryClient, role: Role) -> Address {
    let who = Address::generate(env);
    let name = String::from_str(env, "Reporter");
    client.set_reporter(&who, &role, &name);
    who
}

#[test]
fn constructor_sets_admin() {
    let (_env, admin, client) = setup();
    assert_eq!(client.admin(), admin);
    assert_eq!(client.version(), 1);
    assert_eq!(client.reporter_count(), 0);
}

#[test]
fn set_reporter_stores_and_revokes() {
    let (env, _admin, client) = setup();
    let who = Address::generate(&env);
    let name = String::from_str(&env, "Acme");
    client.set_reporter(&who, &Role::Auditor, &name);
    assert_eq!(client.role_of(&who), Some(Role::Auditor));
    assert_eq!(client.get_reporter(&who).unwrap().name, name);
    assert_eq!(client.reporter_count(), 1);

    client.revoke(&who);
    assert_eq!(client.get_reporter(&who), None);
    assert_eq!(client.reporter_count(), 0);
    assert_eq!(
        client.try_revoke(&who),
        Err(Ok(RegistryError::ReporterNotFound.into()))
    );
}

#[test]
fn invalid_names_are_rejected() {
    let (env, _admin, client) = setup();
    let who = Address::generate(&env);
    let empty = String::from_str(&env, "");
    assert_eq!(
        client.try_set_reporter(&who, &Role::Auditor, &empty),
        Err(Ok(RegistryError::InvalidName.into()))
    );
    let long = String::from_str(
        &env,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    assert_eq!(
        client.try_set_reporter(&who, &Role::Auditor, &long),
        Err(Ok(RegistryError::InvalidName.into()))
    );
}

#[test]
fn batch_register_registers_every_entry() {
    let (env, _admin, client) = setup();
    let first = Address::generate(&env);
    let second = Address::generate(&env);
    let entries = vec![
        &env,
        ReporterEntry {
            reporter: first.clone(),
            role: Role::Auditor,
            name: String::from_str(&env, "one"),
        },
        ReporterEntry {
            reporter: second.clone(),
            role: Role::Transcriber,
            name: String::from_str(&env, "two"),
        },
    ];
    client.batch_register(&entries);
    assert_eq!(client.role_of(&first), Some(Role::Auditor));
    assert_eq!(client.role_of(&second), Some(Role::Transcriber));
}

#[test]
fn batch_register_rejects_empty_batch() {
    let (env, _admin, client) = setup();
    let empty: Vec<ReporterEntry> = Vec::new(&env);
    assert_eq!(
        client.try_batch_register(&empty),
        Err(Ok(RegistryError::EmptyBatch.into()))
    );
}

#[test]
fn stakes_and_supply_poster_self_registration() {
    let (env, admin, client) = setup();
    let asset = env.register_stellar_asset_contract_v2(admin.clone());
    let token = asset.address();
    let reporter = Address::generate(&env);
    StellarAssetClient::new(&env, &token).mint(&reporter, &1_000);
    client.set_stake_requirement(&token, &500);
    assert_eq!(client.min_stake_stroops(), 500);
    assert!(client.has_minimum_stake(&reporter));

    let name = String::from_str(&env, "poster");
    client.register_supply_poster(&reporter, &name);
    assert_eq!(client.role_of(&reporter), Some(Role::SupplyPoster));
    assert_eq!(
        client.try_register_supply_poster(&reporter, &name),
        Err(Ok(RegistryError::ReporterAlreadyRegistered.into()))
    );

    let broke = Address::generate(&env);
    let res = client.try_register_supply_poster(&broke, &String::from_str(&env, "broke"));
    assert_eq!(res, Err(Ok(RegistryError::InsufficientStake.into())));
}

#[test]
fn negative_stake_requirement_is_rejected() {
    let (env, _admin, client) = setup();
    let asset = env.register_stellar_asset_contract_v2(Address::generate(&env));
    assert_eq!(
        client.try_set_stake_requirement(&asset.address(), &-1),
        Err(Ok(RegistryError::InvalidStakeAmount.into()))
    );
}

#[test]
fn tracked_stake_top_up_and_reduce() {
    let (env, _admin, client) = setup();
    let who = registered(&env, &client, Role::Auditor);
    assert_eq!(client.stake_of(&who), 0);
    assert_eq!(client.top_up_stake(&who, &1_000), 1_000);
    assert_eq!(client.reduce_stake(&who, &400), 600);
    assert_eq!(client.stake_of(&who), 600);
    assert_eq!(
        client.try_top_up_stake(&who, &0),
        Err(Ok(RegistryError::InvalidStakeAmount.into()))
    );
    assert_eq!(
        client.try_reduce_stake(&who, &1_000),
        Err(Ok(RegistryError::InsufficientStake.into()))
    );
    assert_eq!(client.reduce_stake(&who, &600), 0);
}

#[test]
fn metadata_names_and_tags_round_trip() {
    let (env, _admin, client) = setup();
    let who = registered(&env, &client, Role::Auditor);
    let uri = String::from_str(&env, "https://acme.example");
    let hash = Bytes::from_slice(&env, &[1, 2, 3]);
    let handle = Symbol::new(&env, "Acme");
    client.update_reporter_metadata(&who, &Some(handle.clone()), &Some(uri.clone()), &Some(hash));
    let meta = client.get_reporter_metadata(&who).unwrap();
    assert_eq!(meta.name, Some(handle.clone()));
    assert_eq!(meta.website_uri, Some(uri.clone()));

    let new_uri = String::from_str(&env, "https://new.example");
    client.update_reporter_uri(&who, &new_uri);
    let meta = client.get_reporter_metadata(&who).unwrap();
    assert_eq!(meta.name, Some(handle));
    assert_eq!(meta.website_uri, Some(new_uri));

    let tags = vec![&env, Symbol::new(&env, "defi"), Symbol::new(&env, "stable")];
    client.update_reporter_tags(&who, &tags);
    assert_eq!(client.get_reporter_tags(&who).len(), 2);
    assert_eq!(
        client.get_reporters_by_category(&Symbol::new(&env, "defi")),
        vec![&env, who.clone()]
    );

    client.set_reporter_name(&who, &Symbol::new(&env, "AcmeName"));
    assert_eq!(
        client.get_reporter_name(&who),
        Some(Symbol::new(&env, "AcmeName"))
    );

    let bad_uri = String::from_str(&env, "");
    assert_eq!(
        client.try_update_reporter_metadata(&who, &None, &Some(bad_uri), &None),
        Err(Ok(RegistryError::InvalidMetadata.into()))
    );
}

#[test]
fn expiry_and_paging_work() {
    let (env, _admin, client) = setup();
    let who = registered(&env, &client, Role::Auditor);
    assert!(client.is_reporter_active(&who));
    client.set_expiry(&who, &(T0 + 100));
    assert!(client.is_reporter_active(&who));
    env.ledger().set_timestamp(T0 + 100);
    assert!(!client.is_reporter_active(&who));

    let all = client.reporters(&0, &10);
    assert_eq!(all.len(), 1);
    assert_eq!(all.get(0), Some(who));
}

#[test]
fn max_reporters_is_admin_controlled() {
    let (_env, _admin, client) = setup();
    assert_eq!(client.max_reporters(), 20);
    client.set_max_reporters(&5);
    assert_eq!(client.max_reporters(), 5);
    assert_eq!(
        client.try_set_max_reporters(&0),
        Err(Ok(RegistryError::InvalidMaxReporters.into()))
    );
}

#[test]
fn roles_and_disputes_work() {
    let (env, _admin, client) = setup();
    let who = registered(&env, &client, Role::Auditor);
    assert_eq!(client.access_tier(&who), Some(RegistryRole::Reporter));
    client.assign_role(&who, &RegistryRole::Admin);
    assert_eq!(client.access_tier(&who), Some(RegistryRole::Admin));
    client.revoke_role(&who);
    assert_eq!(client.access_tier(&who), Some(RegistryRole::Reporter));

    let report_id = BytesN::from_array(&env, &[7u8; 32]);
    assert_eq!(
        client.dispute_report(&Address::generate(&env), &report_id),
        DisputeStatus::Rejected
    );
    assert!(client.get_dispute(&report_id).is_some());
    assert_eq!(
        client.try_dispute_report(&Address::generate(&env), &report_id),
        Err(Ok(RegistryError::DisputeAlreadyRejected.into()))
    );
    assert_eq!(
        client.try_set_dispute_quorum(&0),
        Err(Ok(RegistryError::InvalidQuorum.into()))
    );
}

#[test]
fn batch_deregister_removes_registered_and_skips_unknown() {
    let (env, _admin, client) = setup();
    let first = registered(&env, &client, Role::Auditor);
    let second = registered(&env, &client, Role::Transcriber);
    let unknown = Address::generate(&env);
    client.batch_deregister(&vec![&env, first.clone(), unknown, second.clone()]);
    assert_eq!(client.reporter_count(), 0);
}

// ---- issue #324: automated reporter scoring ---------------------------------

#[test]
fn automated_score_combines_accuracy_and_frequency() {
    let (env, _admin, client) = setup();
    let reporter = registered(&env, &client, Role::Auditor);
    let ledger = Address::generate(&env);
    client.set_ledger(&ledger);

    // One accepted report: accuracy 100% (6000 points), frequency 1/100 (40).
    client.record_report_outcome(&ledger, &reporter, &true);
    let stats = client.get_reporter_stats(&reporter).unwrap();
    assert_eq!(stats.accepted_reports, 1);
    assert_eq!(stats.rejected_reports, 0);
    assert_eq!(stats.recent_reports, 1);
    assert_eq!(stats.score, 6_040);
    assert_eq!(client.reporter_score(&reporter), 6_040);

    // One retraction: accuracy 50% (3000 points), frequency still 40.
    client.record_report_outcome(&ledger, &reporter, &false);
    let stats = client.get_reporter_stats(&reporter).unwrap();
    assert_eq!(stats.accepted_reports, 1);
    assert_eq!(stats.rejected_reports, 1);
    assert_eq!(stats.score, 3_040);
    // The legacy counter still moves +1 then -1.
    assert_eq!(client.get_reporter_score(&reporter), 0);
}

#[test]
fn automated_score_resets_frequency_in_a_new_window() {
    let (env, _admin, client) = setup();
    let reporter = registered(&env, &client, Role::Auditor);
    let ledger = Address::generate(&env);
    client.set_ledger(&ledger);
    env.ledger().set_sequence_number(1);
    client.record_report_outcome(&ledger, &reporter, &true);
    assert_eq!(client.get_reporter_stats(&reporter).unwrap().recent_reports, 1);

    env.ledger()
        .set_sequence_number(1 + SCORE_FREQUENCY_WINDOW_LEDGERS + 1);
    client.record_report_outcome(&ledger, &reporter, &true);
    let stats = client.get_reporter_stats(&reporter).unwrap();
    assert_eq!(stats.recent_reports, 1);
    assert_eq!(stats.accepted_reports, 2);
    assert_eq!(stats.score, 6_040);
}

#[test]
fn automated_score_is_zero_before_any_outcome() {
    let (env, _admin, client) = setup();
    let reporter = registered(&env, &client, Role::Auditor);
    assert_eq!(client.reporter_score(&reporter), 0);
    assert_eq!(client.get_reporter_stats(&reporter), None);
}

#[test]
fn record_report_outcome_rejects_an_untrusted_ledger() {
    let (env, _admin, client) = setup();
    let reporter = registered(&env, &client, Role::Auditor);
    let trusted = Address::generate(&env);
    let other = Address::generate(&env);
    client.set_ledger(&trusted);
    let res = client.try_record_report_outcome(&other, &reporter, &true);
    assert_eq!(res, Err(Ok(RegistryError::UntrustedLedger.into())));
}

#[test]
fn record_report_outcome_requires_registered_reporter() {
    let (env, _admin, client) = setup();
    let ledger = Address::generate(&env);
    client.set_ledger(&ledger);
    let stranger = Address::generate(&env);
    let res = client.try_record_report_outcome(&ledger, &stranger, &true);
    assert_eq!(res, Err(Ok(RegistryError::ReporterNotFound.into())));
}

// ---- issue #312: batch reporter approval ------------------------------------

#[test]
fn batch_approve_reporters_activates_every_pending_entry() {
    let (env, _admin, client) = setup();
    let first = Address::generate(&env);
    let second = Address::generate(&env);
    client.register_reporter(&first, &Role::Auditor, &String::from_str(&env, "one"), &50);
    client.register_reporter(&second, &Role::Transcriber, &String::from_str(&env, "two"), &50);

    let approved = client.batch_approve_reporters(&vec![&env, first.clone(), second.clone()]);
    assert_eq!(approved, 2);
    assert_eq!(client.get_pending_reporter(&first), None);
    assert_eq!(client.get_pending_reporter(&second), None);
    assert_eq!(client.role_of(&first), Some(Role::Auditor));
    assert_eq!(client.role_of(&second), Some(Role::Transcriber));
    assert_eq!(client.reporter_count(), 2);
}

#[test]
fn batch_approve_reporters_rejects_empty_and_missing_entries() {
    let (env, _admin, client) = setup();
    let empty: Vec<Address> = Vec::new(&env);
    assert_eq!(
        client.try_batch_approve_reporters(&empty),
        Err(Ok(RegistryError::EmptyBatch.into()))
    );

    let missing = Address::generate(&env);
    let res = client.try_batch_approve_reporters(&vec![&env, missing]);
    assert_eq!(
        res,
        Err(Ok(RegistryError::PendingRegistrationNotFound.into()))
    );
}

#[test]
fn batch_approve_reporters_is_all_or_nothing_when_one_entry_expired() {
    let (env, _admin, client) = setup();
    let live = Address::generate(&env);
    let expired = Address::generate(&env);
    client.register_reporter(&live, &Role::Auditor, &String::from_str(&env, "live"), &50);
    client.register_reporter(
        &expired,
        &Role::Transcriber,
        &String::from_str(&env, "late"),
        &5,
    );
    env.ledger().set_sequence_number(10);

    let res = client.try_batch_approve_reporters(&vec![&env, live.clone(), expired.clone()]);
    assert_eq!(res, Err(Ok(RegistryError::RegistrationExpired.into())));
    assert_eq!(client.role_of(&live), None);
    assert!(client.get_pending_reporter(&live).is_some());
}

#[test]
fn batch_approve_reporters_requires_admin_auth() {
    let (env, _admin, client) = setup();
    let reporter = Address::generate(&env);
    client.register_reporter(&reporter, &Role::Auditor, &String::from_str(&env, "auth"), &50);
    env.set_auths(&[]);
    let res = client.try_batch_approve_reporters(&vec![&env, reporter]);
    assert!(res.is_err());
}

#[test]
fn batch_approve_reporters_ignores_duplicate_addresses() {
    let (env, _admin, client) = setup();
    let reporter = Address::generate(&env);
    client.register_reporter(&reporter, &Role::Auditor, &String::from_str(&env, "dup"), &50);
    let approved =
        client.batch_approve_reporters(&vec![&env, reporter.clone(), reporter.clone()]);
    assert_eq!(approved, 1);
    assert_eq!(client.reporter_count(), 1);
}

// ---- pending registration and upgrades --------------------------------------

#[test]
fn pending_registration_confirm_and_expiry() {
    let (env, _admin, client) = setup();
    let who = Address::generate(&env);
    let name = String::from_str(&env, "aud");
    client.register_reporter(&who, &Role::Auditor, &name, &10);
    assert_eq!(client.role_of(&who), None);
    client.confirm_registration(&who);
    assert_eq!(client.role_of(&who), Some(Role::Auditor));

    let missing = Address::generate(&env);
    assert_eq!(
        client.try_confirm_registration(&missing),
        Err(Ok(RegistryError::PendingRegistrationNotFound.into()))
    );

    let late = Address::generate(&env);
    client.register_reporter(&late, &Role::Auditor, &name, &2);
    env.ledger().set_sequence_number(10);
    assert_eq!(
        client.try_confirm_registration(&late),
        Err(Ok(RegistryError::RegistrationExpired.into()))
    );
    assert!(client.cleanup_expired_registration(&late));
    assert_eq!(client.get_pending_reporter(&late), None);
    assert!(!client.cleanup_expired_registration(&late));
}

#[test]
fn registration_rejects_zero_window() {
    let (env, _admin, client) = setup();
    let who = Address::generate(&env);
    let res = client.try_register_reporter(
        &who,
        &Role::Auditor,
        &String::from_str(&env, "aud"),
        &0,
    );
    assert_eq!(res, Err(Ok(RegistryError::InvalidConfirmWindow.into())));
}

#[test]
fn upgrades_are_time_locked() {
    let (env, _admin, client) = setup();
    let hash = BytesN::from_array(&env, &[9u8; 32]);
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(RegistryError::UpgradeNotProposed.into()))
    );
    assert_eq!(
        client.try_cancel_upgrade(),
        Err(Ok(RegistryError::UpgradeNotProposed.into()))
    );
    client.propose_upgrade(&hash);
    assert!(client.pending_upgrade().is_some());
    assert_eq!(
        client.try_execute_upgrade(),
        Err(Ok(RegistryError::UpgradeDelayNotElapsed.into()))
    );
    client.cancel_upgrade();
    assert_eq!(client.pending_upgrade(), None);
}
