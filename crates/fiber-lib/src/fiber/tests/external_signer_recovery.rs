//! A tenant leaves an external-signer channel without the peer: its signer builds and signs each
//! claim alone, and the real funding and commitment locks on the mock chain accept them (and
//! refuse them with the signature zeroed).
use std::time::Duration;

use ckb_types::{
    core::{tx_pool::TxStatus, TransactionView},
    packed::{Bytes, CellDep, CellInput, CellOutput, OutPoint, Script},
    prelude::*,
};
use fiber_json_types::{
    ChannelSigningStatus, GetChannelSigningStatusParams, GetChannelSigningStatusResult,
    SubmitChannelSignatureResult,
};
use fiber_lsp_sdk::{
    initial_settlement, next_recovery_step, settlement_after, settlement_of, ChannelSigner,
    MemoryStore, RecoveryRecord, RecoveryStep, RecoveryUnlock, RootKey, RootSigner,
};
use fiber_types::{Hash256, HashAlgorithm};

use crate::ckb::contracts::{get_cell_deps, get_script_by_contract, Contract};
use crate::ckb::tests::test_utils::{submit_tx, MOCK_CONTEXT};
use crate::fiber::payment::SendPaymentCommand;
use crate::fiber::tests::external_signer_restart::{
    approve_fixture_keysend, approve_fixture_payment, prepare_hosted_signature,
    setup_restartable_external_channel,
};
use crate::gen_rand_sha256_hash;
use crate::invoice::{CkbInvoiceStatus, Currency, InvoiceBuilder};
use crate::test_utils::{init_tracing, NetworkNode};

const FEE: u64 = 2_000;
const ROOT_KEY: [u8; 32] = [43; 32];

/// The chain as a wallet's own source would see it, at a chosen time: cells from the mock chain;
/// lineage and maturity are the commitment lock's to check.
struct RecoveryChain {
    now_ms: u64,
}

#[async_trait::async_trait]
impl fiber_lsp_sdk::ChainVerifier for RecoveryChain {
    async fn live_cell(
        &self,
        outpoint: &OutPoint,
    ) -> Result<fiber_lsp_sdk::VerifiedCell, fiber_lsp_sdk::SignerError> {
        let (output, data) = MOCK_CONTEXT
            .read()
            .unwrap()
            .context
            .get_cell(outpoint)
            .ok_or_else(|| fiber_lsp_sdk::SignerError::InvalidContent("not live".into()))?;
        // The mock chain keeps a committed output's data with its molecule length header.
        let data = Bytes::from_slice(&data)
            .map(|d| d.raw_data().to_vec())
            .unwrap_or_else(|_| data.to_vec());
        Ok(fiber_lsp_sdk::VerifiedCell { output, data })
    }
    async fn verify_commitment_lineage(
        &self,
        _: Hash256,
        _: &OutPoint,
    ) -> Result<(), fiber_lsp_sdk::SignerError> {
        Ok(())
    }
    async fn verify_maturity(&self, _: &[CellInput]) -> Result<(), fiber_lsp_sdk::SignerError> {
        Ok(())
    }
    async fn median_time_ms(&self) -> Result<u64, fiber_lsp_sdk::SignerError> {
        Ok(self.now_ms)
    }
}

async fn new_channel() -> (
    [NetworkNode; 2],
    Hash256,
    MemoryStore,
    ChannelSigner<MemoryStore>,
) {
    let store = MemoryStore::default();
    let root = RootSigner::create(RootKey::import(ROOT_KEY).unwrap(), store.clone())
        .await
        .unwrap();
    let signer = root.create_channel().await.unwrap();
    let (nodes, channel_id) = setup_restartable_external_channel(false, &signer).await;
    (nodes, channel_id, store, signer)
}

async fn sign_pending_once(
    node: &NetworkNode,
    signer: &ChannelSigner<MemoryStore>,
    channel_id: Hash256,
) {
    let status: GetChannelSigningStatusResult = node
        .send_rpc_request(
            "get_channel_signing_status",
            GetChannelSigningStatusParams {
                channel_id: channel_id.into(),
            },
        )
        .await
        .expect("get_channel_signing_status");
    if !matches!(
        status.status,
        ChannelSigningStatus::SignatureRequired { .. }
    ) {
        return;
    }
    let params = prepare_hosted_signature(signer, channel_id, status.status).await;
    let _: SubmitChannelSignatureResult = node
        .send_rpc_request("submit_channel_signature", params)
        .await
        .expect("submit_channel_signature");
}

async fn deps() -> Vec<CellDep> {
    get_cell_deps(
        vec![Contract::CommitmentLock, Contract::Secp256k1Lock],
        &None,
    )
    .await
    .unwrap()
    .into_iter()
    .collect()
}

fn wallet(id: u8) -> Script {
    get_script_by_contract(Contract::Secp256k1Lock, &[id; 20])
}

fn wallet_cell(lock: &Script) -> OutPoint {
    MOCK_CONTEXT.write().unwrap().context.create_cell(
        CellOutput::new_builder()
            .capacity(10_000_000_000u64)
            .lock(lock.clone())
            .build(),
        ckb_types::bytes::Bytes::new(),
    )
}

/// Put a commitment's cell on the mock chain at its own out point, as if it were published.
fn place(published: &ckb_types::packed::Transaction) -> OutPoint {
    let point = OutPoint::new(published.calc_tx_hash(), 0);
    MOCK_CONTEXT
        .write()
        .unwrap()
        .context
        .create_cell_with_out_point(
            point.clone(),
            published.raw().outputs().get(0).unwrap(),
            published.raw().outputs_data().get(0).unwrap().raw_data(),
        );
    point
}

fn verify(tx: &TransactionView) -> Result<(), String> {
    MOCK_CONTEXT
        .read()
        .unwrap()
        .context
        .verify_tx(tx, 100_000_000)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The same claim with its signature zeroed, which the lock must refuse.
fn zeroed(tx: &TransactionView, body: &[u8]) -> TransactionView {
    let mut witness = tx.witnesses().get(0).unwrap().raw_data().to_vec();
    let at = 17 + body.len() + 2;
    witness[at..at + 65].fill(0);
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().collect();
    witnesses[0] = witness.pack();
    tx.as_advanced_builder().set_witnesses(witnesses).build()
}

fn paid_to(tx: &TransactionView, lock: &Script) -> u64 {
    tx.outputs()
        .into_iter()
        .filter(|o| o.lock() == *lock)
        .map(|o| Unpack::<u64>::unpack(&o.capacity()))
        .sum()
}

/// Sign requests until the tenant's own newest commitment, signed by both, holds `tlcs` payments.
async fn our_commitment_with(
    node: &NetworkNode,
    signer: &ChannelSigner<MemoryStore>,
    channel_id: Hash256,
    tlcs: usize,
    ready: impl Fn() -> bool,
) -> (ckb_types::packed::Transaction, RecoveryRecord) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            sign_pending_once(node, signer, channel_id).await;
            if ready() {
                if let Ok(tx) = signer.latest_signed_commitment().await {
                    let record = signer.published_record(&tx).await.expect("its record");
                    if record.settlement.data.tlcs.len() == tlcs {
                        return (tx, record);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the tenant's commitment")
}

/// A wallet restored from an older copy of its signer store, marked as restored, still leaves the
/// channel alone: it publishes its latest commitment (the real funding lock accepts the witness
/// built from its records) and settles its share (the real commitment lock accepts it).
#[tokio::test]
async fn test_restored_external_signer_publishes_and_settles_its_share() {
    init_tracing();
    let ([tenant, _lsp], _channel_id, store, signer) = new_channel().await;
    let restored_root = RootSigner::open(
        RootKey::import(ROOT_KEY).unwrap(),
        MemoryStore::from_snapshot(&store.snapshot().unwrap()).unwrap(),
    )
    .await
    .unwrap();
    restored_root.mark_restored_from_backup().await.unwrap();
    let restored = restored_root
        .open_channel(signer.channel_key_id())
        .await
        .unwrap();
    assert!(restored.restored_from_backup().await.unwrap());

    let commitment = restored.latest_signed_commitment().await.unwrap();
    let funding_deps = get_cell_deps(vec![Contract::FundingLock], &None)
        .await
        .unwrap();
    let published = commitment
        .clone()
        .into_view()
        .as_advanced_builder()
        .cell_deps(funding_deps)
        .build();
    assert!(matches!(
        submit_tx(tenant.chain_actor.clone(), published.clone()).await,
        TxStatus::Committed(..)
    ));
    let record = restored.published_record(&published.data()).await.unwrap();
    assert!(record.settlement.data.tlcs.is_empty());
    let chain = RecoveryChain {
        now_ms: crate::now_timestamp_as_millis_u64(),
    };
    let to = wallet(5);
    let settled = restored
        .settle_own_share(&published.data(), to.clone(), FEE, deps().await, &chain)
        .await
        .expect("the share settles without the peer")
        .into_view();
    assert_eq!(
        u128::from(paid_to(&settled, &to)),
        record.settlement.data.local_amount - u128::from(FEE)
    );
    let body = initial_settlement(&record);
    assert!(verify(&zeroed(&settled, &body)).is_err(), "unsigned");
    verify(&settled).expect("the commitment lock accepts the share");
}

/// Leaving with a payment of ours stuck in the channel: the share waits while the payment is
/// unexpired; once expired the payment comes back first, a wallet cell carrying the absolute
/// time, then the share from the cell it left.
#[tokio::test]
async fn test_external_signer_takes_back_a_stuck_payment_then_its_share() {
    init_tracing();
    let ([tenant, lsp], channel_id, _store, signer) = new_channel().await;
    // A hold invoice its payee never settles: the payment stays in the channel.
    let amount: u128 = 20_000_000_000;
    let payment_hash = gen_rand_sha256_hash();
    let invoice = InvoiceBuilder::new(Currency::Fibd)
        .amount(Some(amount))
        .payment_hash(payment_hash)
        .hash_algorithm(HashAlgorithm::CkbHash)
        .payee_pub_key(lsp.pubkey.into())
        .build_with_sign(|hash| {
            secp256k1::SECP256K1.sign_ecdsa_recoverable(hash, &lsp.private_key.0)
        })
        .expect("hold invoice");
    lsp.insert_invoice(invoice.clone(), None);
    approve_fixture_payment(&signer, payment_hash, gen_rand_sha256_hash(), amount, false).await;
    tenant
        .send_payment(SendPaymentCommand {
            invoice: Some(invoice.to_string()),
            ..Default::default()
        })
        .await
        .expect("start the payment");
    let (commitment, record) = our_commitment_with(&tenant, &signer, channel_id, 1, || {
        lsp.get_invoice_status(&payment_hash) == Some(CkbInvoiceStatus::Received)
    })
    .await;
    let expiry = record.settlement.data.tlcs[0].expiry;
    let cell = place(&commitment);
    let body = initial_settlement(&record);
    let to = wallet(7);
    let mine = wallet_cell(&to);
    let at_expiry = CellInput::new(mine.clone(), 0x4000_0000_0000_0000 | (expiry / 1000 + 1));
    let deps = deps().await;
    let tlc = RecoveryUnlock::Tlc {
        index: 0,
        preimage: None,
    };

    // Before it expires nothing is taken, and the share waits beside it.
    let before = RecoveryChain {
        now_ms: expiry - 60_000,
    };
    assert!(matches!(
        next_recovery_step(&record, &body, before.now_ms, |_| None).unwrap(),
        RecoveryStep::Wait { .. }
    ));
    for (unlock, extra) in [
        (RecoveryUnlock::Share, vec![]),
        (tlc.clone(), vec![at_expiry.clone()]),
    ] {
        assert!(signer
            .recovery_claim(
                &commitment,
                cell.clone(),
                &body,
                unlock,
                to.clone(),
                FEE,
                extra,
                deps.clone(),
                &before,
            )
            .await
            .is_err());
    }

    // Once expired: the payment back first.
    let after = RecoveryChain {
        now_ms: expiry + 2_000,
    };
    assert_eq!(
        next_recovery_step(&record, &body, after.now_ms, |_| None).unwrap(),
        RecoveryStep::Claim(tlc.clone())
    );
    let taken = signer
        .recovery_claim(
            &commitment,
            cell,
            &body,
            tlc,
            to.clone(),
            FEE,
            vec![at_expiry],
            deps.clone(),
            &after,
        )
        .await
        .expect("the payment comes back")
        .into_view();
    assert_eq!(
        u128::from(paid_to(&taken, &to)),
        amount + 10_000_000_000 - u128::from(FEE)
    );
    assert!(verify(&zeroed(&taken, &body)).is_err(), "unsigned");
    verify(&taken).expect("the commitment lock accepts the payment taken back");
    assert!(matches!(
        submit_tx(tenant.chain_actor.clone(), taken.clone()).await,
        TxStatus::Committed(..)
    ));

    // Then the share, from the cell it left, its state read from its lock.
    let args = taken.outputs().get(0).unwrap().lock().args().raw_data();
    let body = settlement_of(&record, &args).unwrap();
    assert_eq!(
        body,
        settlement_after(&initial_settlement(&record), 0).unwrap()
    );
    assert_eq!(
        next_recovery_step(&record, &body, after.now_ms, |_| None).unwrap(),
        RecoveryStep::Claim(RecoveryUnlock::Share)
    );
    let settled = signer
        .recovery_claim(
            &commitment,
            OutPoint::new(taken.hash(), 0),
            &body,
            RecoveryUnlock::Share,
            to.clone(),
            FEE,
            vec![],
            deps,
            &after,
        )
        .await
        .expect("then the share")
        .into_view();
    assert_eq!(
        u128::from(paid_to(&settled, &to)),
        record.settlement.data.local_amount - u128::from(FEE)
    );
    verify(&settled).expect("the commitment lock accepts the share");
}

/// A payment to the tenant held in its channel when the peer is gone: the tenant claims it with
/// the preimage its wallet keeps (a wallet cell beside it, the payment alone being too small for
/// a cell), then its share.
#[tokio::test]
async fn test_external_signer_claims_a_payment_held_for_it_then_its_share() {
    init_tracing();
    let ([tenant, lsp], channel_id, _store, signer) = new_channel().await;
    let amount: u128 = 500_000;
    let preimage = gen_rand_sha256_hash();
    let payment_hash: Hash256 = HashAlgorithm::CkbHash.hash(preimage.as_ref()).into();
    let invoice = InvoiceBuilder::new(Currency::Fibd)
        .amount(Some(amount))
        .payment_hash(payment_hash)
        .hash_algorithm(HashAlgorithm::CkbHash)
        .payee_pub_key(tenant.pubkey.into())
        .build_with_sign(|hash| {
            secp256k1::SECP256K1.sign_ecdsa_recoverable(hash, &tenant.private_key.0)
        })
        .expect("hold invoice");
    // The node holds the payment; only the wallet keeps the preimage.
    tenant.insert_invoice(invoice.clone(), None);
    approve_fixture_payment(&signer, payment_hash, preimage, amount, true).await;
    lsp.send_payment(SendPaymentCommand {
        invoice: Some(invoice.to_string()),
        ..Default::default()
    })
    .await
    .expect("pay the tenant");
    let (commitment, record) = our_commitment_with(&tenant, &signer, channel_id, 1, || {
        tenant.get_invoice_status(&payment_hash) == Some(CkbInvoiceStatus::Received)
    })
    .await;
    let cell = place(&commitment);
    let body = initial_settlement(&record);
    let to = wallet(8);
    let deps = deps().await;
    let chain = RecoveryChain {
        now_ms: crate::now_timestamp_as_millis_u64(),
    };
    let kept: [u8; 32] = preimage.as_ref().try_into().unwrap();
    let ours = |hash: &Hash256| (*hash == payment_hash).then_some(kept);
    assert!(matches!(
        next_recovery_step(&record, &body, chain.now_ms, |_| None).unwrap(),
        RecoveryStep::Wait { .. }
    ));
    let RecoveryStep::Claim(unlock @ RecoveryUnlock::Tlc { .. }) =
        next_recovery_step(&record, &body, chain.now_ms, ours).unwrap()
    else {
        panic!("expected the payment first");
    };
    // Alone, the payment cannot pay out into a cell of its own.
    assert!(signer
        .recovery_claim(
            &commitment,
            cell.clone(),
            &body,
            unlock.clone(),
            to.clone(),
            FEE,
            vec![],
            deps.clone(),
            &chain,
        )
        .await
        .is_err());
    let claimed = signer
        .recovery_claim(
            &commitment,
            cell,
            &body,
            unlock,
            to.clone(),
            FEE,
            vec![CellInput::new(wallet_cell(&to), 0)],
            deps.clone(),
            &chain,
        )
        .await
        .expect("the payment is claimed with its preimage")
        .into_view();
    assert_eq!(
        u128::from(paid_to(&claimed, &to)),
        amount + 10_000_000_000 - u128::from(FEE)
    );
    assert!(verify(&zeroed(&claimed, &body)).is_err(), "unsigned");
    verify(&claimed).expect("the commitment lock accepts the claim with the preimage");
    assert!(matches!(
        submit_tx(tenant.chain_actor.clone(), claimed.clone()).await,
        TxStatus::Committed(..)
    ));

    let body = settlement_after(&body, 0).unwrap();
    assert_eq!(
        next_recovery_step(&record, &body, chain.now_ms, ours).unwrap(),
        RecoveryStep::Claim(RecoveryUnlock::Share)
    );
    let settled = signer
        .recovery_claim(
            &commitment,
            OutPoint::new(claimed.hash(), 0),
            &body,
            RecoveryUnlock::Share,
            to,
            FEE,
            vec![],
            deps,
            &chain,
        )
        .await
        .expect("then the share")
        .into_view();
    verify(&settled).expect("the commitment lock accepts the share");
}

/// Sign requests until the LSP has revoked a commitment, after a completed payment. Returns the
/// LSP's commitments kept at the end, and those kept before the payment, which the signer has
/// since pruned.
async fn after_a_payment(
    tenant: &NetworkNode,
    lsp: &NetworkNode,
    signer: &ChannelSigner<MemoryStore>,
    channel_id: Hash256,
) -> (Vec<RecoveryRecord>, Vec<RecoveryRecord>) {
    let before: Vec<_> = signer
        .recovery_records()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.reference.for_remote)
        .collect();
    let amount = 40_000;
    let payment = tenant
        .send_payment_keysend(lsp, amount, false)
        .await
        .expect("start keysend");
    approve_fixture_keysend(signer, tenant, payment.payment_hash, amount, false).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            sign_pending_once(tenant, signer, channel_id).await;
            let records: Vec<_> = signer
                .recovery_records()
                .await
                .unwrap()
                .into_iter()
                .filter(|r| r.reference.for_remote)
                .collect();
            let mut revoked = false;
            for record in &records {
                revoked |= signer
                    .peer_revocation(&record.transaction)
                    .await
                    .unwrap()
                    .is_some();
            }
            let settled = records
                .iter()
                .max_by_key(|r| r.reference.version)
                .is_some_and(|r| r.settlement.data.tlcs.is_empty() && r.reference.version > 2);
            if revoked && settled {
                return (records, before.clone());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the LSP revoked a commitment and moved past the payment")
}

/// The LSP sends a commitment it had revoked on chain: the tenant's signer takes the whole cell
/// with the revocation the LSP signed, a wallet cell paying the fee. The LSP's current
/// commitment, never revoked, gives no penalty.
#[tokio::test]
async fn test_external_signer_takes_the_cell_of_a_revoked_commitment_the_lsp_published() {
    init_tracing();
    let ([tenant, lsp], channel_id, _store, signer) = new_channel().await;
    let (records, before) = after_a_payment(&tenant, &lsp, &signer, channel_id).await;
    // The oldest revoked one, from before the payment and pruned since: the LSP's newest
    // revocation, of a later version, takes it too.
    let mut revoked = None;
    for record in before.iter().chain(&records) {
        if signer
            .peer_revocation(&record.transaction)
            .await
            .unwrap()
            .is_some()
            && revoked
                .as_ref()
                .is_none_or(|r: &RecoveryRecord| record.reference.version < r.reference.version)
        {
            revoked = Some(record.clone());
        }
    }
    let revoked = revoked.expect("a revoked commitment of the LSP's");
    let newest_revoked = signer
        .peer_revocation(&revoked.transaction)
        .await
        .unwrap()
        .unwrap()
        .context
        .revoked
        .version;
    assert!(
        newest_revoked > revoked.reference.version,
        "an older commitment than the newest revocation's: {} against {newest_revoked}",
        revoked.reference.version
    );
    assert!(
        records.iter().all(|r| r.reference != revoked.reference),
        "pruned from the signer's records"
    );
    let published = revoked.transaction.clone();
    place(&published);
    let fee_lock = wallet(9);
    let deps = deps().await;
    let chain = RecoveryChain {
        now_ms: crate::now_timestamp_as_millis_u64(),
    };
    let penalty = signer
        .penalty_claim(
            &published,
            FEE,
            vec![CellInput::new(wallet_cell(&fee_lock), 0)],
            deps.clone(),
            &chain,
        )
        .await
        .expect("the penalty")
        .into_view();
    let held: u64 = published
        .raw()
        .outputs()
        .get(0)
        .unwrap()
        .capacity()
        .unpack();
    let taken: u64 = penalty.outputs().get(0).unwrap().capacity().unpack();
    assert!(
        taken > 0 && taken <= held,
        "the cell's CKB, {taken} of {held}"
    );
    assert_eq!(paid_to(&penalty, &fee_lock), 10_000_000_000 - FEE);
    let mut witness = penalty.witnesses().get(0).unwrap().raw_data().to_vec();
    let at = witness.len() - 64;
    witness[at..].fill(0);
    let mut witnesses: Vec<Bytes> = penalty.witnesses().into_iter().collect();
    witnesses[0] = witness.pack();
    let unsigned = penalty
        .as_advanced_builder()
        .set_witnesses(witnesses)
        .build();
    assert!(verify(&unsigned).is_err(), "unsigned");
    verify(&penalty).expect("the commitment lock accepts the penalty");

    // The LSP's newest commitment was never revoked: no penalty for it.
    let newest = records
        .iter()
        .max_by_key(|r| r.reference.version)
        .unwrap()
        .transaction
        .clone();
    assert!(signer.peer_revocation(&newest).await.unwrap().is_none());
    assert!(signer
        .penalty_claim(&newest, FEE, vec![], deps, &chain)
        .await
        .is_err());
}

/// The LSP closes with its own current commitment, a state the tenant signed: the tenant's signer
/// takes its share from that cell, a commitment of the peer's.
#[tokio::test]
async fn test_external_signer_takes_its_share_from_the_lsps_commitment() {
    init_tracing();
    let ([tenant, lsp], channel_id, _store, signer) = new_channel().await;
    let (records, _) = after_a_payment(&tenant, &lsp, &signer, channel_id).await;
    let peer = records
        .into_iter()
        .max_by_key(|r| r.reference.version)
        .unwrap();
    let published = peer.transaction.clone();
    let cell = place(&published);
    assert!(signer.peer_revocation(&published).await.unwrap().is_none());
    assert!(
        signer.published_record(&published).await.is_err(),
        "not ours"
    );
    let record = signer.peer_published_record(&published).await.unwrap();
    let body = initial_settlement(&record);
    let chain = RecoveryChain {
        now_ms: crate::now_timestamp_as_millis_u64(),
    };
    assert_eq!(
        next_recovery_step(&record, &body, chain.now_ms, |_| None).unwrap(),
        RecoveryStep::Claim(RecoveryUnlock::Share)
    );
    let to = wallet(10);
    let share = signer
        .recovery_claim(
            &published,
            cell,
            &body,
            RecoveryUnlock::Share,
            to.clone(),
            FEE,
            vec![],
            deps().await,
            &chain,
        )
        .await
        .expect("our share of the LSP's commitment")
        .into_view();
    // The record keeps our side as local, whichever commitment it is.
    assert_eq!(
        u128::from(paid_to(&share, &to)),
        peer.settlement.data.local_amount - u128::from(FEE)
    );
    assert!(verify(&zeroed(&share, &body)).is_err(), "unsigned");
    verify(&share).expect("the commitment lock accepts the share from the LSP's commitment");
}
