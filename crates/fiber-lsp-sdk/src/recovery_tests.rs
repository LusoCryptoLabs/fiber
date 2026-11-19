//! Leaving a channel without the peer: each claim is built and signed by the signer alone and
//! checked by `onchain::validate` before signing. The real commitment lock checks the same claims
//! in fiber-lib (`external_signer_restart.rs`).
use ckb_types::{
    packed::{Bytes, CellInput, CellOutput, OutPoint, Script, Transaction},
    prelude::*,
};
use fiber_types::{Pubkey, SettlementData};

use crate::commitment_tests::Fixture;
use crate::*;

/// One CKB in shannons; the fixture's amounts are scaled by it so its cells can be paid out.
const S: u64 = 100_000_000;
const FEE: u64 = 1_000;

struct Chain {
    cells: Vec<(OutPoint, VerifiedCell)>,
    now: u64,
}

impl Chain {
    fn with(tx: &Transaction) -> Self {
        let mut chain = Chain {
            cells: vec![],
            now: 100,
        };
        chain.add_outputs(tx);
        chain
    }

    fn add_outputs(&mut self, tx: &Transaction) {
        for (i, output) in tx.raw().outputs().into_iter().enumerate() {
            let data = tx.raw().outputs_data().get(i).unwrap().raw_data().to_vec();
            self.cells.push((
                OutPoint::new(tx.calc_tx_hash(), i as u32),
                VerifiedCell { output, data },
            ));
        }
    }

    fn add_cell(&mut self, lock: Script, capacity: u64) -> OutPoint {
        let point = OutPoint::new([self.cells.len() as u8 + 100; 32].pack(), 0);
        self.cells.push((
            point.clone(),
            VerifiedCell {
                output: CellOutput::new_builder()
                    .capacity(capacity)
                    .lock(lock)
                    .build(),
                data: vec![],
            },
        ));
        point
    }
}

#[async_trait::async_trait]
impl ChainVerifier for Chain {
    async fn live_cell(&self, outpoint: &OutPoint) -> Result<VerifiedCell, SignerError> {
        self.cells
            .iter()
            .find(|(point, _)| point == outpoint)
            .map(|(_, cell)| cell.clone())
            .ok_or_else(|| crate::commitment::invalid("not live"))
    }
    async fn verify_commitment_lineage(
        &self,
        _: fiber_types::Hash256,
        _: &OutPoint,
    ) -> Result<(), SignerError> {
        Ok(())
    }
    async fn verify_maturity(&self, _: &[CellInput]) -> Result<(), SignerError> {
        Ok(())
    }
    async fn median_time_ms(&self) -> Result<u64, SignerError> {
        Ok(self.now)
    }
}

fn wallet() -> Script {
    Script::new_builder()
        .code_hash([5; 32].pack())
        .hash_type(1u8)
        .args([7u8; 20].to_vec().pack())
        .build()
}

fn capacity_to(tx: &Transaction, lock: &Script) -> u64 {
    tx.raw()
        .outputs()
        .into_iter()
        .filter(|o| o.lock() == *lock)
        .map(|o| Unpack::<u64>::unpack(&o.capacity()))
        .sum()
}

/// The key that signed a claim, recovered from its witness as the commitment lock checks it.
fn claim_signer(tx: &Transaction, body: &[u8], key_purpose: OnchainKeyPurpose) -> Pubkey {
    let mut witness = tx.witnesses().get(0).unwrap().raw_data().to_vec();
    let at = 17 + body.len() + 2;
    let signature = witness[at..at + 65].to_vec();
    witness[at..at + 65].fill(0);
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().collect();
    witnesses[0] = witness.pack();
    let unsigned = tx.clone().as_builder().witnesses(witnesses.pack()).build();
    let message = ChannelSigningContent::Onchain(OnchainSigningContent {
        key_purpose,
        transaction: unsigned,
    })
    .signing_message();
    let recoverable = secp256k1::ecdsa::RecoverableSignature::from_compact(
        &signature[..64],
        secp256k1::ecdsa::RecoveryId::try_from(i32::from(signature[64])).unwrap(),
    )
    .unwrap();
    secp256k1::SECP256K1
        .recover_ecdsa(&secp256k1::Message::from_digest(message), &recoverable)
        .unwrap()
        .into()
}

async fn claim_on(
    f: &Fixture,
    published: &Transaction,
    cell: OutPoint,
    body: &[u8],
    unlock: RecoveryUnlock,
    extra: Vec<CellInput>,
    chain: &Chain,
) -> Result<Transaction, SignerError> {
    f.signer
        .recovery_claim(
            published,
            cell,
            body,
            unlock,
            wallet(),
            FEE,
            extra,
            vec![],
            chain,
        )
        .await
}

async fn local_record(f: &Fixture, version: u64) -> RecoveryRecord {
    f.signer
        .recovery_records()
        .await
        .unwrap()
        .into_iter()
        .find(|r| !r.reference.for_remote && r.reference.version == version)
        .unwrap()
}

/// A scaled channel whose local commitment of version two holds one payment of 50 CKB.
async fn with_payment(inbound: bool) -> Fixture {
    let f = Fixture::scaled(false, S).await;
    let mut terms = f.terms(inbound);
    terms.amount = 50 * u128::from(S);
    if inbound {
        f.signer
            .authorize_invoice(terms, [9; 32].into())
            .await
            .unwrap();
    } else {
        f.signer.authorize_payment(terms).await.unwrap();
    }
    f.sign(false, 0, f.opening()).await;
    let mut tlc = f.tlc(inbound, false);
    tlc.payment_amount = 50 * u128::from(S);
    let (local, remote) = if inbound { (400, 550) } else { (350, 600) };
    f.sign(
        false,
        1,
        SettlementData {
            local_amount: local * u128::from(S),
            remote_amount: remote * u128::from(S),
            tlcs: vec![tlc],
        },
    )
    .await;
    f
}

#[tokio::test]
async fn latest_signed_commitment_is_the_newest_local_one_signed_by_both() {
    let f = Fixture::new(false).await;
    assert!(f.signer.latest_signed_commitment().await.is_err());
    f.sign(false, 0, f.opening()).await;
    f.sign(true, 0, f.opening()).await;
    f.sign(false, 1, f.opening()).await;
    let wanted = local_record(&f, 2).await;
    assert!(wanted.complete_signature.is_some());
    let published = f.signer.latest_signed_commitment().await.unwrap();
    assert_eq!(published.calc_tx_hash(), wanted.transaction.calc_tx_hash());
    let witness = published.witnesses().get(0).unwrap().raw_data();
    let ChannelSigningContent::Musig2(content) = &wanted.content else {
        panic!()
    };
    let key: musig2::secp::Point = content.key_agg_ctx.aggregated_pubkey();
    assert_eq!(
        witness.as_ref(),
        &fiber_types::channel_v2_validation::canonical_funding_witness(
            key.serialize_xonly(),
            wanted.complete_signature.unwrap()
        )[..]
    );
}

#[tokio::test]
async fn a_restored_signer_settles_its_own_share_alone() {
    let f = Fixture::scaled(false, S).await;
    f.sign(false, 0, f.opening()).await;
    // A wallet restored from a backup gives no MuSig2 signature, but still leaves alone.
    f.root.mark_restored_from_backup().await.unwrap();
    assert!(f.signer.restored_from_backup().await.unwrap());
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let chain = Chain::with(&published);
    let settled = f
        .signer
        .settle_own_share(&published, wallet(), FEE, vec![], &chain)
        .await
        .expect("the share settles without the peer");
    assert_eq!(capacity_to(&settled, &wallet()), 400 * S - FEE);
    let left: u64 = settled.raw().outputs().get(0).unwrap().capacity().unpack();
    assert_eq!(left, f.commitment_capacity() - 400 * S);
    let input: u64 = settled.raw().inputs().get(0).unwrap().since().unpack();
    assert_eq!(input >> 56, 0xa0, "a relative epoch delay");
    let body = initial_settlement(&local_record(&f, 1).await);
    assert_eq!(
        claim_signer(&settled, &body, OnchainKeyPurpose::Settlement),
        f.signer.public_material().base_public_keys.tlc_base_key
    );
    // Our share is gone from the cell the claim leaves.
    let args = settled
        .raw()
        .outputs()
        .get(0)
        .unwrap()
        .lock()
        .args()
        .raw_data();
    assert_eq!(
        settlement_of(&local_record(&f, 1).await, &args).unwrap(),
        settlement_after(&body, 0xfe).unwrap()
    );
}

#[tokio::test]
async fn settle_own_share_refuses_a_commitment_with_pending_payments() {
    let f = with_payment(false).await;
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let chain = Chain::with(&published);
    let error = f
        .signer
        .settle_own_share(&published, wallet(), FEE, vec![], &chain)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("settle first"), "{error}");
}

#[tokio::test]
async fn a_stuck_payment_of_ours_comes_back_after_expiry_then_the_share() {
    let f = with_payment(false).await;
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let record = f.signer.published_record(&published).await.unwrap();
    let expiry = record.settlement.data.tlcs[0].expiry;
    let body = initial_settlement(&record);
    let mut chain = Chain::with(&published);
    let cell = OutPoint::new(published.calc_tx_hash(), 0);
    let wallet_cell = chain.add_cell(wallet(), 100 * S);
    let at_expiry = CellInput::new(
        wallet_cell.clone(),
        0x4000_0000_0000_0000 | (expiry / 1000 + 1),
    );
    let tlc = RecoveryUnlock::Tlc {
        index: 0,
        preimage: None,
    };
    // Before it expires nothing is taken, and the share waits beside it.
    assert!(matches!(
        next_recovery_step(&record, &body, chain.now, |_| None).unwrap(),
        RecoveryStep::Wait { until_ms: Some(_) }
    ));
    assert!(claim_on(
        &f,
        &published,
        cell.clone(),
        &body,
        RecoveryUnlock::Share,
        vec![],
        &chain
    )
    .await
    .is_err());
    assert!(claim_on(
        &f,
        &published,
        cell.clone(),
        &body,
        tlc.clone(),
        vec![at_expiry.clone()],
        &chain
    )
    .await
    .is_err());
    // Expired, but the wallet cell dated before the expiry: refused.
    chain.now = expiry + 2_000;
    let early = CellInput::new(wallet_cell, 0x4000_0000_0000_0000 | (expiry / 1000 - 10));
    assert!(claim_on(
        &f,
        &published,
        cell.clone(),
        &body,
        tlc.clone(),
        vec![early],
        &chain
    )
    .await
    .is_err());

    // Once expired: the payment back first, the wallet cell carrying the time.
    assert_eq!(
        next_recovery_step(&record, &body, chain.now, |_| None).unwrap(),
        RecoveryStep::Claim(tlc.clone())
    );
    let terms = claim_terms(
        &record,
        &published.raw().outputs().get(0).unwrap(),
        &[],
        &body,
        &tlc,
    )
    .unwrap();
    assert_eq!(terms.payout, 50 * S);
    assert_eq!(
        terms.wallet_since,
        Some(0x4000_0000_0000_0000 | (expiry / 1000 + 1))
    );
    let taken = claim_on(
        &f,
        &published,
        cell.clone(),
        &body,
        tlc,
        vec![at_expiry],
        &chain,
    )
    .await
    .expect("the payment comes back");
    assert_eq!(capacity_to(&taken, &wallet()), 150 * S - FEE);
    assert_eq!(
        claim_signer(
            &taken,
            &body,
            OnchainKeyPurpose::Tlc {
                commitment_number: 1
            }
        ),
        record.settlement.data.tlcs[0].local_key_pubkey.unwrap()
    );

    // Then the share, from the cell it left.
    chain.add_outputs(&taken);
    let left = OutPoint::new(taken.calc_tx_hash(), 0);
    let args = taken
        .raw()
        .outputs()
        .get(0)
        .unwrap()
        .lock()
        .args()
        .raw_data();
    let body = settlement_of(&record, &args).unwrap();
    assert_eq!(
        body,
        settlement_after(&initial_settlement(&record), 0).unwrap()
    );
    assert_eq!(
        next_recovery_step(&record, &body, chain.now, |_| None).unwrap(),
        RecoveryStep::Claim(RecoveryUnlock::Share)
    );
    let settled = f
        .signer
        .recovery_claim(
            &published,
            left,
            &body,
            RecoveryUnlock::Share,
            wallet(),
            FEE,
            vec![],
            vec![],
            &chain,
        )
        .await
        .expect("then the share");
    assert_eq!(capacity_to(&settled, &wallet()), 350 * S - FEE);
    assert_eq!(
        next_recovery_step(
            &record,
            &settlement_after(&body, 0xfe).unwrap(),
            chain.now,
            |_| None
        )
        .unwrap(),
        RecoveryStep::Done
    );
}

#[tokio::test]
async fn a_payment_to_us_is_claimed_with_its_preimage_then_the_share() {
    let f = with_payment(true).await;
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let record = f.signer.published_record(&published).await.unwrap();
    let body = initial_settlement(&record);
    let mut chain = Chain::with(&published);
    let cell = OutPoint::new(published.calc_tx_hash(), 0);
    let hash = f.terms(true).payment_hash;
    let ours = |h: &fiber_types::Hash256| (*h == hash).then_some([9u8; 32]);
    // Without the preimage it is not ours to take, and the share waits beside it.
    assert!(matches!(
        next_recovery_step(&record, &body, chain.now, |_| None).unwrap(),
        RecoveryStep::Wait { .. }
    ));
    let RecoveryStep::Claim(unlock) = next_recovery_step(&record, &body, chain.now, ours).unwrap()
    else {
        panic!("expected the payment first");
    };
    assert_eq!(
        unlock,
        RecoveryUnlock::Tlc {
            index: 0,
            preimage: Some([9; 32])
        }
    );
    // Alone, 50 CKB less the fee cannot pay out into a cell of its own.
    let error = f
        .signer
        .recovery_claim(
            &published,
            cell.clone(),
            &body,
            unlock.clone(),
            wallet(),
            FEE,
            vec![],
            vec![],
            &chain,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("too small"), "{error}");
    let wallet_cell = chain.add_cell(wallet(), 100 * S);
    let claimed = f
        .signer
        .recovery_claim(
            &published,
            cell,
            &body,
            unlock,
            wallet(),
            FEE,
            vec![CellInput::new(wallet_cell, 0)],
            vec![],
            &chain,
        )
        .await
        .expect("the payment is claimed with its preimage");
    assert_eq!(capacity_to(&claimed, &wallet()), 150 * S - FEE);
    let witness = claimed.witnesses().get(0).unwrap().raw_data();
    assert_eq!(&witness[witness.len() - 32..], &[9u8; 32]);

    chain.add_outputs(&claimed);
    let body = settlement_after(&body, 0).unwrap();
    assert_eq!(
        next_recovery_step(&record, &body, chain.now, ours).unwrap(),
        RecoveryStep::Claim(RecoveryUnlock::Share)
    );
    let settled = f
        .signer
        .recovery_claim(
            &published,
            OutPoint::new(claimed.calc_tx_hash(), 0),
            &body,
            RecoveryUnlock::Share,
            wallet(),
            FEE,
            vec![],
            vec![],
            &chain,
        )
        .await
        .expect("then the share");
    assert_eq!(capacity_to(&settled, &wallet()), 400 * S - FEE);
}

#[tokio::test]
async fn the_share_can_be_taken_now_beside_pending_payments() {
    let f = with_payment(false).await;
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let record = f.signer.published_record(&published).await.unwrap();
    let body = initial_settlement(&record);
    let chain = Chain::with(&published);
    let cell = OutPoint::new(published.calc_tx_hash(), 0);
    // What taking the share now leaves at risk: our payment, not yet expired.
    assert_eq!(
        share_now(&record, &body, chain.now).unwrap(),
        Some(50 * u128::from(S))
    );
    let claim = |unlock| {
        f.signer.recovery_claim(
            &published,
            cell.clone(),
            &body,
            unlock,
            wallet(),
            FEE,
            vec![],
            vec![],
            &chain,
        )
    };
    let error = claim(RecoveryUnlock::Share).await.unwrap_err();
    assert!(error.to_string().contains("unexpired"), "{error}");
    let taken = claim(RecoveryUnlock::ShareNow)
        .await
        .expect("the person's choice");
    assert_eq!(capacity_to(&taken, &wallet()), 350 * S - FEE);
    // Once the payment expired nothing waits on it any more.
    assert_eq!(share_now(&record, &body, 25_000).unwrap(), None);
}

#[tokio::test]
async fn a_sponsor_adds_the_cell_a_claim_needs() {
    let f = with_payment(true).await;
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let record = f.signer.published_record(&published).await.unwrap();
    let body = initial_settlement(&record);
    let mut chain = Chain::with(&published);
    let sponsor = Script::new_builder()
        .code_hash([6; 32].pack())
        .hash_type(1u8)
        .args([8u8; 20].to_vec().pack())
        .build();
    let sponsor_cell = chain.add_cell(sponsor.clone(), 200 * S);
    let wallet_cell = chain.add_cell(wallet(), 100 * S);
    let unlock = RecoveryUnlock::Tlc {
        index: 0,
        preimage: Some([9; 32]),
    };
    let claim = |extra: Vec<OutPoint>| {
        f.signer.recovery_claim(
            &published,
            OutPoint::new(published.calc_tx_hash(), 0),
            &body,
            unlock.clone(),
            wallet(),
            FEE,
            extra.into_iter().map(|p| CellInput::new(p, 0)).collect(),
            vec![],
            &chain,
        )
    };
    let claimed = claim(vec![sponsor_cell.clone()])
        .await
        .expect("a sponsor's cell beside the claim");
    // The payout is a cell of its own; the sponsor gave what it lacked and the fee.
    let paid = capacity_to(&claimed, &wallet());
    let back = capacity_to(&claimed, &sponsor);
    assert_eq!(paid + back, 50 * S + 200 * S - FEE);
    assert!(back > 0 && back <= 200 * S - FEE);
    assert_eq!(
        paid,
        CellOutput::new_builder()
            .lock(wallet())
            .build()
            .occupied_capacity(ckb_types::core::Capacity::zero())
            .unwrap()
            .as_u64()
    );
    // Cells of two locks beside one claim are refused.
    let error = claim(vec![sponsor_cell, wallet_cell]).await.unwrap_err();
    assert!(error.to_string().contains("one lock"), "{error}");
}

#[tokio::test]
async fn our_share_is_taken_from_a_commitment_the_peer_published() {
    let f = Fixture::scaled(false, S).await;
    f.sign(true, 0, f.opening()).await;
    let record = f
        .signer
        .recovery_records()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.reference.for_remote)
        .unwrap();
    let published = record.transaction.clone();
    assert!(f.signer.published_record(&published).await.is_err());
    let chain = Chain::with(&published);
    let body = initial_settlement(&record);
    assert_eq!(
        next_recovery_step(&record, &body, chain.now, |_| None).unwrap(),
        RecoveryStep::Claim(RecoveryUnlock::Share)
    );
    let taken = f
        .signer
        .recovery_claim(
            &published,
            OutPoint::new(published.calc_tx_hash(), 0),
            &body,
            RecoveryUnlock::Share,
            wallet(),
            FEE,
            vec![],
            vec![],
            &chain,
        )
        .await
        .expect("our share of the peer's commitment");
    assert_eq!(capacity_to(&taken, &wallet()), 400 * S - FEE);
    let witness = taken.witnesses().get(0).unwrap().raw_data();
    assert_eq!(witness[17 + body.len()], 0xff, "the second share is ours");
}

#[tokio::test]
async fn a_revoked_commitment_the_peer_published_is_taken_whole() {
    let f = Fixture::scaled(false, S).await;
    f.sign(true, 0, f.opening()).await;
    f.sign(true, 1, f.opening()).await;
    let (content, context) = f.revocation(true, 1).await;
    let prepared = f
        .signer
        .prepare_revocation(content, context, 100)
        .await
        .unwrap();
    f.signer.sign_revocation(prepared, 100).await.unwrap();
    let peer = |version| {
        let f = &f;
        async move {
            f.signer
                .recovery_records()
                .await
                .unwrap()
                .into_iter()
                .find(|r| r.reference.for_remote && r.reference.version == version)
                .unwrap()
                .transaction
        }
    };
    let revoked = peer(1).await;
    let current = peer(2).await;
    let mut chain = Chain::with(&revoked);
    chain.add_outputs(&current);
    let fee_cell = chain.add_cell(wallet(), 100 * S);
    // Control: the current commitment is not revoked, so there is no penalty.
    assert!(f.signer.peer_revocation(&current).await.unwrap().is_none());
    assert!(f
        .signer
        .penalty_claim(
            &current,
            FEE,
            vec![CellInput::new(fee_cell.clone(), 0)],
            vec![],
            &chain
        )
        .await
        .is_err());
    let penalty = f
        .signer
        .penalty_claim(
            &revoked,
            FEE,
            vec![CellInput::new(fee_cell, 0)],
            vec![],
            &chain,
        )
        .await
        .expect("the revoked commitment's cell is ours");
    let record = f.signer.peer_revocation(&revoked).await.unwrap().unwrap();
    let ChannelSigningContent::Musig2(content) = &record.content else {
        panic!()
    };
    let Musig2SignableContent::Revocation { output, .. } = &content.content else {
        panic!()
    };
    assert_eq!(penalty.raw().outputs().get(0).unwrap(), *output);
    assert_eq!(capacity_to(&penalty, &wallet()), 100 * S - FEE);
    let witness = penalty.witnesses().get(0).unwrap().raw_data();
    assert_eq!(witness.len(), 16 + 1 + 8 + 32 + 64);
    assert_eq!(witness[16], 0);
    let key: secp256k1::PublicKey = content.key_agg_ctx.aggregated_pubkey();
    let signature = musig2::CompactSignature::from_bytes(&witness[57..]).unwrap();
    musig2::verify_single(key, signature, content.content.signing_message())
        .expect("the witness carries the peer's revocation signature");
}

#[tokio::test]
async fn a_token_channel_share_is_paid_in_its_token() {
    let f = Fixture::scaled(true, S).await;
    f.sign(false, 0, f.opening()).await;
    let published = f.signer.latest_signed_commitment().await.unwrap();
    let chain = Chain::with(&published);
    let record = f.signer.published_record(&published).await.unwrap();
    let body = initial_settlement(&record);
    let cell = published.raw().outputs().get(0).unwrap();
    let data = published.raw().outputs_data().get(0).unwrap().raw_data();
    let terms = claim_terms(&record, &cell, &data, &body, &RecoveryUnlock::Share).unwrap();
    assert_eq!(terms.tokens, Some(400 * u128::from(S)));
    assert!(!terms.last);
    let taken = f
        .signer
        .settle_own_share(&published, wallet(), FEE, vec![], &chain)
        .await
        .expect("the token share");
    let (paid, paid_data) = taken
        .raw()
        .outputs()
        .into_iter()
        .zip(taken.raw().outputs_data())
        .find(|(o, _)| o.lock() == wallet())
        .unwrap();
    assert_eq!(paid.type_(), cell.type_());
    assert_eq!(
        u128::from_le_bytes(paid_data.raw_data().as_ref().try_into().unwrap()),
        400 * u128::from(S)
    );
    let left = taken.raw().outputs_data().get(0).unwrap().raw_data();
    assert_eq!(
        u128::from_le_bytes(left.as_ref().try_into().unwrap()),
        600 * u128::from(S)
    );
}
