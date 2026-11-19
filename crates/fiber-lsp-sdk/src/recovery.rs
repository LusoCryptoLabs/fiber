//! Leaving a channel without the peer. From a commitment on chain, the wallet claims what is its
//! own in the watchtower's order: each pending payment it can take (one paid to it, with the
//! preimage; one of its own, once expired), then its share last, since once the peer takes the
//! second share nothing protects what is left. Every claim passes `prepare_onchain` and
//! `sign_onchain`, and none needs a MuSig2 nonce, so a signer restored from a backup
//! (`RootSigner::mark_restored_from_backup`) can still take its funds out alone.

use ckb_types::{
    core::{Capacity, EpochNumberWithFraction, TransactionBuilder},
    packed::{Bytes, CellDep, CellInput, CellOutput, OutPoint, Script, Transaction},
    prelude::*,
};
use fiber_types::{settlement_data_to_witness, ChannelFeatures, Hash256};

use crate::{
    commitment::invalid, ChainVerifier, ChannelSignature, ChannelSigner, ChannelSigningContent,
    OnchainKeyPurpose, OnchainSigningContent, OnchainSpendAuthorization, RecoveryRecord,
    SignerError, SignerStore,
};

/// The witness prefix the commitment lock expects before its unlocks.
const PREFIX: [u8; 16] = [16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0];
/// A payment in the settlement data: 65 bytes and its full 32-byte payment hash.
const TLC_LEN: usize = 65 + ChannelFeatures::PAYMENT_HASH_LEN;
/// Both balances: each a 20-byte key hash and a 16-byte amount.
const BALANCES_LEN: usize = 72;

/// One claim on a commitment cell of ours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryUnlock {
    /// Our balance.
    Share,
    /// Our balance now, beside payments still pending: whoever takes the second share takes
    /// those too. The person's choice ([`share_now`] says what is at risk).
    ShareNow,
    /// A pending payment, by its place in the cell's settlement data: one paid to us, with its
    /// preimage, or one we paid, once expired.
    Tlc {
        /// Place of the payment in the settlement data the cell holds.
        index: usize,
        /// Preimage of a payment paid to us; None for one of ours taken back.
        preimage: Option<[u8; 32]>,
    },
}

/// What can be done next with a commitment cell of ours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryStep {
    /// This claim, now (its delay checked by the chain).
    Claim(RecoveryUnlock),
    /// Nothing yet; something may be claimed after this time (ms), when known.
    Wait {
        /// Earliest time (ms) at which something may be claimed.
        until_ms: Option<u64>,
    },
    /// Nothing of ours is left in it.
    Done,
}

/// The settlement data a commitment's cell starts with, hashed into its lock.
pub fn initial_settlement(record: &RecoveryRecord) -> Vec<u8> {
    settlement_data_to_witness(
        &record.settlement.data,
        record.reference.for_remote,
        record.settlement.local_settlement_key,
        record.settlement.remote_settlement_key,
    )
}

/// How many payments the settlement data holds, checked against its length.
fn payments(body: &[u8]) -> Result<usize, SignerError> {
    let count = usize::from(
        *body
            .first()
            .ok_or_else(|| invalid("empty settlement data"))?,
    );
    if body.len() != 1 + count * TLC_LEN + BALANCES_LEN {
        return Err(invalid("settlement data of the wrong length"));
    }
    Ok(count)
}

/// Offset of our balance in settlement data holding `count` payments.
fn our_balance(record: &RecoveryRecord, count: usize) -> usize {
    1 + count * TLC_LEN + if record.reference.for_remote { 36 } else { 0 }
}

/// The settlement data a commitment cell holds once `unlock_type` spent it: a balance zeroed
/// (0xFE the first, 0xFF the second) or a payment taken out, as `onchain::validate` computes it.
pub fn settlement_after(body: &[u8], unlock_type: u8) -> Result<Vec<u8>, SignerError> {
    let count = payments(body)?;
    let mut next = body.to_vec();
    if unlock_type >= 0xfe {
        let at = 1 + count * TLC_LEN + if unlock_type == 0xfe { 0 } else { 36 };
        next[at..at + 36].fill(0);
    } else {
        let index = usize::from(unlock_type);
        if index >= count {
            return Err(invalid("no such payment in the settlement data"));
        }
        next.drain(1 + index * TLC_LEN..1 + (index + 1) * TLC_LEN);
        next[0] -= 1;
    }
    Ok(next)
}

/// The payment at `index` of `body`, as the commitment recorded it, and whether it was paid to us.
fn payment<'a>(
    record: &'a RecoveryRecord,
    body: &[u8],
    index: usize,
) -> Result<(&'a fiber_types::SettlementTlc, bool), SignerError> {
    let initial = initial_settlement(record);
    let entry = body
        .get(1 + index * TLC_LEN..1 + (index + 1) * TLC_LEN)
        .ok_or_else(|| invalid("no such payment in the settlement data"))?;
    let original = initial[1..1 + usize::from(initial[0]) * TLC_LEN]
        .chunks_exact(TLC_LEN)
        .position(|o| o == entry)
        .ok_or_else(|| invalid("a payment the commitment did not record"))?;
    let tlc = &record.settlement.data.tlcs[original];
    Ok((tlc, tlc.tlc_id.is_received() == record.reference.for_remote))
}

/// What to claim next from a commitment cell of ours holding `body`, in the watchtower's order:
/// our payments first, one per transaction; the share once no payment of ours is left to come
/// and none is unexpired (the commitment lock leaves what remains unprotected after the second
/// share, and `onchain::validate` refuses a share beside an unexpired payment).
pub fn next_recovery_step(
    record: &RecoveryRecord,
    body: &[u8],
    now_ms: u64,
    preimage_of: impl Fn(&Hash256) -> Option<[u8; 32]>,
) -> Result<RecoveryStep, SignerError> {
    let count = payments(body)?;
    let mut ours_later: Option<u64> = None;
    let mut unexpired: Option<u64> = None;
    for index in 0..count {
        let (tlc, paid_to_us) = payment(record, body, index)?;
        let expired = now_ms / 1000 > tlc.expiry / 1000;
        if !expired {
            unexpired = Some(unexpired.map_or(tlc.expiry, |t| t.min(tlc.expiry)));
        }
        if paid_to_us {
            if let Some(preimage) = preimage_of(&tlc.payment_hash) {
                return Ok(RecoveryStep::Claim(RecoveryUnlock::Tlc {
                    index,
                    preimage: Some(preimage),
                }));
            }
        } else if expired {
            return Ok(RecoveryStep::Claim(RecoveryUnlock::Tlc {
                index,
                preimage: None,
            }));
        } else {
            ours_later = Some(ours_later.map_or(tlc.expiry, |t| t.min(tlc.expiry)));
        }
    }
    if let Some(expiry) = ours_later.or(unexpired) {
        return Ok(RecoveryStep::Wait {
            until_ms: Some(expiry / 1000 * 1000 + 1000),
        });
    }
    let ours = our_balance(record, count);
    if body[ours..ours + 20] == [0; 20] {
        return Ok(RecoveryStep::Done);
    }
    Ok(RecoveryStep::Claim(RecoveryUnlock::Share))
}

/// What taking our share now would leave at risk, when payments still pending keep the share
/// waiting (`next_recovery_step` says `Wait`): the payments of ours not yet expired, which go to
/// whoever takes the second share. None when our share is not waiting on payments, or is gone.
pub fn share_now(
    record: &RecoveryRecord,
    body: &[u8],
    now_ms: u64,
) -> Result<Option<u128>, SignerError> {
    let count = payments(body)?;
    let ours = our_balance(record, count);
    if body[ours..ours + 20] == [0; 20] {
        return Ok(None);
    }
    let mut waiting = false;
    let mut at_risk = 0u128;
    for index in 0..count {
        let (tlc, paid_to_us) = payment(record, body, index)?;
        if now_ms / 1000 > tlc.expiry / 1000 {
            continue;
        }
        waiting = true;
        if !paid_to_us {
            at_risk = at_risk
                .checked_add(tlc.payment_amount)
                .ok_or_else(|| invalid("amount overflow"))?;
        }
    }
    Ok(waiting.then_some(at_risk))
}

/// The `since` a first spend of a commitment cell takes: `fraction` thirds of its delay, as a
/// relative epoch, rounded up so it is never below what the commitment lock requires.
fn relative_delay(args: &[u8], fraction: u64) -> Result<u64, SignerError> {
    let value = u64::from_le_bytes(
        args.get(20..28)
            .ok_or_else(|| invalid("missing commitment delay"))?
            .try_into()
            .map_err(|_| invalid("missing commitment delay"))?,
    );
    let delay = EpochNumberWithFraction::from_full_value(value & 0x00ff_ffff_ffff_ffff);
    let units = delay
        .number()
        .checked_mul(delay.length())
        .and_then(|u| u.checked_add(delay.index()))
        .ok_or_else(|| invalid("delay overflow"))?;
    let numerator = units
        .checked_mul(fraction)
        .ok_or_else(|| invalid("delay overflow"))?;
    let denominator = delay
        .length()
        .checked_mul(3)
        .filter(|d| *d > 0)
        .ok_or_else(|| invalid("invalid delay"))?;
    // An epoch fraction holds at most 16 bits; keep the length small and round the index up.
    let length = if denominator > 1800 {
        denominator / (denominator / 1800 + 1)
    } else {
        denominator
    };
    let mut number = numerator / denominator;
    let mut index = (numerator % denominator)
        .checked_mul(length)
        .ok_or_else(|| invalid("delay overflow"))?
        .div_ceil(denominator);
    if index == length {
        number += 1;
        index = 0;
    }
    let epoch = EpochNumberWithFraction::new(number, index, length);
    Ok(0xa000_0000_0000_0000 | epoch.full_value())
}

/// Searched states stop here: 2^n subsets of n pending payments, four balance states each.
const MAX_SEARCHED: usize = 12;

/// The settlement data a cell in our commitment's line holds, found from its lock's `args`: the
/// signed snapshot with some payments taken out and some balances zeroed, as claims leave it,
/// whoever made them. Searched rather than read from the spender's witness, so nothing the peer
/// wrote is trusted; refused past `MAX_SEARCHED` pending payments.
pub fn settlement_of(record: &RecoveryRecord, args: &[u8]) -> Result<Vec<u8>, SignerError> {
    let original = record
        .transaction
        .raw()
        .outputs()
        .get(0)
        .ok_or_else(|| invalid("missing original output"))?
        .lock()
        .args()
        .raw_data();
    ChannelFeatures::from_lock_args(&original).map_err(|e| invalid(&e))?;
    if args.len() != original.len() || args[..36] != original[..36] || args[57..] != original[57..]
    {
        return Err(invalid("not a cell of this commitment"));
    }
    let initial = initial_settlement(record);
    let count = payments(&initial)?;
    if count > MAX_SEARCHED {
        return Err(invalid("too many pending payments to search"));
    }
    let tlcs: Vec<_> = initial[1..1 + count * TLC_LEN]
        .chunks_exact(TLC_LEN)
        .collect();
    let balances = &initial[1 + count * TLC_LEN..];
    for kept in (0..1usize << count).rev() {
        let mut body = vec![kept.count_ones() as u8];
        for (i, tlc) in tlcs.iter().enumerate() {
            if kept >> i & 1 == 1 {
                body.extend_from_slice(tlc);
            }
        }
        for zeroed in 0..4u8 {
            let mut candidate = body.clone();
            for (bit, at) in [(1u8, 0usize), (2, 36)] {
                if zeroed & bit == 0 {
                    candidate.extend_from_slice(&balances[at..at + 36]);
                } else {
                    candidate.extend_from_slice(&[0; 36]);
                }
            }
            if fiber_types::blake2b_hash_with_salt(&candidate, &[])[..20] == args[36..56] {
                return Ok(candidate);
            }
        }
    }
    Err(invalid("the cell holds no state this commitment can reach"))
}

/// What one claim takes, for the wallet to prepare it before anything is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimTerms {
    /// The commitment input's `since`: its share of the delay, or nothing on a descendant.
    pub since: u64,
    /// The CKB the cell pays out, before the fee. In a token channel the CKB that goes with the
    /// tokens: none for a payment, and for a share what the cell holds beyond what the cell left
    /// behind needs (the whole cell for the last share).
    pub payout: u64,
    /// In a token channel, the tokens the cell pays out; None in a CKB channel.
    pub tokens: Option<u128>,
    /// For a payment of ours taken back: the absolute time a wallet cell beside it must carry.
    pub wallet_since: Option<u64>,
    /// Nothing is left in the cell after this claim.
    pub last: bool,
}

/// The terms of `unlock` on a cell of our commitment's line holding `body`; `data` is the cell's
/// own data (a token channel's cell holds its token amount there).
pub fn claim_terms(
    record: &RecoveryRecord,
    cell: &CellOutput,
    data: &[u8],
    body: &[u8],
    unlock: &RecoveryUnlock,
) -> Result<ClaimTerms, SignerError> {
    claim_parts(record, cell, data, body, unlock).map(|(terms, ..)| terms)
}

/// The tokens a commitment cell holds: its whole data, 16 bytes little endian, as the commitment
/// lock and `onchain::validate` read it. None for a cell of plain CKB, which holds no data.
fn cell_tokens(cell: &CellOutput, data: &[u8]) -> Result<Option<u128>, SignerError> {
    if cell.type_().to_opt().is_none() {
        if !data.is_empty() {
            return Err(invalid("unexpected plain CKB input data"));
        }
        return Ok(None);
    }
    let amount: [u8; 16] = data
        .try_into()
        .map_err(|_| invalid("a token cell must hold its amount in 16 bytes"))?;
    Ok(Some(u128::from_le_bytes(amount)))
}

fn claim_parts(
    record: &RecoveryRecord,
    cell: &CellOutput,
    data: &[u8],
    body: &[u8],
    unlock: &RecoveryUnlock,
) -> Result<(ClaimTerms, u8, OnchainKeyPurpose), SignerError> {
    let held = cell_tokens(cell, data)?;
    let args = cell.lock().args().raw_data();
    ChannelFeatures::from_lock_args(&args).map_err(|e| invalid(&e))?;
    let original = record
        .transaction
        .raw()
        .outputs()
        .get(0)
        .ok_or_else(|| invalid("missing original output"))?
        .lock()
        .args()
        .raw_data();
    if args.len() != original.len()
        || args[..36] != original[..36]
        || args[57..] != original[57..]
        || fiber_types::blake2b_hash_with_salt(body, &[])[..20] != args[36..56]
    {
        return Err(invalid("the cell does not hold this settlement data"));
    }
    let count = payments(body)?;
    let balances = 1 + count * TLC_LEN;
    let theirs = if record.reference.for_remote { 0 } else { 36 };
    let capacity: u64 = cell.capacity().unpack();
    let mut last = false;
    let mut wallet_since = None;
    let (unlock_type, amount, fraction, key_purpose) = match unlock {
        RecoveryUnlock::Share | RecoveryUnlock::ShareNow => {
            let at = our_balance(record, count);
            if body[at..at + 20] == [0; 20] {
                return Err(invalid("our share is already taken"));
            }
            last = body[balances + theirs..balances + theirs + 20] == [0; 20];
            // The last share takes the whole cell, which the lock no longer checks.
            let share = match (last, held) {
                (true, Some(tokens)) => tokens,
                (true, None) => u128::from(capacity),
                (false, _) => u128::from_le_bytes(
                    body[at + 20..at + 36]
                        .try_into()
                        .map_err(|_| invalid("invalid share"))?,
                ),
            };
            let t = if record.reference.for_remote {
                0xff
            } else {
                0xfe
            };
            (t, share, 3u64, OnchainKeyPurpose::Settlement)
        }
        RecoveryUnlock::Tlc { index, preimage } => {
            let (tlc, paid_to_us) = payment(record, body, *index)?;
            if paid_to_us != preimage.is_some() {
                return Err(invalid(if paid_to_us {
                    "a payment to us is claimed with its preimage"
                } else {
                    "a payment of ours is taken back without a preimage"
                }));
            }
            if !paid_to_us {
                wallet_since = Some(0x4000_0000_0000_0000 | (tlc.expiry / 1000 + 1));
            }
            let commitment_number = tlc
                .local_key_commitment_number
                .ok_or_else(|| invalid("missing TLC derivation"))?;
            (
                u8::try_from(*index).map_err(|_| invalid("payment index overflow"))?,
                tlc.payment_amount,
                if paid_to_us { 1 } else { 2 },
                OnchainKeyPurpose::Tlc { commitment_number },
            )
        }
    };
    let (payout, tokens) = match held {
        None => (
            u64::try_from(amount).map_err(|_| invalid("claim overflow"))?,
            None,
        ),
        Some(tokens) => {
            if amount > tokens {
                return Err(invalid("claim exceeds the cell's tokens"));
            }
            // The commitment lock keeps a payment's cell at its CKB, and lets a share take the CKB
            // beyond what the cell left behind holds at the least (`onchain::validate` the same).
            let ckb = if last {
                capacity
            } else if unlock_type >= 0xfe {
                let kept = cell
                    .occupied_capacity(
                        Capacity::bytes(16).map_err(|_| invalid("capacity overflow"))?,
                    )
                    .map_err(|_| invalid("capacity overflow"))?
                    .as_u64();
                capacity
                    .checked_sub(kept)
                    .ok_or_else(|| invalid("the cell holds less CKB than it needs"))?
            } else {
                0
            };
            (ckb, Some(amount))
        }
    };
    let terms = ClaimTerms {
        since: if args[56] == 0 {
            relative_delay(&args, fraction)?
        } else {
            0
        },
        payout,
        tokens,
        wallet_since,
        last,
    };
    Ok((terms, unlock_type, key_purpose))
}

/// The 36 lock args a revocation signed: the lane's key, the delay and the revoked version.
fn revocation_lock_args(record: &crate::RevocationRecord) -> Option<&[u8]> {
    let ChannelSigningContent::Musig2(content) = &record.content else {
        return None;
    };
    let fiber_types::Musig2SignableContent::Revocation {
        commitment_lock_script_args,
        ..
    } = &content.content
    else {
        return None;
    };
    Some(commitment_lock_script_args.as_slice())
}

/// Whether a revocation that signed `signed` takes a commitment cell locked with `args`: the same
/// key and delay, and a version not above the signed one, as the commitment lock checks it.
fn takes(signed: &[u8], args: &[u8]) -> bool {
    signed.len() == 36
        && args.len() >= 36
        && signed[..28] == args[..28]
        && u64::from_be_bytes(args[28..36].try_into().expect("8 bytes"))
            <= u64::from_be_bytes(signed[28..36].try_into().expect("8 bytes"))
}

fn occupied(lock: &Script) -> Result<u64, SignerError> {
    CellOutput::new_builder()
        .lock(lock.clone())
        .build()
        .occupied_capacity(Capacity::zero())
        .map(|c| c.as_u64())
        .map_err(|_| invalid("capacity overflow"))
}

impl<S: SignerStore> ChannelSigner<S> {
    /// Our latest commitment the peer signed, with its funding witness. Published with the
    /// funding lock's cell deps added, it closes the channel on chain with nothing more from the
    /// peer. The newest complete one is current: an older one is revoked only once a newer one is
    /// complete ("replacement commitment is not recoverable" in `commitment.rs`). Needs no
    /// nonce, so it works on a signer restored from a backup.
    pub async fn latest_signed_commitment(&self) -> Result<Transaction, SignerError> {
        let records = self.recovery_records().await?;
        let record = records
            .iter()
            .filter(|r| !r.reference.for_remote && r.complete_signature.is_some())
            .max_by_key(|r| r.reference.version)
            .ok_or_else(|| invalid("no commitment of ours is signed by the peer yet"))?;
        let ChannelSigningContent::Musig2(content) = &record.content else {
            return Err(invalid("expected a MuSig2 commitment"));
        };
        let signature = record
            .complete_signature
            .ok_or_else(|| invalid("missing complete signature"))?;
        let key = content
            .key_agg_ctx
            .aggregated_pubkey::<musig2::secp::Point>()
            .serialize_xonly();
        let witness = fiber_types::channel_v2_validation::canonical_funding_witness(key, signature);
        Ok(record
            .transaction
            .clone()
            .as_builder()
            .witnesses(vec![witness[..].pack()].pack())
            .build())
    }

    /// The record of `published`, a commitment of ours as it went on chain.
    pub async fn published_record(
        &self,
        published: &Transaction,
    ) -> Result<RecoveryRecord, SignerError> {
        // Cell deps added to publish it change its hash but not the message both signed.
        let hash = Hash256::from(fiber_types::compute_tx_message(published));
        self.recovery_records()
            .await?
            .into_iter()
            .find(|r| !r.reference.for_remote && r.reference.tx_hash == hash)
            .ok_or_else(|| invalid("not a commitment of ours"))
    }

    /// The record of `published`, a commitment the peer sent on chain with its own copy of a
    /// state we signed: our share and payments are in it, under its lock, and `recovery_claim`
    /// takes them as from ours (the lane decides which side is which).
    pub async fn peer_published_record(
        &self,
        published: &Transaction,
    ) -> Result<RecoveryRecord, SignerError> {
        // Cell deps added to publish it change its hash but not the message both signed.
        let hash = Hash256::from(fiber_types::compute_tx_message(published));
        self.recovery_records()
            .await?
            .into_iter()
            .find(|r| r.reference.for_remote && r.reference.tx_hash == hash)
            .ok_or_else(|| invalid("not a commitment of the peer's"))
    }

    /// The revocation the peer signed that takes `published`, a commitment of its own it had
    /// revoked: the newest one with its complete signature. The commitment lock refuses a
    /// revocation only for a cell whose version is above the one it signs, and the message it
    /// checks holds the cell's first 28 lock args (the lane's key and the delay) and the output,
    /// which are the same for every commitment of the lane. So the newest revocation takes any
    /// older commitment of the peer's.
    pub async fn peer_revocation(
        &self,
        published: &Transaction,
    ) -> Result<Option<crate::RevocationRecord>, SignerError> {
        let Some(output) = published.raw().outputs().get(0) else {
            return Ok(None);
        };
        let lock = output.lock();
        let expected = self.approved_commitment_lock().await?;
        if lock.code_hash() != expected.code_hash() || lock.hash_type() != expected.hash_type() {
            return Ok(None);
        }
        let args = lock.args().raw_data();
        Ok(self
            .revocation_records()
            .await?
            .into_iter()
            .filter(|r| r.context.revoked.for_remote && r.signature.is_some())
            .filter(|r| revocation_lock_args(r).is_some_and(|signed| takes(signed, &args)))
            .max_by_key(|r| r.context.revoked.version))
    }

    /// The penalty for `published`, a commitment the peer had revoked and sent on chain anyway:
    /// the whole of its cell goes to our shutdown script with no delay, as the peer's revocation
    /// signed it. `extra_inputs` are plain cells of a wallet that pay `fee`, their change back to
    /// the first one's lock; their witnesses are left empty for the wallet to sign. Checked
    /// against `chain`. Needs no signature from this signer.
    pub async fn penalty_claim<C: ChainVerifier>(
        &self,
        published: &Transaction,
        fee: u64,
        extra_inputs: Vec<CellInput>,
        cell_deps: Vec<CellDep>,
        chain: &C,
    ) -> Result<Transaction, SignerError> {
        let record = self
            .peer_revocation(published)
            .await?
            .ok_or_else(|| invalid("not a commitment the peer revoked"))?;
        let ChannelSigningContent::Musig2(content) = &record.content else {
            return Err(invalid("expected a MuSig2 revocation"));
        };
        let fiber_types::Musig2SignableContent::Revocation {
            output,
            output_data,
            commitment_lock_script_args,
        } = &content.content
        else {
            return Err(invalid("expected a revocation payload"));
        };
        let signature = record
            .signature
            .ok_or_else(|| invalid("the revocation has no complete signature"))?;
        let commitment = OutPoint::new(published.calc_tx_hash(), 0);
        let cell = chain.live_cell(&commitment).await?;
        let args = cell.output.lock().args().raw_data();
        if !takes(commitment_lock_script_args, &args) {
            return Err(invalid(
                "the cell is not a commitment this revocation takes",
            ));
        }
        let mut paid = 0u64;
        let mut change_lock = None;
        for input in &extra_inputs {
            let helper = chain.live_cell(&input.previous_output()).await?;
            if helper.output.type_().is_some() || !helper.data.is_empty() {
                return Err(invalid("a fee cell must hold plain CKB"));
            }
            change_lock.get_or_insert(helper.output.lock());
            paid = paid
                .checked_add(helper.output.capacity().unpack())
                .ok_or_else(|| invalid("capacity overflow"))?;
        }
        let change_lock =
            change_lock.ok_or_else(|| invalid("the penalty needs a wallet cell for its fee"))?;
        let left = paid
            .checked_sub(fee)
            .filter(|left| *left >= occupied(&change_lock).unwrap_or(u64::MAX))
            .ok_or_else(|| invalid("the wallet cell is too small for the fee and its change"))?;
        let x_only = content
            .key_agg_ctx
            .aggregated_pubkey::<musig2::secp::Point>()
            .serialize_xonly();
        // The lock checks the revocation against the key whose hash its args start with.
        if fiber_types::blake2b_hash_with_salt(&x_only, &[])[..20] != args[..20] {
            return Err(invalid("the revocation's key is not the commitment's"));
        }
        let mut witness = PREFIX.to_vec();
        witness.push(0x00);
        // The version the revocation signed, which may be above the cell's own.
        witness.extend_from_slice(&commitment_lock_script_args[28..36]);
        witness.extend_from_slice(&x_only);
        witness.extend_from_slice(&signature.serialize());
        // The revocation carries its output data as packed Bytes, as the peer signed them.
        let output_data = Bytes::from_slice(output_data)
            .map_err(|_| invalid("the revocation's output data is not packed bytes"))?;
        let mut builder = TransactionBuilder::default()
            .cell_deps(cell_deps)
            .input(CellInput::new(commitment, 0))
            .inputs(extra_inputs.clone())
            .output(output.clone())
            .output_data(output_data)
            .output(
                CellOutput::new_builder()
                    .lock(change_lock)
                    .capacity(left)
                    .build(),
            )
            .output_data(Bytes::default())
            .witness(witness.pack());
        for _ in &extra_inputs {
            builder = builder.witness(Bytes::default());
        }
        Ok(builder.build().data())
    }

    /// Settle our share of `published`, a commitment of ours on chain (`latest_signed_commitment`
    /// with its cell deps), once its delay has passed and no payment is pending in it: our
    /// balance to `destination` less `fee`. A wrapper over `recovery_claim` on the commitment's
    /// own cell.
    pub async fn settle_own_share<C: ChainVerifier>(
        &self,
        published: &Transaction,
        destination: Script,
        fee: u64,
        cell_deps: Vec<CellDep>,
        chain: &C,
    ) -> Result<Transaction, SignerError> {
        let record = self.published_record(published).await?;
        let body = initial_settlement(&record);
        if payments(&body)? != 0 {
            return Err(invalid(
                "payments are still pending in the commitment; they settle first",
            ));
        }
        self.recovery_claim(
            published,
            OutPoint::new(published.calc_tx_hash(), 0),
            &body,
            RecoveryUnlock::Share,
            destination,
            fee,
            vec![],
            cell_deps,
            chain,
        )
        .await
    }

    /// Build and sign one claim of ours on a commitment cell: `live` is the cell (`published`'s
    /// output, or a descendant of it) and `body` the settlement data it holds, whose hash its lock
    /// carries ([`settlement_of`] finds it). `published` may be a commitment of ours or one of the
    /// peer's that holds a state we signed. It pays to `destination` less `fee`.
    ///
    /// `extra_inputs` are plain CKB cells beside it, all under one lock. Cells locked by
    /// `destination` are the wallet's own and go back to it whole. Cells of another lock are a
    /// fee sponsor's: the sponsor pays the fee and whatever the payout lacks for a cell of its
    /// own, and takes the rest back as change. A payment of ours taken back once expired needs
    /// one whose `since` is an absolute timestamp past its expiry ([`ClaimTerms::wallet_since`]),
    /// which the commitment input cannot carry. Their witnesses are left empty, for their wallets
    /// to sign after. Checked against `chain` before signing; nothing from the peer.
    #[allow(clippy::too_many_arguments)]
    pub async fn recovery_claim<C: ChainVerifier>(
        &self,
        published: &Transaction,
        live: OutPoint,
        body: &[u8],
        unlock: RecoveryUnlock,
        destination: Script,
        fee: u64,
        extra_inputs: Vec<CellInput>,
        cell_deps: Vec<CellDep>,
        chain: &C,
    ) -> Result<Transaction, SignerError> {
        let record = match self.published_record(published).await {
            Ok(record) => record,
            Err(_) => self.peer_published_record(published).await?,
        };
        let cell = chain.live_cell(&live).await?;
        let (terms, unlock_type, key_purpose) =
            claim_parts(&record, &cell.output, &cell.data, body, &unlock)?;
        let ClaimTerms {
            since,
            payout,
            tokens,
            last: last_party,
            ..
        } = terms;
        // In a token channel the payout is a cell of the channel's token under `destination`, its
        // amount in its data, and what stays behind keeps the rest of the tokens.
        let token_type = cell.output.type_();
        let held = cell_tokens(&cell.output, &cell.data)?;
        let args = cell.output.lock().args().raw_data();
        let capacity: u64 = cell.output.capacity().unpack();
        let preimage = match &unlock {
            RecoveryUnlock::Tlc {
                preimage: Some(preimage),
                ..
            } => Some(*preimage),
            _ => None,
        };
        let mut extra_lock: Option<Script> = None;
        let mut extra_total = 0u64;
        for input in &extra_inputs {
            let helper = chain.live_cell(&input.previous_output()).await?;
            if helper.output.type_().is_some() || !helper.data.is_empty() {
                return Err(invalid("an extra cell must hold plain CKB"));
            }
            let lock = helper.output.lock();
            match &extra_lock {
                Some(first) if *first != lock => {
                    return Err(invalid("extra cells must share one lock"));
                }
                Some(_) => {}
                None => extra_lock = Some(lock),
            }
            extra_total = extra_total
                .checked_add(helper.output.capacity().unpack())
                .ok_or_else(|| invalid("capacity overflow"))?;
        }
        let sponsor = extra_lock.filter(|lock| *lock != destination);
        let paid_data = tokens.map(|t| t.to_le_bytes().to_vec()).unwrap_or_default();
        let paid_least = CellOutput::new_builder()
            .lock(destination.clone())
            .type_(token_type.clone())
            .build()
            .occupied_capacity(
                Capacity::bytes(paid_data.len()).map_err(|_| invalid("capacity overflow"))?,
            )
            .map_err(|_| invalid("capacity overflow"))?
            .as_u64();
        let needed = paid_least
            .checked_add(fee)
            .ok_or_else(|| invalid("capacity overflow"))?;
        let mut base = payout;
        let mut change = None;
        match &sponsor {
            None => {
                base = base
                    .checked_add(extra_total)
                    .ok_or_else(|| invalid("capacity overflow"))?;
            }
            Some(lock) => {
                // The sponsor pays the fee and what the payout lacks for a cell of its own; its
                // change may not exceed what it put in less the fee (`onchain::validate`).
                let mut give = needed.saturating_sub(payout).max(fee).min(extra_total);
                let mut left = extra_total - give;
                // Change too small for a cell of its own goes with the payout instead.
                if left > 0 && left < occupied(lock)? {
                    give = extra_total;
                    left = 0;
                }
                base = base
                    .checked_add(give)
                    .ok_or_else(|| invalid("capacity overflow"))?;
                if left > 0 {
                    change = Some(
                        CellOutput::new_builder()
                            .capacity(left)
                            .lock(lock.clone())
                            .build(),
                    );
                }
            }
        }
        if base < needed {
            return Err(invalid(
                "the claim is too small to pay out on its own: add a wallet cell",
            ));
        }
        let paid = CellOutput::new_builder()
            .capacity(base - fee)
            .lock(destination.clone())
            .type_(token_type)
            .build();
        let mut builder = TransactionBuilder::default()
            .cell_deps(cell_deps.clone())
            .input(CellInput::new(live, since))
            .inputs(extra_inputs.clone());
        if !last_party {
            let next = settlement_after(body, unlock_type)?;
            let mut next_args = args[..36].to_vec();
            next_args.extend_from_slice(&fiber_types::blake2b_hash_with_salt(&next, &[])[..20]);
            next_args.push(1);
            // The features byte stays on the cell the claim leaves.
            next_args.extend_from_slice(&args[57..]);
            let kept_data = match (held, tokens) {
                (Some(held), Some(taken)) => held
                    .checked_sub(taken)
                    .ok_or_else(|| invalid("claim exceeds the cell's tokens"))?
                    .to_le_bytes()
                    .to_vec(),
                _ => Vec::new(),
            };
            builder = builder
                .output(
                    cell.output
                        .clone()
                        .as_builder()
                        .lock(
                            cell.output
                                .lock()
                                .as_builder()
                                .args(next_args.pack())
                                .build(),
                        )
                        .capacity(
                            capacity
                                .checked_sub(payout)
                                .ok_or_else(|| invalid("claim exceeds the cell"))?,
                        )
                        .build(),
                )
                .output_data(kept_data.pack());
        }
        let mut witness = PREFIX.to_vec();
        witness.push(1);
        witness.extend_from_slice(body);
        witness.extend_from_slice(&[unlock_type, u8::from(preimage.is_some())]);
        let signature_at = witness.len();
        witness.extend_from_slice(&[0; 65]);
        if let Some(preimage) = preimage {
            witness.extend_from_slice(&preimage);
        }
        let mut builder = builder
            .output(paid)
            .output_data(paid_data.pack())
            .witness(witness.pack());
        if let Some(change) = change {
            builder = builder.output(change).output_data(Bytes::default());
        }
        for _ in &extra_inputs {
            builder = builder.witness(Bytes::default());
        }
        let tx = builder.build().data();
        let prepared = self
            .prepare_onchain(
                OnchainSigningContent {
                    key_purpose,
                    transaction: tx.clone(),
                },
                OnchainSpendAuthorization {
                    source: record.reference.clone(),
                    destination,
                    fee_sponsor_lock: sponsor,
                    fee,
                    additional_inputs: extra_inputs
                        .iter()
                        .map(|input| input.previous_output())
                        .collect(),
                    cell_deps,
                    leave_unexpired_payments: unlock == RecoveryUnlock::ShareNow,
                },
                chain,
            )
            .await?;
        let ChannelSignature::Onchain(signature) = self.sign_onchain(prepared, chain).await? else {
            return Err(invalid("expected an on-chain signature"));
        };
        witness[signature_at..signature_at + 65].copy_from_slice(&signature.signature);
        let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().collect();
        witnesses[0] = witness.pack();
        Ok(tx.as_builder().witnesses(witnesses.pack()).build())
    }
}
