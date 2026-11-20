//! Adapter from the core's hosted-delivery port to the LSP service actor.
//!
//! [`HostedDeliveryPort`] is the core-side trait; this is the only place that
//! knows the answers come from [`LspServiceMessage`] round-trips.

use std::sync::Arc;

use ractor::ActorRef;

use crate::fiber::delivery::{
    DeliveryDecision, HostedDeliveryPort, PaymentOutcomeDecision, PaymentOutcomeRequest,
    SettledPaymentOutcome, TrampolineForwardingRequest,
};
use crate::fiber_types::{Hash256, Pubkey};

use super::LspServiceMessage;

/// Upper bound on how long the core waits for a delivery decision.
/// Must exceed slow downstream RPC waits inside `LspService` (such as 10s dispatch calls).
const DELIVERY_CALL_TIMEOUT_MS: u64 = 15_000;

/// Ask the LSP service whether it takes a hosted trampoline payment, waiting `wait_ms`. Past that
/// the ask may still be in the service's mailbox and be taken; the service answers in order, so
/// what it did is asked after it, and only a payment it did not take fails (failing the upstream
/// payment at the timeout while the service went on to pay the tenant cost the LSP the amount).
pub(crate) async fn accept_trampoline_delivery_within(
    actor: &ActorRef<LspServiceMessage>,
    request: &TrampolineForwardingRequest,
    wait_ms: u64,
) -> Result<DeliveryDecision, String> {
    match ractor::call_t!(
        actor,
        |reply| LspServiceMessage::AcceptTrampolineDelivery(request.clone(), reply),
        wait_ms
    ) {
        Ok(decision) => decision,
        Err(error) => match ractor::call_t!(
            actor,
            |reply| LspServiceMessage::GetPaymentDelivery(request.payment_hash, reply),
            wait_ms.saturating_mul(4)
        ) {
            Ok(Ok(Some(delivery)))
                if delivery.key() == super::LspPaymentDeliveryKey::from_request(request) =>
            {
                Ok(DeliveryDecision::Buffered)
            }
            Ok(_) => Err(format!("LSP delivery service unavailable: {error}")),
            Err(again) => Err(format!(
                "LSP delivery service unavailable: {error}, then: {again}"
            )),
        },
    }
}

/// [`HostedDeliveryPort`] backed by the LSP service actor.
#[derive(Debug)]
pub struct LspDeliveryPort {
    actor: ActorRef<LspServiceMessage>,
}

impl LspDeliveryPort {
    /// Wrap the running LSP service actor as the core's delivery port.
    pub fn new(actor: ActorRef<LspServiceMessage>) -> Arc<Self> {
        Arc::new(Self { actor })
    }
}

#[async_trait::async_trait]
impl HostedDeliveryPort for LspDeliveryPort {
    async fn accept_trampoline_delivery(
        &self,
        request: TrampolineForwardingRequest,
    ) -> Result<DeliveryDecision, String> {
        accept_trampoline_delivery_within(&self.actor, &request, DELIVERY_CALL_TIMEOUT_MS).await
    }

    async fn decide_payment_outcome(
        &self,
        request: PaymentOutcomeRequest,
    ) -> Result<PaymentOutcomeDecision, String> {
        ractor::call_t!(
            self.actor,
            |reply| LspServiceMessage::PaymentOutcomeReady(request, reply),
            DELIVERY_CALL_TIMEOUT_MS
        )
        .map_err(|error| format!("LSP delivery service unavailable: {error}"))?
    }

    fn report_settled_payment(&self, outcome: SettledPaymentOutcome) {
        let _ = self
            .actor
            .send_message(LspServiceMessage::PaymentOutcomeSettled(outcome));
    }

    fn report_tenant_channel(&self, tenant_pubkey: Pubkey, channel_id: Hash256, online: bool) {
        let message = if online {
            LspServiceMessage::TenantChannelOnline(tenant_pubkey, channel_id)
        } else {
            LspServiceMessage::TenantChannelOffline(tenant_pubkey, channel_id)
        };
        let _ = self.actor.send_message(message);
    }
}
