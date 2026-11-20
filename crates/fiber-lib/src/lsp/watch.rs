use tracing::warn;

use crate::fiber::channel::ChannelActorStateStore;
use crate::fiber_types::{Hash256, SettlementData};
use crate::store::{NodeNamespace, Store};
use crate::watchtower::WatchtowerStore;

use super::{tenant_watchtower_node_id, HostedTenantRecord};

/// Create the host watchtower row for a hosted private channel if it is missing.
///
/// Existing rows are left unchanged so later revocation and signer state survive
/// a repeated ChannelOnline. Evicting the tenant runtime must not call this with
/// a remove.
pub fn ensure_hosted_watch_channel(
    events: &crate::signing::SigningEvents,
    store: &Store,
    tenant: &HostedTenantRecord,
    channel_id: Hash256,
) -> Result<(), String> {
    let node_id = tenant_watchtower_node_id(&tenant.tenant_pubkey);
    if let Some(existing) = store.get_watch_channel(&node_id, &channel_id) {
        // The tenant runtime's channel events may have made the row first, with no payout lock:
        // the watchtower then settles the tenant's share to the LSP's own lock, which the tenant's
        // signer refuses. The row takes the tenant's shutdown script once, as a row made here has.
        if existing.payout_lock_script.is_none() {
            let tenant_store =
                store.namespaced(NodeNamespace::hosted_tenant(tenant.tenant_id.as_str()));
            if let Some(state) = tenant_store.get_channel_actor_state(&channel_id) {
                store.fill_watch_channel_payout_lock_script(
                    &node_id,
                    &channel_id,
                    state.get_local_shutdown_script(),
                );
            }
        }
        return Ok(());
    }

    let tenant_store = store.namespaced(NodeNamespace::hosted_tenant(tenant.tenant_id.as_str()));
    if let Some(state) = tenant_store.get_channel_actor_state(&channel_id) {
        let snapshot = state.hosted_watch_channel_snapshot()?;
        let signing_scope = events.watchtower(&node_id);
        let signing_update = signing_scope.prepare_created(channel_id);
        store.insert_watch_channel(
            node_id,
            channel_id,
            snapshot.funding_udt_type_script,
            snapshot.keys,
            snapshot.settlement_data,
            snapshot.channel_features,
            snapshot.payout_lock_script,
        );
        signing_update.publish();
        return Ok(());
    }

    let Some(state) = store.get_channel_actor_state(&channel_id) else {
        warn!(
            tenant_id = %tenant.tenant_id,
            %channel_id,
            "Cannot ensure hosted watch: channel state is not in the host store"
        );
        return Ok(());
    };
    let snapshot = state.hosted_watch_channel_snapshot()?;
    if !snapshot.settlement_data.tlcs.is_empty() {
        warn!(
            tenant_id = %tenant.tenant_id,
            %channel_id,
            "Cannot invert a Public T settlement that still has pending TLCs"
        );
        return Ok(());
    }
    let signing_scope = events.watchtower(&node_id);
    let signing_update = signing_scope.prepare_created(channel_id);
    store.insert_watch_channel(
        node_id.clone(),
        channel_id,
        snapshot.funding_udt_type_script,
        // Public T watches this channel from the other side and never holds the
        // settlement secret.
        snapshot.keys.inverted(),
        invert_empty_settlement(snapshot.settlement_data),
        snapshot.channel_features,
        snapshot.remote_payout_lock_script,
    );
    signing_update.publish();
    Ok(())
}

fn invert_empty_settlement(data: SettlementData) -> SettlementData {
    SettlementData {
        local_amount: data.remote_amount,
        remote_amount: data.local_amount,
        tlcs: Vec::new(),
    }
}
