//! Read-only chain queries backing the relayer's poll-fetching endpoints.
//!
//! These functions wrap the `IVotingManager` view calls (`nextPollId`,
//! `getPoll`, `getOptionTally`) so the Axum handlers stay thin. They map
//! transport/contract errors into [`RelayError`] uniformly.

use std::collections::HashMap;

use alloy::contract::Event;
use alloy::eips::BlockNumberOrTag;
use alloy::network::Ethereum;
use alloy::primitives::{Address, U256};
use alloy::providers::Provider;
use alloy::transports::Transport;
use viche_core::wire::{PollData, TallyResponse};

use crate::contract::IVotingManager;
use crate::error::RelayError;

/// The chain's own notion of "now": the latest block's timestamp.
///
/// The contract compares the deadline against `block.timestamp`, so that is
/// the clock that decides whether a vote is accepted. Wall-clock time would
/// disagree with it on a dev chain whose clock has been moved. `None` if the
/// node cannot be asked; callers then fall back to the poll's own `active`
/// flag rather than failing a read-only endpoint.
async fn chain_now<P, T>(provider: &P) -> Option<u64>
where
    P: Provider<T, Ethereum>,
    T: Transport + Clone,
{
    provider
        .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest, false)
        .await
        .ok()
        .flatten()
        .map(|b| b.header.timestamp)
}

/// Fetch a single poll's core metadata from the contract, without
/// `metadata_uri` (see [`fetch_poll`], which fills that in separately).
///
/// Returns [`RelayError::Validation`] if the poll id does not exist on-chain
/// (the `getPoll` call reverts with `PollDoesNotExist`).
async fn fetch_poll_core<P, T>(
    provider: P,
    contract_address: Address,
    poll_id: U256,
    now: Option<u64>,
) -> Result<PollData, RelayError>
where
    P: Provider<T, Ethereum> + Clone,
    T: Transport + Clone,
{
    let contract = IVotingManager::new(contract_address, &provider);

    let result = contract.getPoll(poll_id).call().await;

    let r = match result {
        Ok(r) => r,
        Err(e) => {
            // getPoll reverts with PollDoesNotExist(uint256) for unknown ids.
            return Err(RelayError::Validation(format!(
                "poll {} not found: {}",
                poll_id, e
            )));
        }
    };

    // The sol!-generated `getPollReturn` exposes one field per return value.
    Ok(PollData {
        poll_id,
        merkle_root: U256::from_be_bytes(r.merkleRoot.into()),
        deadline: r.deadline,
        num_options: r.numOptions,
        total_votes: r.totalVotes,
        active: r.active,
        accepting_votes: r.active && now.map_or(true, |n| U256::from(n) <= r.deadline),
        metadata_uri: String::new(),
    })
}

/// The `PollCreated` log query, scanning from genesis.
///
/// The block range must be set explicitly: a filter without `fromBlock`
/// makes `eth_getLogs` default to `"latest"`, so only a poll created in the
/// newest block would keep its `metadata_uri`, and every poll lost it as soon
/// as one more block was mined.
fn poll_created_logs<T, P>(
    contract: &IVotingManager::IVotingManagerInstance<T, P>,
) -> Event<T, &P, IVotingManager::PollCreated>
where
    P: Provider<T, Ethereum>,
    T: Transport + Clone,
{
    contract
        .PollCreated_filter()
        .from_block(BlockNumberOrTag::Earliest)
}

/// Fetch every poll's `metadataUri`, keyed by poll id, from `PollCreated`
/// event logs.
///
/// `metadataUri` is never written to contract storage (`getPoll` doesn't
/// return it) — it only ever lands in this event, so recovering it means
/// scanning logs rather than making a view call. A scan failure (e.g. an RPC
/// node that prunes old logs) degrades to missing metadata rather than
/// failing the whole poll-list response, since metadata is a display nicety,
/// not data the contract itself depends on.
async fn fetch_metadata_uris<P, T>(provider: P, contract_address: Address) -> HashMap<U256, String>
where
    P: Provider<T, Ethereum> + Clone,
    T: Transport + Clone,
{
    let contract = IVotingManager::new(contract_address, &provider);
    match poll_created_logs(&contract).query().await {
        Ok(logs) => logs
            .into_iter()
            .map(|(ev, _log)| (ev.pollId, ev.metadataUri))
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "failed to fetch PollCreated logs for metadata_uri");
            HashMap::new()
        }
    }
}

/// Fetch a single poll's metadata from the contract, including `metadata_uri`
/// recovered from its `PollCreated` event.
///
/// Returns [`RelayError::Validation`] if the poll id does not exist on-chain
/// (the `getPoll` call reverts with `PollDoesNotExist`).
pub async fn fetch_poll<P, T>(
    provider: P,
    contract_address: Address,
    poll_id: U256,
) -> Result<PollData, RelayError>
where
    P: Provider<T, Ethereum> + Clone,
    T: Transport + Clone,
{
    let now = chain_now(&provider).await;
    let mut poll = fetch_poll_core(provider.clone(), contract_address, poll_id, now).await?;
    poll.metadata_uri = fetch_metadata_uris(provider, contract_address)
        .await
        .remove(&poll_id)
        .unwrap_or_default();
    Ok(poll)
}

/// Fetch all polls (1..=nextPollId-1) from the contract.
///
/// Poll ids start at 1 on-chain (`nextPollId` is the *next* id, not a count).
/// We iterate from 1 up to (but excluding) `nextPollId()`. A revert on any
/// individual `getPoll` (theoretically impossible since the poll was created)
/// is tolerated and skipped, keeping the list endpoint robust.
///
/// `metadata_uri` is fetched once as a single log scan (not per poll) and
/// merged in, rather than calling [`fetch_poll`] per id.
pub async fn fetch_all_polls<P, T>(
    provider: P,
    contract_address: Address,
) -> Result<Vec<PollData>, RelayError>
where
    P: Provider<T, Ethereum> + Clone,
    T: Transport + Clone,
{
    let contract = IVotingManager::new(contract_address, &provider);

    let next_id = contract.nextPollId().call().await?._0;
    let mut metadata = fetch_metadata_uris(provider.clone(), contract_address).await;
    let now = chain_now(&provider).await;

    let mut polls = Vec::new();
    let mut id = U256::from(1u64);
    while id < next_id {
        match fetch_poll_core(provider.clone(), contract_address, id, now).await {
            Ok(mut p) => {
                p.metadata_uri = metadata.remove(&id).unwrap_or_default();
                polls.push(p);
            }
            Err(e) => {
                tracing::warn!(poll_id = %id, error = %e, "skipping poll during list fetch");
            }
        }
        id += U256::from(1u64);
    }

    Ok(polls)
}

/// Fetch the per-option tallies for a poll.
///
/// Issues `numOptions` `getOptionTally` calls. Returns
/// [`RelayError::Validation`] if the poll does not exist.
pub async fn fetch_tally<P, T>(
    provider: P,
    contract_address: Address,
    poll_id: U256,
) -> Result<TallyResponse, RelayError>
where
    P: Provider<T, Ethereum> + Clone,
    T: Transport + Clone,
{
    // Only `num_options`/`total_votes` are needed here, so skip the
    // `metadata_uri` log scan that `fetch_poll` would otherwise do.
    let poll = fetch_poll_core(provider.clone(), contract_address, poll_id, None).await?;

    let contract = IVotingManager::new(contract_address, &provider);

    let num = poll.num_options;
    let mut option_tallies = Vec::new();
    let mut i = U256::ZERO;
    while i < num {
        let tally = contract
            .getOptionTally(poll_id, i)
            .call()
            .await
            .map_err(|e| RelayError::Validation(format!("tally fetch failed: {}", e)))?;
        option_tallies.push(tally._0);
        i += U256::from(1u64);
    }

    Ok(TallyResponse {
        poll_id,
        option_tallies,
        total_votes: poll.total_votes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::providers::ProviderBuilder;

    /// Regression: without an explicit `fromBlock`, `eth_getLogs` only looks
    /// at the latest block, and poll titles vanished once a new block landed.
    #[test]
    fn poll_created_logs_scan_from_genesis() {
        let provider = ProviderBuilder::new().on_http("http://127.0.0.1:1".parse().unwrap());
        let contract = IVotingManager::new(Address::ZERO, &provider);

        let query = poll_created_logs(&contract);

        assert_eq!(
            query.filter.block_option.get_from_block(),
            Some(&BlockNumberOrTag::Earliest)
        );
    }
}
