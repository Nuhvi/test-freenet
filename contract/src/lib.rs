//! A dead-simple key/value store as a Freenet contract.
//!
//! * State  = a JSON object `{ "key": "value", ... }`
//! * Delta  = a JSON object of upserts to merge in: `{ "key": "new value", ... }`
//! * Summary = a JSON array of the keys currently stored
//!
//! This is deliberately minimal: you can publish an initial state, then push
//! deltas that set/overwrite keys, and read the whole state back.

use freenet_stdlib::prelude::*;
use std::collections::BTreeMap;

/// The contract state: an ordered map of key -> value.
pub type Store = BTreeMap<String, String>;

struct Contract;

fn load_store(bytes: &[u8]) -> Result<Store, ContractError> {
    if bytes.is_empty() {
        return Ok(Store::new());
    }
    serde_json::from_slice(bytes).map_err(|e| ContractError::Deser(format!("invalid state: {e}")))
}

fn to_bytes(store: &Store) -> Result<Vec<u8>, ContractError> {
    serde_json::to_vec(store).map_err(|e| ContractError::Other(format!("serialize: {e}")))
}

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        // Valid iff it decodes to our map type.
        load_store(state.as_ref())?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let mut store = load_store(state.as_ref())?;

        for update in data {
            match update {
                // Full-state replacement.
                UpdateData::State(s) => store = load_store(s.as_ref())?,
                // Merge upserts in.
                UpdateData::Delta(d) => {
                    let upserts: Store = serde_json::from_slice(d.as_ref())
                        .map_err(|e| ContractError::Deser(format!("invalid delta: {e}")))?;
                    store.extend(upserts);
                }
                // Full state plus upserts.
                UpdateData::StateAndDelta { state, delta } => {
                    store = load_store(state.as_ref())?;
                    let upserts: Store = serde_json::from_slice(delta.as_ref())
                        .map_err(|e| ContractError::Deser(format!("invalid delta: {e}")))?;
                    store.extend(upserts);
                }
                _ => {}
            }
        }

        Ok(UpdateModification::valid(to_bytes(&store)?.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let store = load_store(state.as_ref())?;
        // Per-key value fingerprint (blake3 hex). Small, and lets peers detect
        // *changed* values, not just missing keys, so updates propagate.
        let mut versions: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in &store {
            versions.insert(k.clone(), blake3::hash(v.as_bytes()).to_hex().to_string());
        }
        let bytes = serde_json::to_vec(&versions)
            .map_err(|e| ContractError::Other(format!("serialize: {e}")))?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let store = load_store(state.as_ref())?;
        let known: BTreeMap<String, String> = if summary.as_ref().is_empty() {
            BTreeMap::new()
        } else {
            serde_json::from_slice(summary.as_ref()).unwrap_or_default()
        };

        // Ship keys the peer is missing *or* whose value fingerprint differs.
        let mut missing: Store = BTreeMap::new();
        for (k, v) in &store {
            let h = blake3::hash(v.as_bytes()).to_hex().to_string();
            if known.get(k) != Some(&h) {
                missing.insert(k.clone(), v.clone());
            }
        }

        if missing.is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let bytes = serde_json::to_vec(&missing)
            .map_err(|e| ContractError::Other(format!("serialize: {e}")))?;
        Ok(StateDelta::from(bytes))
    }
}
