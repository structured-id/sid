// SPDX-License-Identifier: AGPL-3.0-only
//! The audit chains in CoordiNode: one `SidAuditRecord` node per record and
//! one `SidAuditHead` per chain. Every append writes its chain's head, so
//! concurrent appenders of one chain conflict and append one after another
//! instead of forking the chain from one head; each commits in turn behind
//! those already admitted, so contending appenders do not exhaust their
//! retries refusing each other.
//!
//! Retention removes the records of months past it; the chain's last
//! removed record is kept as its `SidAuditCheckpoint`, from which the rest
//! of the chain still verifies.

use std::collections::BTreeMap;
use std::net::IpAddr;

use async_trait::async_trait;
use coordinode_core::graph::types::Value;
use jiff::Timestamp;
use sid_core::models::audit::{
    AuditChain, AuditDigest, AuditEntry, AuditError, AuditRecord, ChainCheckpoint, ChainHead,
    compute_record_hash,
};
use sid_core::{Error as SidError, Result as SidResult};
use sid_plugin::audit::{AuditLog, VerifyResult};
use uuid::Uuid;

use super::{
    CoordinodeBackend, Decision, Params, Row, Statements, get_bytes, get_int, get_opt_bytes,
    get_opt_text, get_text, get_time, opt_text, time,
};

/// Every property of a record node, as `RETURN` lists them.
const FIELDS: &str = "r.id AS id, r.at AS at, r.chain AS chain, r.sequence AS sequence,
    r.actor_id AS actor_id, r.actor_type AS actor_type, r.action AS action,
    r.resource AS resource, r.outcome AS outcome, r.metadata AS metadata, r.ip AS ip,
    r.device_id AS device_id, r.prev_hash AS prev_hash, r.hash AS hash";

/// Append `entry` to `chain` in the open transaction `tx`, stamped `at`.
pub(super) fn append(
    tx: &Statements<'_>,
    chain: &str,
    entry: AuditEntry,
    at: Timestamp,
) -> SidResult<AuditRecord> {
    let chain_value = || Value::String(chain.to_owned());
    let head = tx.run(
        "MATCH (h:SidAuditHead) WHERE h.chain = $chain
         RETURN h.last_hash AS last_hash, h.sequence AS sequence",
        Params::default().with("chain", chain_value()),
    )?;
    let (prev_hash, sequence) = match head.first() {
        Some(row) => (digest(row, "last_hash")?, get_int(row, "sequence")?),
        None => (AuditDigest::GENESIS, 0),
    };
    let sequence = sequence
        .checked_add(1)
        .ok_or_else(|| SidError::Storage(format!("audit chain {chain} is full")))?;
    // The hash covers the timestamp, so it is taken at the resolution the
    // record keeps (microseconds): one read back hashes the same digits.
    let mut record = AuditRecord {
        id: Uuid::now_v7().to_string(),
        timestamp: super::stored_time(at),
        chain_id: chain.to_owned(),
        sequence: u64::try_from(sequence).map_err(|_| SidError::Storage("sequence".into()))?,
        actor_id: entry.actor_id,
        actor_type: entry.actor_type,
        action: entry.action,
        resource: entry.resource,
        outcome: entry.outcome,
        metadata: entry.metadata,
        ip_address: entry.ip_address,
        device_id: entry.device_id,
        prev_hash,
        hash: AuditDigest::GENESIS,
    };
    record.hash = compute_record_hash(&record);
    let id = Uuid::parse_str(&record.id).map_err(|e| SidError::Internal(e.to_string()))?;
    tx.run(
        "CREATE (r:SidAuditRecord {id: $id, at: $at, chain: $chain, sequence: $sequence,
            actor_id: $actor_id, actor_type: $actor_type, action: $action,
            resource: $resource, outcome: $outcome, metadata: $metadata, ip: $ip,
            device_id: $device_id, prev_hash: $prev_hash, hash: $hash})",
        Params::default()
            .with("id", Value::Binary(id.as_bytes().to_vec()))
            .with("at", time(record.timestamp))
            .with("chain", chain_value())
            .with("sequence", Value::Int(sequence))
            .with("actor_id", Value::String(record.actor_id.clone()))
            .with("actor_type", Value::String(record.actor_type.to_string()))
            .with("action", Value::String(record.action.clone()))
            .with("resource", Value::String(record.resource.clone()))
            .with("outcome", Value::String(record.outcome.to_string()))
            .with(
                "metadata",
                super::document(&record.metadata, "audit metadata")?,
            )
            .with("ip", record.ip_address.map_or(Value::Null, ip_value))
            .with("device_id", opt_text(record.device_id.as_deref()))
            .with("prev_hash", digest_value(record.prev_hash))
            .with("hash", digest_value(record.hash)),
    )?;
    // The head moves to this record; a chain's first record creates it, and
    // concurrent first appenders meet on its unique chain. Every append of
    // the chain writes it, so the commit waits its turn behind the appends
    // already admitted.
    tx.take_turn(chain);
    let head_query = if head.is_empty() {
        "CREATE (h:SidAuditHead {chain: $chain, last_hash: $hash, sequence: $sequence})"
    } else {
        "MATCH (h:SidAuditHead) WHERE h.chain = $chain
         SET h.last_hash = $hash, h.sequence = $sequence"
    };
    tx.run(
        head_query,
        Params::default()
            .with("chain", chain_value())
            .with("hash", digest_value(record.hash))
            .with("sequence", Value::Int(sequence)),
    )?;
    Ok(record)
}

/// A digest as the node property holds it: its 32 bytes.
fn digest_value(digest: AuditDigest) -> Value {
    Value::Binary(digest.as_bytes().to_vec())
}

/// The digest property `name` of `row`.
fn digest(row: &Row, name: &str) -> SidResult<AuditDigest> {
    AuditDigest::from_slice(&get_bytes(row, name)?)
        .ok_or_else(|| SidError::Storage(format!("stored {name} is not a 32-byte digest")))
}

/// An address as its octets: 4 for IPv4, 16 for IPv6.
pub(super) fn ip_value(ip: IpAddr) -> Value {
    Value::Binary(match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    })
}

pub(super) fn ip_of(octets: &[u8]) -> SidResult<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(octets) {
        return Ok(IpAddr::from(v4));
    }
    <[u8; 16]>::try_from(octets)
        .map(IpAddr::from)
        .map_err(|_| SidError::Storage(format!("bad address of {} bytes", octets.len())))
}

/// A stored name of a serialized enum (actor type, outcome).
fn named<T: serde::de::DeserializeOwned>(row: &Row, name: &str) -> SidResult<T> {
    let text = get_text(row, name)?;
    serde_json::from_value(serde_json::Value::String(text.clone()))
        .map_err(|e| SidError::Storage(format!("{name} {text}: {e}")))
}

/// The audit record `row` holds.
fn record(row: &Row) -> SidResult<AuditRecord> {
    let id = Uuid::from_slice(&get_bytes(row, "id")?)
        .map_err(|e| SidError::Storage(format!("bad audit record id: {e}")))?;
    Ok(AuditRecord {
        id: id.to_string(),
        timestamp: get_time(row, "at")?,
        chain_id: get_text(row, "chain")?,
        sequence: u64::try_from(get_int(row, "sequence")?)
            .map_err(|_| SidError::Storage("bad audit sequence".into()))?,
        actor_id: get_text(row, "actor_id")?,
        actor_type: named(row, "actor_type")?,
        action: get_text(row, "action")?,
        resource: get_text(row, "resource")?,
        outcome: named(row, "outcome")?,
        metadata: super::get_document(row, "metadata")?,
        ip_address: get_opt_bytes(row, "ip")?
            .as_deref()
            .map(ip_of)
            .transpose()?,
        device_id: get_opt_text(row, "device_id")?,
        prev_hash: digest(row, "prev_hash")?,
        hash: digest(row, "hash")?,
    })
}

fn audit_error(e: SidError) -> AuditError {
    AuditError::Other(e.to_string())
}

/// Where `chain` resumes after retention: the sequence and digest of its
/// last removed record, or the start of the chain.
fn checkpoint(tx: &Statements<'_>, chain: &str) -> SidResult<(i64, AuditDigest)> {
    let rows = tx.run(
        "MATCH (c:SidAuditCheckpoint) WHERE c.chain = $chain
         RETURN c.sequence AS sequence, c.hash AS hash",
        Params::default().with("chain", Value::String(chain.to_owned())),
    )?;
    match rows.first() {
        Some(row) => Ok((get_int(row, "sequence")?, digest(row, "hash")?)),
        None => Ok((0, AuditDigest::GENESIS)),
    }
}

impl CoordinodeBackend {
    /// Remove the records of every month that ended before `cut_before`,
    /// moving each chain's checkpoint to its last removed record first.
    pub(super) async fn drop_expired_audit_records(
        &self,
        cut_before: Timestamp,
        ctx: sid_core::models::MutationContext,
    ) -> SidResult<u64> {
        let boundary = crate::month_start(cut_before)?;
        self.transaction(move |tx| {
            let expired = tx.run(
                "MATCH (r:SidAuditRecord) WHERE r.at < $boundary
                 RETURN r.chain AS chain, r.sequence AS sequence, r.hash AS hash",
                Params::default().with("boundary", time(boundary)),
            )?;
            if expired.is_empty() {
                return Ok(Decision::Abandon(0));
            }
            let mut last: BTreeMap<String, (i64, AuditDigest)> = BTreeMap::new();
            for row in &expired {
                let (chain, sequence) = (get_text(row, "chain")?, get_int(row, "sequence")?);
                if last.get(&chain).is_none_or(|(kept, _)| sequence > *kept) {
                    last.insert(chain, (sequence, digest(row, "hash")?));
                }
            }
            for (chain, (sequence, hash)) in last {
                let (recorded, _) = checkpoint(tx, &chain)?;
                if sequence <= recorded {
                    continue;
                }
                let params = Params::default()
                    .with("chain", Value::String(chain))
                    .with("sequence", Value::Int(sequence))
                    .with("hash", digest_value(hash))
                    .with("cut_before", time(boundary));
                let query = if recorded == 0 {
                    "CREATE (c:SidAuditCheckpoint {chain: $chain, sequence: $sequence,
                        hash: $hash, cut_before: $cut_before})"
                } else {
                    "MATCH (c:SidAuditCheckpoint) WHERE c.chain = $chain
                     SET c.sequence = $sequence, c.hash = $hash, c.cut_before = $cut_before"
                };
                tx.run(query, params)?;
            }
            tx.run(
                "MATCH (r:SidAuditRecord) WHERE r.at < $boundary DETACH DELETE r",
                Params::default().with("boundary", time(boundary)),
            )?;
            super::finalize(tx, "site:audit_retention", ctx.clone())?;
            let removed = u64::try_from(expired.len())
                .map_err(|_| SidError::Storage("removed record count".into()))?;
            Ok(Decision::Commit(removed))
        })
        .await
    }
}

#[async_trait]
impl AuditLog for CoordinodeBackend {
    async fn log(&self, chain_id: &str, entry: AuditEntry) -> Result<AuditRecord, AuditError> {
        let chain = chain_id.to_owned();
        self.transaction(move |tx| {
            append(tx, &chain, entry.clone(), Timestamp::now()).map(Decision::Commit)
        })
        .await
        .map_err(|e| AuditError::WriteFailed(e.to_string()))
    }

    async fn query(
        &self,
        chain_id: &str,
        from: Option<Timestamp>,
        to: Option<Timestamp>,
    ) -> Result<Vec<AuditRecord>, AuditError> {
        let chain = chain_id.to_owned();
        self.transaction(move |tx| {
            // Each bound is its own statement shape: no comparison with an
            // absent parameter.
            let mut query = String::from("MATCH (r:SidAuditRecord) WHERE r.chain = $chain");
            let mut params = Params::default().with("chain", Value::String(chain.clone()));
            if let Some(from) = from {
                query.push_str(" AND r.at >= $from");
                params = params.with("from", time(from));
            }
            if let Some(to) = to {
                query.push_str(" AND r.at <= $to");
                params = params.with("to", time(to));
            }
            query.push_str(&format!(" RETURN {FIELDS} ORDER BY r.sequence"));
            let rows = tx.run(&query, params)?;
            Ok(Decision::Abandon(
                rows.iter().map(record).collect::<SidResult<Vec<_>>>()?,
            ))
        })
        .await
        .map_err(audit_error)
    }

    async fn verify_chain(&self, chain_id: &str) -> Result<VerifyResult, AuditError> {
        let chain = chain_id.to_owned();
        let (records, start) = self
            .read(move |tx| {
                // After a retention cut the chain resumes from its checkpoint;
                // both are read in one snapshot, so a cut in between cannot
                // leave a gap.
                let (after, start) = checkpoint(tx, &chain)?;
                let rows = tx.run(
                    &format!(
                        "MATCH (r:SidAuditRecord) WHERE r.chain = $chain AND r.sequence > $after
                         RETURN {FIELDS} ORDER BY r.sequence"
                    ),
                    Params::default()
                        .with("chain", Value::String(chain.clone()))
                        .with("after", Value::Int(after)),
                )?;
                let records = rows.iter().map(record).collect::<SidResult<Vec<_>>>()?;
                Ok((records, start))
            })
            .await
            .map_err(audit_error)?;
        Ok(sid_plugin::audit::verify_records(&records, start))
    }

    async fn list_chain_ids(&self) -> Result<Vec<String>, AuditError> {
        self.transaction(|tx| {
            let rows = tx.run(
                "MATCH (h:SidAuditHead) RETURN h.chain AS chain",
                Params::default(),
            )?;
            Ok(Decision::Abandon(
                rows.iter()
                    .map(|row| get_text(row, "chain"))
                    .collect::<SidResult<Vec<_>>>()?,
            ))
        })
        .await
        .map_err(audit_error)
    }

    async fn export_chain(&self, chain_id: &str) -> Result<AuditChain, AuditError> {
        let chain = chain_id.to_owned();
        self.read(move |tx| stored_chain(tx, &chain))
            .await
            .map_err(audit_error)?
            .ok_or_else(|| AuditError::ChainNotFound(chain_id.to_owned()))
    }

    async fn import_chain(&self, chain: &AuditChain) -> Result<bool, AuditError> {
        chain.check()?;
        /// What the store held of the chain.
        enum Found {
            Written,
            Held,
            Other,
        }
        let given = chain.clone();
        let outcome = self
            .transaction(move |tx| {
                if let Some(held) = stored_chain(tx, &given.head.chain_id)? {
                    return Ok(Decision::Abandon(if held.holds(&given) {
                        Found::Held
                    } else {
                        Found::Other
                    }));
                }
                let chain_value = || Value::String(given.head.chain_id.clone());
                for record in &given.records {
                    let id = Uuid::parse_str(&record.id)
                        .map_err(|e| SidError::Validation(format!("audit record id: {e}")))?;
                    tx.run(
                        "CREATE (r:SidAuditRecord {id: $id, at: $at, chain: $chain,
                            sequence: $sequence, actor_id: $actor_id, actor_type: $actor_type,
                            action: $action, resource: $resource, outcome: $outcome,
                            metadata: $metadata, ip: $ip, device_id: $device_id,
                            prev_hash: $prev_hash, hash: $hash})",
                        Params::default()
                            .with("id", Value::Binary(id.as_bytes().to_vec()))
                            .with("at", time(record.timestamp))
                            .with("chain", chain_value())
                            .with("sequence", Value::Int(sequence_value(record.sequence)?))
                            .with("actor_id", Value::String(record.actor_id.clone()))
                            .with("actor_type", Value::String(record.actor_type.to_string()))
                            .with("action", Value::String(record.action.clone()))
                            .with("resource", Value::String(record.resource.clone()))
                            .with("outcome", Value::String(record.outcome.to_string()))
                            .with(
                                "metadata",
                                super::document(&record.metadata, "audit metadata")?,
                            )
                            .with("ip", record.ip_address.map_or(Value::Null, ip_value))
                            .with("device_id", opt_text(record.device_id.as_deref()))
                            .with("prev_hash", digest_value(record.prev_hash))
                            .with("hash", digest_value(record.hash)),
                    )?;
                }
                // Concurrent first appenders and importers meet on the
                // head's unique chain.
                tx.run(
                    "CREATE (h:SidAuditHead {chain: $chain, last_hash: $hash, sequence: $sequence})",
                    Params::default()
                        .with("chain", chain_value())
                        .with("hash", digest_value(given.head.last_hash))
                        .with("sequence", Value::Int(sequence_value(given.head.sequence)?)),
                )?;
                if let Some(c) = &given.checkpoint {
                    tx.run(
                        "CREATE (c:SidAuditCheckpoint {chain: $chain, sequence: $sequence,
                            hash: $hash, cut_before: $cut_before})",
                        Params::default()
                            .with("chain", chain_value())
                            .with("sequence", Value::Int(sequence_value(c.sequence)?))
                            .with("hash", digest_value(c.hash))
                            .with("cut_before", time(c.cut_before)),
                    )?;
                }
                Ok(Decision::Commit(Found::Written))
            })
            .await
            .map_err(|e| AuditError::WriteFailed(e.to_string()))?;
        match outcome {
            Found::Written => Ok(true),
            Found::Held => Ok(false),
            Found::Other => Err(AuditError::Conflict(format!(
                "another chain {} is stored",
                chain.head.chain_id
            ))),
        }
    }
}

fn sequence_value(sequence: u64) -> SidResult<i64> {
    i64::try_from(sequence).map_err(|_| SidError::Validation(format!("sequence {sequence}")))
}

/// Chain `chain` as stored, read in `tx`; `None` when it has no head.
fn stored_chain(tx: &Statements<'_>, chain: &str) -> SidResult<Option<AuditChain>> {
    let params = || Params::default().with("chain", Value::String(chain.to_owned()));
    let head = tx.run(
        "MATCH (h:SidAuditHead) WHERE h.chain = $chain
         RETURN h.last_hash AS last_hash, h.sequence AS sequence",
        params(),
    )?;
    let Some(head) = head.first() else {
        return Ok(None);
    };
    let checkpoint = tx
        .run(
            "MATCH (c:SidAuditCheckpoint) WHERE c.chain = $chain
             RETURN c.sequence AS sequence, c.hash AS hash, c.cut_before AS cut_before",
            params(),
        )?
        .first()
        .map(|row| {
            Ok::<_, SidError>(ChainCheckpoint {
                sequence: u64::try_from(get_int(row, "sequence")?)
                    .map_err(|_| SidError::Storage("checkpoint sequence".into()))?,
                hash: digest(row, "hash")?,
                cut_before: get_time(row, "cut_before")?,
            })
        })
        .transpose()?;
    let records = tx
        .run(
            &format!(
                "MATCH (r:SidAuditRecord) WHERE r.chain = $chain RETURN {FIELDS} ORDER BY r.sequence"
            ),
            params(),
        )?
        .iter()
        .map(record)
        .collect::<SidResult<Vec<_>>>()?;
    Ok(Some(AuditChain {
        head: ChainHead {
            chain_id: chain.to_owned(),
            // The head keeps its hash and sequence; the record is the last
            // one the chain still holds.
            last_record_id: records.last().map(|r| r.id.clone()).unwrap_or_default(),
            last_hash: digest(head, "last_hash")?,
            sequence: u64::try_from(get_int(head, "sequence")?)
                .map_err(|_| SidError::Storage("head sequence".into()))?,
        },
        checkpoint,
        records,
    }))
}
