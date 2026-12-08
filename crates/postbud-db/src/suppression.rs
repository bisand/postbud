//! The suppression list — the thing Postfix cannot keep for us.

use anyhow::Context;
use chrono::{DateTime, Utc};
use postbud_core::address::AddressKey;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: i64,
    pub tenant_id: Option<Uuid>,
    /// The redacted form, `***@domain`: the list holds a keyed hash of
    /// the address, never the address itself.
    pub address: String,
    pub reason: String,
    pub source: String,
    pub detail: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Is this address suppressed for this tenant?
///
/// A row with a null `tenant_id` is global and applies to everyone: a hard
/// bounce is a fact about the mailbox, not about who happened to be writing
/// to it, so one product learning an address is dead protects the other's
/// reputation too.
///
/// Matched on the keyed hash. A row not yet hashed (written before 0013,
/// or by an older pod during a rollout) still matches on its plain
/// address until `hash_plain` reaches it -- a suppression must never lapse
/// because a migration is half done.
pub async fn is_suppressed_tx(
    tx: &mut Transaction<'_, Postgres>,
    key: &AddressKey,
    tenant_id: Uuid,
    address: &str,
) -> anyhow::Result<bool> {
    let row = sqlx::query(
        "select 1 as hit from suppression
          where (address_hash = $3
                 or (address_hash is null and lower(address) = lower($1)))
            and removed_at is null
            and (tenant_id is null or tenant_id = $2)
          limit 1",
    )
    .bind(address)
    .bind(tenant_id)
    .bind(key.hash(address).as_slice())
    .fetch_optional(&mut **tx)
    .await
    .context("checking suppression list")?;
    Ok(row.is_some())
}

/// Add an address. Idempotent: re-suppressing an already-suppressed
/// address is a no-op rather than an error, because the bounce ingester
/// will legitimately see the same dead address many times.
///
/// Only the hash and `***@domain` are stored, and the detail is redacted
/// too: a diagnostic quotes the very address being suppressed.
pub async fn add(
    pool: &PgPool,
    key: &AddressKey,
    tenant_id: Option<Uuid>,
    address: &str,
    reason: &str,
    source: &str,
    detail: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::query(
        "insert into suppression
             (tenant_id, address, address_hash, reason, source, detail)
              values ($1, postbud_redact($2), $6, $3, $4, postbud_redact($5))
         on conflict do nothing",
    )
    .bind(tenant_id)
    .bind(address)
    .bind(reason)
    .bind(source)
    .bind(detail)
    .bind(key.hash(address).as_slice())
    .execute(pool)
    .await
    .context("adding suppression")?;
    Ok(())
}

/// Lift a suppression.
///
/// A soft delete, deliberately. "Suppressed on the 3rd, lifted by André on
/// the 9th" is exactly the history someone needs when a customer reports
/// they stopped receiving invoices; a hard delete answers nothing.
pub async fn remove(pool: &PgPool, id: i64, removed_by: &str) -> anyhow::Result<bool> {
    let result = sqlx::query(
        "update suppression
            set removed_at = now(), removed_by = $2
          where id = $1 and removed_at is null",
    )
    .bind(id)
    .bind(removed_by)
    .execute(pool)
    .await
    .context("removing suppression")?;
    Ok(result.rows_affected() > 0)
}

/// Active suppressions visible to a tenant: its own plus the global ones.
/// The filter is an exact address, matched by hash.
pub async fn list(
    pool: &PgPool,
    key: &AddressKey,
    tenant_id: Uuid,
    address_filter: Option<&str>,
) -> anyhow::Result<Vec<Entry>> {
    let rows = sqlx::query(
        "select id, tenant_id, address, reason, source, detail, created_at
           from suppression
          where removed_at is null
            and (tenant_id is null or tenant_id = $1)
            and ($2::bytea is null or address_hash = $2)
          order by created_at desc
          limit 500",
    )
    .bind(tenant_id)
    .bind(address_filter.map(|a| key.hash(a).to_vec()))
    .fetch_all(pool)
    .await
    .context("listing suppressions")?;

    Ok(rows
        .into_iter()
        .map(|r| Entry {
            id: r.get("id"),
            tenant_id: r.get("tenant_id"),
            address: r.get("address"),
            reason: r.get("reason"),
            source: r.get("source"),
            detail: r.get("detail"),
            created_at: r.get("created_at"),
        })
        .collect())
}

/// Hash every row that still holds a plain address, and redact it.
///
/// Run by `migrate` (the rows 0013 found) and by `purge` (any written by
/// an older pod during the rollout). A row whose hash is already
/// suppressed for the same scope is lifted as a duplicate instead: the old
/// unique index was on the address, and the new one cannot hold both.
pub async fn hash_plain(pool: &PgPool, key: &AddressKey) -> anyhow::Result<u64> {
    let rows = sqlx::query("select id, address from suppression where address_hash is null")
        .fetch_all(pool)
        .await
        .context("reading unhashed suppressions")?;
    for row in &rows {
        let address: String = row.get("address");
        sqlx::query(
            "update suppression s
                set address_hash = $2,
                    address = postbud_redact(address),
                    detail = postbud_redact(detail),
                    removed_at = case when dup then coalesce(removed_at, now()) else removed_at end,
                    removed_by = case when dup and removed_at is null then 'duplicate (hashed)'
                                      else removed_by end
               from (select exists(select 1 from suppression o
                                    where o.address_hash = $2 and o.removed_at is null
                                      and o.tenant_id is not distinct from
                                          (select tenant_id from suppression where id = $1))
                            as dup) d
              where s.id = $1",
        )
        .bind(row.get::<i64, _>("id"))
        .bind(key.hash(&address).as_slice())
        .execute(pool)
        .await
        .context("hashing a suppression")?;
    }
    Ok(rows.len() as u64)
}
