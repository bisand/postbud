//! Personal data leaves on the tenant's schedule, and the suppression
//! list keeps working without the addresses it suppresses.
//!
//! Both fail quietly: a purge that misses a column still reports success,
//! and a hash lookup that misses on case still lets the send through.

use postbud_core::address::AddressKey;
use postbud_db::message::{self, NewMessage};
use postbud_db::suppression;
use sqlx::{PgPool, Row};
use uuid::Uuid;

async fn pool() -> Option<PgPool> {
    dotenvy::dotenv().ok();
    postbud_db::testsupport::pool_or_skip("retention_db").await
}

fn key() -> AddressKey {
    AddressKey::new(&[2; 32]).unwrap()
}

async fn tenant(pool: &PgPool, retention_days: i32) -> Uuid {
    postbud_db::tenant::create(
        pool,
        &format!("retention-test-{}", Uuid::new_v4()),
        &["retention.test".into()],
        retention_days,
        None,
        "retention_db.rs",
    )
    .await
    .expect("creating tenant")
    .0
    .id
}

/// A message to a fresh address, delivered `days_ago`, with an attempt
/// and a bounce that both quote the recipient.
async fn delivered(pool: &PgPool, tenant_id: Uuid, days_ago: i32) -> (Uuid, String) {
    let rcpt = format!("Person.{}@Example.net", Uuid::new_v4().simple());
    let id = message::accept(
        pool,
        &key(),
        &NewMessage {
            tenant_id,
            idempotency_key: Uuid::new_v4().to_string(),
            mail_from: "sender@retention.test".into(),
            from_name: Some("Kari Nordmann".into()),
            rcpt_to: rcpt.clone(),
            reply_to: Some("kari@private.example".into()),
            subject: "A gift from Kari".into(),
            body_text: Some("body".into()),
            body_html: None,
            attachments: Vec::new(),
        },
    )
    .await
    .expect("accepting")
    .id;
    let qid = format!("Q{}", Uuid::new_v4().simple());
    sqlx::query(
        "update message set status = 'sent', relay_queue_id = $2,
                last_error = $3, completed_at = now() - make_interval(days => $4)
          where id = $1",
    )
    .bind(id)
    .bind(&qid)
    .bind(format!("450 4.2.2 <{rcpt}>: mailbox full"))
    .bind(days_ago)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "insert into delivery_attempt (message_id, attempt, outcome, detail)
         values ($1, 1, 'transient', $2)",
    )
    .bind(id)
    .bind(format!("450 4.2.2 <{rcpt}>: mailbox full"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "insert into bounce_report (raw, relay_queue_id, message_id, final_rcpt, diagnostic,
                                    received_at)
         values ($1, $2, $3, $4, $6, now() - make_interval(days => $5))",
    )
    .bind(format!("To: {rcpt}\n\n550 5.1.1 <{rcpt}>: no such user"))
    .bind(&qid)
    .bind(id)
    .bind(&rcpt)
    .bind(days_ago)
    .bind(format!("smtp; 550 5.1.1 <{rcpt}>: no such user"))
    .execute(pool)
    .await
    .unwrap();
    (id, rcpt)
}

/// Every column of the message's record that held the recipient or other
/// personal data, joined into one string.
async fn record_text(pool: &PgPool, id: Uuid) -> String {
    let row = sqlx::query(
        "select concat_ws(' | ', m.rcpt_to, m.reply_to, m.subject, m.from_name, m.body_text,
                          m.last_error, a.detail, b.raw, b.final_rcpt, b.diagnostic) as text
           from message m
           join delivery_attempt a on a.message_id = m.id
           join bounce_report b on b.message_id = m.id
          where m.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    row.get("text")
}

#[tokio::test]
async fn the_purge_follows_each_tenants_retention() {
    let Some(pool) = pool().await else { return };
    let short = tenant(&pool, 3).await;
    let long = tenant(&pool, 30).await;

    let (gone, gone_rcpt) = delivered(&pool, short, 5).await;
    let (kept, kept_rcpt) = delivered(&pool, long, 5).await;

    message::purge(&pool, 30).await.expect("purging");

    let text = record_text(&pool, gone).await;
    assert!(
        !text.to_lowercase().contains(&gone_rcpt.to_lowercase()),
        "recipient survived the purge: {text}"
    );
    for personal in ["Kari", "kari@private.example", "To:"] {
        assert!(!text.contains(personal), "{personal} survived: {text}");
    }
    let row = sqlx::query(
        "select rcpt_to, status, relay_queue_id is not null as has_qid,
                redacted_at is not null as redacted
           from message where id = $1",
    )
    .bind(gone)
    .fetch_one(&pool)
    .await
    .unwrap();
    // The delivery record stays, with the domain for per-receiver stats.
    assert_eq!(row.get::<String, _>("rcpt_to"), "***@Example.net");
    assert_eq!(row.get::<String, _>("status"), "sent");
    assert!(row.get::<bool, _>("has_qid"));
    assert!(row.get::<bool, _>("redacted"));

    // Inside its own tenant's window, untouched.
    assert!(record_text(&pool, kept).await.contains(&kept_rcpt));

    // A second pass finds nothing new to do with either.
    message::purge(&pool, 30).await.expect("purging again");
    assert!(record_text(&pool, kept).await.contains(&kept_rcpt));
}

#[tokio::test]
async fn suppression_matches_by_hash_and_stores_no_address() {
    let Some(pool) = pool().await else { return };
    let tenant_id = tenant(&pool, 30).await;
    let dead = format!("Dead.{}@Example.net", Uuid::new_v4().simple());

    suppression::add(
        &pool,
        &key(),
        None,
        &dead,
        "hard_bounce",
        "retention_db",
        Some(&format!("550 5.1.1 <{dead}>: no such user")),
    )
    .await
    .unwrap();

    let stored = sqlx::query(
        "select address, detail from suppression where address_hash = $1 and removed_at is null",
    )
    .bind(key().hash(&dead).as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.get::<String, _>("address"), "***@Example.net");
    assert!(!stored.get::<String, _>("detail").contains("Dead."));

    // Case differs from what was suppressed; it must still hold.
    let mut tx = pool.begin().await.unwrap();
    assert!(
        suppression::is_suppressed_tx(&mut tx, &key(), tenant_id, &dead.to_uppercase())
            .await
            .unwrap()
    );
    assert!(
        !suppression::is_suppressed_tx(&mut tx, &key(), tenant_id, "alive@example.net")
            .await
            .unwrap()
    );
    drop(tx);

    let listed = suppression::list(&pool, &key(), tenant_id, Some(&dead))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
}

/// Rows from before 0013 hold plain addresses. They must suppress while
/// they wait, and hashing them must neither lose one nor trip the unique
/// index when the same address is already there hashed.
#[tokio::test]
async fn plain_suppressions_keep_working_until_hashed() {
    let Some(pool) = pool().await else { return };
    let tenant_id = tenant(&pool, 30).await;
    let old = format!("old.{}@example.net", Uuid::new_v4().simple());
    let twice = format!("twice.{}@example.net", Uuid::new_v4().simple());

    suppression::add(&pool, &key(), Some(tenant_id), &twice, "manual", "t", None)
        .await
        .unwrap();
    for address in [&old, &twice] {
        sqlx::query(
            "insert into suppression (tenant_id, address, reason, source)
             values ($1, $2, 'manual', 'pre-0013')",
        )
        .bind(tenant_id)
        .bind(address)
        .execute(&pool)
        .await
        .unwrap();
    }

    let suppressed = |address: String| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            suppression::is_suppressed_tx(&mut tx, &key(), tenant_id, &address)
                .await
                .unwrap()
        }
    };
    assert!(
        suppressed(old.to_uppercase()).await,
        "an unhashed row must still match"
    );

    suppression::hash_plain(&pool, &key()).await.unwrap();

    assert!(suppressed(old.clone()).await);
    assert!(suppressed(twice.clone()).await);
    let plain: i64 =
        sqlx::query("select count(*) as n from suppression where address = $1 or address = $2")
            .bind(&old)
            .bind(&twice)
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("n");
    assert_eq!(plain, 0, "hashing must remove the plain address");
}
