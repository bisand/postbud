-- Recipient addresses stop living forever.
--
-- Until now bodies were purged after BODY_RETENTION_DAYS and the delivery
-- record -- addresses included -- was kept for ever. postbud is a
-- PROCESSOR for its tenants (GDPR Art. 28), so how long a recipient's
-- personal data is kept is the tenant's decision, not the installation's:
-- hence a retention per tenant. Once a finished message is older than
-- that, the purge blanks its content and replaces every address it holds
-- with `***@domain`. Status, timestamps, tenant, queue id and SMTP codes
-- stay: that is the delivery record, and it identifies nobody.
--
-- This is the one place where insert-only evidence (delivery_attempt,
-- bounce_report) is rewritten. Storage limitation outranks the
-- discipline: evidence about a person may not outlive the purpose it was
-- kept for.

alter table tenant
    add column retention_days integer not null default 30
        check (retention_days > 0);

-- Set when the purge has redacted the message. Separate from
-- body_purged_at because rows purged before this migration have blank
-- bodies and plain addresses, and must be picked up again.
alter table message add column redacted_at timestamptz;

-- Every e-mail-shaped token in a free text becomes `***@domain`. Used on
-- addresses and on SMTP/DSN text alike, since a diagnostic routinely
-- quotes the recipient ("550 5.1.1 <a@b>: user unknown"). The domain is
-- kept: deliverability is per receiving domain, and it names no one at a
-- shared provider. Idempotent, which the purge relies on.
create function postbud_redact(t text) returns text
    language sql immutable
    as $$ select regexp_replace(t, '[^][[:space:]<>''(),;:]+@([A-Za-z0-9.-]+)', '***@\1', 'g') $$;

-- The suppression list keeps a KEYED HASH of the address instead of the
-- address (HMAC-SHA256 under ADDRESS_HASH_KEY, which lives in the
-- environment, not here: a database backup alone cannot be dictionary-
-- attacked back into addresses). A send is checked by hashing the
-- candidate. `address` keeps only the redacted form, for display.
--
-- Existing rows are hashed by `postbud migrate` straight after this file
-- -- SQL cannot see the key -- so until then a row with a null hash is
-- still matched on its plain address.
alter table suppression add column address_hash bytea;

drop index suppression_active;
create unique index suppression_active
    on suppression (tenant_id, address_hash) nulls not distinct
    where removed_at is null and address_hash is not null;
create index suppression_unhashed on suppression (id) where address_hash is null;
