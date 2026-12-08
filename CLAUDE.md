# postbud — project context

Self-hosted transactional mail, Rust + Postgres, Apache-2.0. Sits in
front of a Postfix relay; is **not** an MTA.

postbud is a GENERIC system: nothing in this repository names the
applications that happen to use an installation of it, and changes must
keep it that way. Installation-specific facts (tenants, hosts, cutover
history) live outside the repo.

Full reasoning in [docs/architecture.md](docs/architecture.md); the
reputation checklist in [docs/dns.md](docs/dns.md).

## Architecture decisions (do not silently revisit)

- **postbud never delivers mail itself.** No MX resolution, no
  per-destination queues, no TLS negotiation with strangers, no DSN
  generation. It builds MIME, hands it to one smarthost, and records what
  the smarthost said. Postfix owns delivery.
- **One rail, not two.** postbud REPLACES an application's own mail path
  rather than running beside it. Two rails means two suppression lists
  that disagree, and one system mailing addresses the other knows are
  dead.
- **The relay runs in the cluster**, not on the host: Postfix, the
  queue reporter and the map server are containers in one pod
  (deploy/relay.yaml), with `hostNetwork` so inbound port 25 sees the
  real client address and outbound still leaves as the node's IP. Its
  config is NOT in this repo -- main.cf names hosts and domains -- so the
  ConfigMaps are created out of band like the secrets. `strategy:
  Recreate`, because two Postfix masters on one spool is queue
  corruption; the relay images are pinned APART from postbud's in
  kustomization.yaml so a dashboard release does not stop mail.
- **The relay reports its queue back** (Postfix's `showq` socket ->
  `POST /v1/relay/queue`, deploy/queue-report.yaml). This does NOT
  walk back the decision above: nothing here resolves MX, queues, or
  negotiates TLS. It closes the reporting gap that decision leaves --
  a 4xx deferral produces no bounce, so a blocked destination left
  every message looking like a clean handoff. Queue ids present are
  still with the relay; absent ones have left, which means delivered
  UNLESS a bounce says otherwise, and never for a handoff inside the
  grace window. The reporter is a DaemonSet running the same
  `FROM scratch` image under `queue-report`, which is why showq is
  parsed in Rust rather than shelling out to `postqueue` -- there is no
  shell in that image, and adding Postfix for one command would cost
  40 MB on every postbud image. State lives in three mutable columns on
  `message`, not a history table: "still deferred" repeated every 5s is one fact, and
  the history worth keeping is already in `delivery_attempt` and
  `bounce_report`.
- **The relay's recipient tables come from the registry**, not from
  files: `postbud relay-maps`, a third container in the relay pod, serves
  `virtual_mailbox_domains`, `bounces@` and the abuse@/postmaster@/
  no-reply@ aliases over `socketmap` on 127.0.0.1:10027, from a cached
  `GET /v1/relay/domains` (bounce token). Registering a domain is the
  whole job; the subPath-mounted files saw no ConfigMap update and every
  domain cost a restart. Not `pgsql:` (the relay holds no DB
  credentials) and not socketmap on the API (unauthenticated protocol on
  an all-interfaces NodePort). A failed refresh keeps the last list;
  before the first one every answer is TEMP, never NOTFOUND, which would
  be a 5xx and a lost bounce. Postfix consults these maps for OUTBOUND
  mail too, so a dead map server defers handoffs -- the worker retries.
  The alias target is `RELAY_OPERATOR_MAILBOX`, from the out-of-band
  ConfigMap. Installation extras stay in the static `virtual` files,
  listed first.
- **One identifier survives all three hops**: caller's idempotency key →
  Postfix queue id (parsed from `250 Ok: queued as …`, stored on the
  message) → the same id in the bounce's `X-Postfix-Queue-ID`. That header
  carries the ORIGINAL message's queue id, not the bounce's — which is why
  it works as a join key. The response format is pinned by a test.
- **The envelope sender is `bounces@<sending domain>`, not the `From:`
  header.** A DSN returns to the envelope sender, and a mail library
  derives it from `From:` unless told otherwise -- but `From:` is the
  address a person replies to, so it is aliased to a human mailbox, and
  every bounce then lands there instead of the ingest pipe. Nothing fails
  visibly: the mail arrives, to the wrong reader, and the suppression list
  learns nothing. Same domain as the sender, so SPF alignment does not
  move. `BOUNCE_MAILBOX` names the local part; empty restores the old
  behaviour for a relay that cannot accept the address.
- **Only permanent failures about the RECIPIENT suppress.** A needless
  retry costs a connection; a wrong "permanent" costs an invoice. `4.2.2`
  (mailbox full) must never suppress, and neither may a permanent code
  that blames anything but the address: `5.7.x` is policy -- a domain at
  DMARC `p=reject` with broken auth earns one per message, each naming a
  perfectly healthy recipient. `should_suppress` is an allowlist of the
  addressing codes PLUS a short list of phrases in which a receiver says
  the mailbox is missing in its own words -- sendmail answers a dead
  address with `553 5.3.0 ... No such user here`, filing it under MAIL
  SYSTEM where the code alone can never suppress. Both sit behind the
  permanence check, and it is the one seam that decides. Bounce-driven
  suppressions are global, manual ones per-tenant, and lifting is a soft
  delete.
- **The retry window is ~49 hours**, against the few minutes of the in-app
  loops this replaces. That gap is the reason this service exists;
  `retry_window_survives_an_overnight_outage` fails if it is shortened.
- **Tenants are bound to sending domains.** Exact match, no implied
  subdomains — a leaked key for one tenant must not be able to send as
  another. Changing that binding is recorded: `tenant_domain_change`
  (0010) is insert-only and carries the actor and the before-value, in
  the same transaction as the change. It was a destructive UPDATE, and
  answering "was this a misconfiguration or a bypass?" once took
  inference from message timestamps because the direct evidence did not
  exist. The LIVE list stays on `tenant.from_domains` where the send path
  reads it — nothing reads the history to make a decision. The Message-ID's domain is the SENDER's domain, never an
  installation hostname baked into the code.
- **postbud signs DKIM itself** (0012); the relay has no milter and
  holds no key. Registering a domain generates a 2048-bit RSA pair; the
  private half is stored on `sending_domain.dkim_private_key`, carried on
  the claim, and the worker signs (lettre, relaxed/relaxed) before
  handoff. That makes adding a domain one form instead of key generation
  + Secret + opendkim tables + a relay restart. The deliberate cost: the
  key lives in Postgres and so in its BACKUPS. The API never returns it,
  `DkimKey`'s Debug omits it, and a key that will not load is a TRANSIENT
  failure, never an unsigned send. There is no way to register a domain
  with a key postbud does not hold: with no milter behind it, such a
  domain would send unsigned. Signed headers are only ones lettre keeps
  in `headers()` -- `Content-Type` of a multipart lives in the body, and
  listing it once made every signature fail while opendkim's, beside it,
  hid that.
- **No secrets in this repo.** Kubernetes Secrets are created out of
  band; `scripts/secrets-sync.sh` takes and restores copies, showing
  fingerprints rather than values. API keys are stored as
  SHA-256 digests (a 32-byte random key needs no password hash) and shown
  exactly once.
- **Personal data has a retention, and it is the TENANT's** (0013).
  postbud is a processor (GDPR Art. 28): the tenant, as controller,
  decides how long its recipients' data lives, and must be able to tell
  them. `tenant.retention_days` (default 30, `postbud tenant retention`);
  once a finished message is older, `purge` blanks body, subject, sender
  name and attachments, deletes the raw DSN, and turns every address --
  `rcpt_to`, `reply_to`, `final_rcpt`, and any quoted in SMTP/DSN text --
  into `***@domain` (`postbud_redact`, SQL). What remains is the
  delivery record (status, timestamps, tenant, queue id, codes), kept for
  stats; it is the one place insert-only evidence is rewritten, because
  storage limitation outranks that discipline. `BODY_RETENTION_DAYS` now
  covers only bounce reports that match no message. The suppression list
  stores NO address: an HMAC-SHA256 under `ADDRESS_HASH_KEY` (env, out
  of band, never in Postgres -- a backup alone cannot be dictionary-
  attacked) plus `***@domain` for display; a send is checked by hashing
  the candidate, case-insensitively. Losing the key loses the list.
  `migrate` hashes pre-0013 rows (and refuses to start without the key);
  until then an unhashed row still matches on its plain address, so a
  suppression never lapses mid-rollout.
- **The API is the only way to send.** The relay's `mynetworks` is
  loopback + the pod/host network of the delivery worker and nothing
  wider, so nothing can relay around the suppression list and the
  delivery record. Public port 25 is inbound bounces only
  (`reject_unauth_destination`).
- **The admin surface** (`/admin`, docs/architecture.md §9) authenticates
  two ways: OIDC login (issuer-configurable RP, code+PKCE, id_token
  verified against the issuer's JWKS — the token proves identity, postbud
  decides authorization) and `ADMIN_TOKEN` as the break-glass/machine
  path (always the admin role). Authorization lives in the `admin_user`
  TABLE (Users section): roles `admin`/`viewer`, grants soft-ended never
  deleted, last admin protected under row locks, `ADMIN_OIDC_USERS` env
  allowlist governs ONLY while the table is empty. Read endpoints take
  `Admin`, mutating ones `AdminWrite` — a viewer gets 403, and no
  handler can forget. Audit fields carry the actor's name. Neither
  credential set = honest 503; half-set OIDC fails at startup. The
  issuer's rotating refresh token is KEPT by the token proxy and returned
  as an HttpOnly cookie (`Path=/admin/api/oidc`, 12h) -- never to
  JavaScript, in no storage: a store swap changes nothing about XSS
  exposure, only the LIFETIME of what an XSS wins. `Secure` is set when
  the request arrived over TLS and not otherwise, deliberately weaker
  than a hostname rule, because the admin is legitimately plain HTTP on a
  private network and a Secure cookie would never be stored at all. The
  UI is Svelte 5 + daisyUI in `ui/admin/`, dist CHECKED IN and embedded via
  include_dir (cargo never needs node); rebuild with
  `scripts/build-ui.sh`, CI fails when dist drifts from source. Key
  rotation kills the old key atomically.
- **Domain verification** (docs/architecture.md §10): sending domains
  are a registry (expected SPF, DKIM selector + public key, MX); the
  worker checks real DNS every 15 min until green, then daily. The DMARC
  check reads the POLICY, not just the record's presence: an unreadable
  `p=` tag is a mismatch for every domain, because DMARC fails OPEN -- a
  receiver that cannot parse it falls back to no enforcement while the
  record still looks valid. `dmarc_policy_expected` (0011, optional) adds
  a level to compare against, and only DOWNWARD drift is a fault;
  publishing something stricter is somebody tightening their policy.
  Rules are
  pure in `postbud-core::dnscheck` and encode the two real incidents:
  duplicate SPF = PermError even if one matches, and DKIM compared to
  the signing key byte-for-byte. Resolver failure skips, never records.
  Lookups go to PUBLIC resolvers (Cloudflare/Google), never the host's:
  an ISP resolver serving a stale NXDOMAIN made the checker report
  "missing" for live records. `DNS_RESOLVERS` overrides.
  Checks are insert-only history. `DNS_SPF_DEFAULT` prefills new
  domains. The checker also asks the RELAY, over SMTP, whether it will
  accept `bounces@<domain>` -- the envelope sender every message now
  carries, and the address a DSN comes back to. Two RCPTs on one
  connection and the CONTRAST is the answer: postbud probes from inside
  `mynetworks`, where a domain the relay merely forwards for accepts
  anything, so a second address that cannot exist is what separates
  "listed mailbox" from "would forward". Skipped when no MX is expected
  (the domain receives no bounces) and when the relay cannot be reached;
  like `report_auth` it is NOT part of `valid`, which drives the recheck
  cadence.
- **DMARC aggregate reports are evidence, never instructions.** The
  registry says what DNS should carry and `dnscheck` says what it does
  carry; only the receivers say what they CONCLUDED -- the one outcome
  postbud cannot see for itself, since a message quarantined at the far
  end is still a clean `250 Ok: queued as ...`. Parsing is pure in
  `postbud-core::dmarc`: gzip/zip/bare sniffed by magic bytes rather than
  filename, decompression capped, DOCTYPE refused and failure messages
  clipped, because the address in a `rua=` tag is open to anyone on the
  internet. Storage (0008) is insert-only, deduped on
  `(org_name, report_id)` because reporters redeliver, and keeps the raw
  XML so a parser fix can be replayed over history. Nothing parsed here
  may drive suppression, domain status, or any other automatic action.
  The reports are FETCHED, not received: the worker opens one outbound
  IMAP connection to one configured mailbox (`DMARC_EMAIL_IMAP`,
  `_USERNAME`, `_PASSWORD`; off entirely when unset, a startup error when
  half set). That does not revisit "postbud never delivers mail itself"
  and is not the inbound mail the README lists as unbuilt -- no port is
  listened on and no MX is resolved. Every message in the mailbox is
  examined and then MOVED to `DMARC_EMAIL_ARCHIVE` (unreadable ones to
  `DMARC_EMAIL_FAILURES`, which defaults to the same folder) -- leaving
  the inbox is what marks a message handled, NOT the read flag, because
  the mailbox belongs to a person too and somebody opening it in a mail
  client would otherwise starve the poller of every report they had
  looked at. Mail that is not a report is counted apart from mail that
  would not parse: only the second is a problem. `dmarc-import` reads
  files for backfill, `dmarc-fetch` makes one pass by hand. A domain's
  reported traffic also gets a verdict (`dmarc::alignment`): failing needs
  BOTH a meaningful count and a meaningful share, because forwarding
  through a list loses a few percent for ever and a rate on three
  messages is arithmetic. It never names a cause -- forged mail fails
  exactly as DMARC intends -- so the wording sends the reader to the
  per-source table, the only thing that separates "our relay broke" from
  "a stranger is forging us". The admin
  page (`/admin` -> DMARC) is READ-ONLY for every role -- there is no
  mutating endpoint and there must never be one. It leads with which
  mechanism carried DMARC rather than the pass rate, because a domain
  riding DKIM alone reads as a flawless 100% right up until the day the
  key rotates.
- **A leaked tenant key is noticed, not capped.** `postbud-core::volume`
  compares each tenant's last day against its own typical day and names
  the ones sending unlike themselves; the wording points at deactivation
  and key rotation, because a limit bounds the damage while revocation
  ends it. The baseline is a MEDIAN over a fortnight INCLUDING silent
  days -- a mean is dragged up by exactly the month-end bursts this has
  to see past, so a tenant sending 3/day with one 500 spike would hide a
  leak at 300/day. An absolute floor comes first: under `MIN_DAILY` no
  multiple is reported, which also disposes of new tenants and zero
  baselines where every ratio is infinite and none is evidence.
  Transactional senders are bursty by nature, and a signal that calls a
  legitimate invoice run an incident gets switched off before the day it
  matters. There is deliberately NO rate limit: one cannot be set
  honestly without a baseline, and this is what produces it.
- **Applied migrations are never edited** — sqlx checksums them. Their
  comments are part of the record, even where newer policy (like this
  file's genericity rule) would phrase them differently today.

## Workspace layout

- `crates/postbud-core` — pure policy, no I/O: addresses, retry schedule,
  DSN parsing, tenant authorization.
- `crates/postbud-db` — Postgres: queue, suppression list, delivery
  history. sqlx runtime API (no live DB needed to build).
- `crates/postbud-relay` — the handoff to Postfix + the worker loop.
- `crates/postbud-api` — axum HTTP API. Adding `Tenant` as a handler
  argument is what protects a route — one seam, no endpoint can forget.
  `Admin` is the same seam for the admin surface.
- `crates/postbud-cli` — the `postbud` binary.
- `ui/admin` — the admin SPA (Vite + Svelte 5 runes + Tailwind 4 +
  daisyUI 5). `dist/` is committed; `scripts/build-ui.sh` refreshes it.
- `docs/postfix/` — relay config, the bounce pipe, the RCPT allowlist.
- `deploy/` + `flux/` — reference kustomize deployment, Flux-pulled.

## Development

```sh
docker compose up -d          # Postgres 18 on 5434
cp .env.example .env
cargo run -p postbud-cli -- migrate
cargo run -p postbud-cli -- tenant add --name my-app --domain example.com
cargo run -p postbud-cli -- serve     # API (ADMIN_TOKEN in .env enables /admin)
cargo run -p postbud-cli -- worker    # delivery, separate process
cargo test --workspace
```

`serve` and `worker` are separate commands on purpose: the API must stay
responsive while the relay is unreachable.

Run `cargo fmt --all` before every commit. Commit messages carry no
attribution trailers.

## Language policy

**English throughout, including `docs/`.** The only Norwegian word that
carries meaning is the name.

## Status

Deployed and verified end to end: submit → deliver → bounce → suppress,
SPF/DKIM/DMARC passing at the major receivers, admin surface
browser-verified, SMTP submission closed to everything but the worker.

DB-backed tests skip politely when there is no database to reach
(`postbud_db::testsupport::pool_or_skip`) -- but NEVER in CI, where a skip
is not politeness, it is the suite quietly shrinking to the tests that
need nothing and passing green. Note the skip is silent unless
`-- --nocapture`, since cargo captures the output of tests that pass.

**Not built yet:** inbound mail (see README "Not built").
