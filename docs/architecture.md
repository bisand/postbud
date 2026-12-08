# Architecture

The decisions, and what each one is protecting against. Written down
because every one of them is cheap now and expensive after the first
production send.

## 1. postbud is not an MTA

Delivery stays with Postfix: MX resolution, per-destination concurrency and
rate limiting, TLS policy against thousands of differently-broken receivers,
DSN generation, queue management on the wire. That is decades of accumulated
edge cases, and reimplementing it in Rust would be trading all of it for a
weekend's work.

postbud owns what Postfix structurally cannot:

- **The suppression list.** Postfix has no concept of "never send here
  again".
- **Per-message delivery status the sending application can query.**
  An application's own dispatch log records that a message was handed
  off; it can never record whether it arrived, because the answer turns
  up minutes later in a log file.
- **Per-tenant authentication bound to sending domains.** One SASL
  credential on a shared relay lets any product send as any other.

## 2. One rail, not two

Applications often already have some outbound-mail machinery of their
own — a queue, a retry loop, a transport. postbud must **replace** that
delivery path, not sit beside it. Two rails means two suppression lists,
and a suppression list that disagrees with itself is worse than none: one
system keeps writing to an address the other has already learned is dead,
and the receiving provider scores the IP, not the sender.

The application keeps whatever internal queueing it likes — the cutover
point is only where mail leaves the application: it goes to postbud's
API, and nowhere else.

## 3. One identifier survives all three hops

The cost of putting a service in front of the relay is a third hop:
application → postbud → Postfix → the internet. Each hop is somewhere mail
can get stuck and a separate log to correlate.

That cost is paid once, at the start, by carrying one identifier through:

| Hop | Identifier |
| --- | --- |
| Application → postbud | the caller's idempotency key (its own id for the business event) |
| postbud → Postfix | Postfix's queue id, read from `250 2.0.0 Ok: queued as …` and stored on the message |
| Bounce → postbud | the same queue id, in the DSN's `X-Postfix-Queue-ID` |

A subtlety worth stating because it is easy to get backwards:
`X-Postfix-Queue-ID` in the `message/delivery-status` part is the queue id of
the **original** message, not of the bounce. That is precisely why it works
as a join key, and it is what lets a bounce arriving Thursday be tied to an
invoice sent Monday. `postbud-relay` pins the response format in a test,
because the day Postfix rephrases that line is the day bounce correlation
silently stops working.

## 4. The retry window

The in-app retry loops postbud replaces typically retry on something like
`[1s, 5s, 30s, 60s, 120s]` and give up after five attempts — a total
window of a few minutes, after which the message is gone and the only
trace is an advisory nothing consumes.

Against a hosted API that never reboots, this is invisible. Against a single
self-hosted VM that takes kernel updates, any outage longer than four
minutes destroys invoices with no record. postbud persists on accept and
retries over **just over two days** (`postbud-core::retry`), front-loaded
because most relay failures are a restart that clears in seconds, then
spread out because after an hour the cause needs a human.

`retry_window_survives_an_overnight_outage` fails if that window is ever
shortened below a day. It is the test the crate exists for.

## 5. Throughput, and where the queue actually is

**Postgres is the queue.** Not a stage in front of one: the row in
`message` is the only thing that decides what gets sent. That is forced
rather than chosen — the accepting transaction must consult the
suppression list, dedup on the idempotency key and record the delivery
anyway, so any separate broker would be a second write of the same fact,
with the classic failure of a commit whose publish then fails. A message
queued but never announced is invisible mail.

The pieces that make Postgres enough:

- **Claiming is `for update skip locked`.** Any number of workers may run
  at once; they take disjoint batches with no coordination. That is
  work-stealing, deliberately not round-robin — a partition assigned up
  front leaves one worker stuck behind a slow receiver while its
  neighbours idle.
- **`NOTIFY` inside the accepting transaction** wakes a worker in
  milliseconds instead of at the next poll. It cannot arrive before the
  row it refers to is visible, and cannot arrive at all if the
  transaction rolls back. It is only a wake-up: losing it costs latency
  and nothing else.
- **The poll stays, and is load-bearing.** A retry becomes due at a time
  in the future that nothing can announce when it arrives, so
  `WORKER_IDLE_MS` remains the floor under everything.
- **`WORKER_CONCURRENCY` deliveries in flight per worker.** A batch used
  to be relayed strictly one message at a time, so claiming twenty bought
  nothing; concurrency, not batch size, is what makes a burst drain.
  Attachments for a whole batch load in one query for the same reason.
  The SMTP connection pool is sized to the same number, or the queueing
  simply moves one layer down where nothing can see it.

Sizing is a chain, and every link has to clear the next: workers ×
concurrency must stay under Postfix's per-client connection limit;
`DATABASE_MAX_CONNECTIONS` must clear `WORKER_CONCURRENCY + 1` (the extra
one is held permanently by the notification listener); and workers ×
`DATABASE_MAX_CONNECTIONS`, plus the API's and the purge job's, must stay
under Postgres's own `max_connections`.

**The ceiling above all of it is the relay.** One Postfix, one IP, by
design (section 9). Postfix owns per-destination concurrency and rate
limiting; past a certain rate, pushing harder only moves mail into its
queue, which is what its queue is for. Tuning postbud past that point
optimises the wrong hop.

## 6. Suppression semantics

**Only a permanent failure about the recipient suppresses.** The asymmetry
is deliberate and runs through the whole codebase: a needless retry costs a
connection, a wrong "permanent" costs an invoice and a customer who quietly
stops hearing from you. A full mailbox is `4.2.2` and must never suppress —
it is the most common way a naive suppression list starts silently dropping
real mail.

Permanence alone is not the test, because a 5xx answers "will retrying
help?" rather than "does this mailbox exist?". `5.7.x` is the security and
policy class: a sending domain at DMARC `p=reject` whose SPF and DKIM both
break earns one for every message it sends, each naming a recipient who is
perfectly fine. Reading those as hard bounces would suppress every address
mailed during an outage on postbud's own side of the wire — globally, for
every tenant, recoverable only by a human lifting them one at a time.
`should_suppress` is therefore an allowlist of the codes that name the
address: `5.1.1`, `5.1.2`, `5.1.3`, `5.1.6`, `5.1.10` and `5.2.1`.
`5.1.7`/`5.1.8` are excluded because they name the *sender's* address,
`5.2.3` because an oversized message proves the mailbox works, and `5.0.0`
because a code carrying no information must not be read as bad news.
Everything else is still permanent, still recorded, still never retried —
it just costs nobody their mail.

The code is not always the truth, though, which is why the receiver's own
words are a second signal. Sendmail-derived servers answer a nonexistent
mailbox with `553 5.3.0 ... No such user here` — a dead address filed
under MAIL SYSTEM, a class where nothing may suppress and nothing should.
A short list of unambiguous phrases (`no such user`, `user unknown`,
`recipient not found`, `mailbox not found`, `no mailbox here`) rescues
exactly that case. It is short on purpose: every phrase names the
RECIPIENT as missing, and none can be produced by a full mailbox, a policy
rejection or a broken relay. "does not exist" is deliberately absent,
because a missing domain says it too. Both signals sit behind the
permanence check — a receiver that defers while saying "user unknown" is
contradicting itself, and the safe reading of a contradiction is the one
that keeps writing to the address.

**Bounce-driven suppressions are global; manual ones are per-tenant.** A
hard bounce is a fact about the mailbox, not about who was writing to it, so
one product learning an address is dead protects the other's reputation too.
A human deciding not to write to someone is a fact about that product only.

**Lifting is a soft delete.** "Suppressed on the 3rd, lifted on the 9th" is
the history someone needs when a customer reports they stopped receiving
invoices. A hard delete answers nothing.

**A suppressed submission is recorded, not rejected.** It returns 202 with
`status: "suppressed"`. The request was well-formed and postbud made a
decision about it; failing the call would tell the caller their code is
wrong when it is the address that is dead.

## 7. Where each piece runs

| | Runs on | Holds |
| --- | --- | --- |
| postbud + Postgres | wherever the apps run | queue, suppression list, delivery history, message bodies |
| Postfix + queue reporter + map server | three containers in one pod on the relay node, `hostNetwork` for port 25 | the IP reputation |

The relay holds no application credentials. DKIM signing has moved into
postbud: registering a sending domain generates its keypair, the private
half is stored in Postgres (never returned by the API), and the delivery
worker signs each message before handing it over. Adding a domain is then
one form -- no Secret to edit, no opendkim tables, no relay restart. The
cost is that the key is in the database and its backups, which is
accepted: whoever holds the database already holds the queue and every
message body. The relay used to run opendkim as a milter with keys from a
mounted Secret; those keys were imported into postbud and opendkim
removed, so the relay now holds no key at all.

**The relay's recipient tables follow the registry.** Which domains the
relay receives for, that `bounces@` is a mailbox on each, and that
`abuse@`/`postmaster@`/`no-reply@` forward to the operator are the same on
every registered domain, so they are not files: `postbud relay-maps`, a
third container in the relay pod, answers them over Postfix's
`socketmap` protocol on `127.0.0.1:10027`, from a copy of
`GET /v1/relay/domains` refreshed every 30 seconds. Registering a domain
is then the whole job; the ConfigMap's files were mounted with `subPath`,
saw no update, and every new domain cost a relay restart.

Considered and not taken: `pgsql:` maps would put database credentials on
the relay, which holds none, and a second reader of the schema; postbud
speaking socketmap itself would mean an unauthenticated protocol on the
API's NodePort, which listens on every interface. The sidecar holds the
bounce token it already had and binds loopback.

It fails toward retrying. A failed refresh keeps the last good list.
Before the first successful one every lookup answers TEMP, which Postfix
turns into a 4xx -- never NOTFOUND, which would be a 5xx and a lost
bounce. Postfix also consults these tables for OUTBOUND mail (alias
expansion), so while the map server is down the worker's handoffs defer
too; the worker retries for two days, and the gap is the one a relay
restart already cost. Anything installation-specific -- a domain that
receives but does not send, an extra alias -- stays in the static
`virtual` and `virtual_recipients` files, listed in main.cf before the
socketmap:

```
virtual_mailbox_domains = socketmap:inet:127.0.0.1:10027:domains
virtual_mailbox_maps    = texthash:/etc/postfix/virtual_recipients, socketmap:inet:127.0.0.1:10027:mailboxes
virtual_alias_maps      = texthash:/etc/postfix/virtual, socketmap:inet:127.0.0.1:10027:aliases
```

**Only the delivery worker may inject mail.** Postfix's `mynetworks` is
loopback plus the network the worker actually submits from — and nothing
wider. A broader trusted range (a VPN, an office network) would let any
machine on it relay directly, bypassing the suppression list, the
idempotent dedup and the delivery record; with the narrow rule, every
message on the wire has passed the API. Port 25 from the internet stays
open solely for inbound bounces to the RCPT allowlist —
`reject_unauth_destination` refuses relay from strangers as it always
did.

If the relay is down, postbud keeps accepting and queueing, and the
`relayhost` escape hatch can point elsewhere while it is drained. If the
cluster is down, the applications are down too, so there is nothing to send.

## 8. Personal data has the tenant's retention

Invoices carry names, addresses and amounts, and a recipient's address is
personal data in itself. postbud processes it on behalf of its tenants
(GDPR Art. 28), so how long it is kept is the tenant's decision, made per
tenant: `retention_days` (default 30), set with `postbud tenant add
--retention-days` or `postbud tenant retention <name> <days>`, shown in the
admin's tenant list. A tenant can then tell its users exactly that:
"addresses are erased from the mail log after N days".

Once a finished message is older than its tenant's retention, `postbud
purge` (a daily CronJob):

- deletes attachments and blanks body, subject and sender display name;
- turns every address into `***@domain`: `rcpt_to`, `reply_to`, and any
  address quoted in `last_error`, relay state or delivery-attempt detail;
- empties the raw DSN of its bounce reports and redacts their
  `final_rcpt` and diagnostic. Bounces run on their own clock, since one
  can arrive after its message was redacted; a bounce matching no
  message has no tenant and is kept `BODY_RETENTION_DAYS`.

What stays is the **delivery record**: status, timestamps, tenant, queue
id, SMTP codes, the receiving domain. It answers "how much did we send and
how did it go" and identifies nobody. This is the one place the
insert-only evidence tables are rewritten -- storage limitation outranks
that discipline.

**The suppression list holds no addresses.** It must outlive any
retention (a dead mailbox stays dead), so it keeps an HMAC-SHA256 of the
lowercased address under `ADDRESS_HASH_KEY` plus `***@domain` for display.
A send is checked by hashing the candidate; the API's and admin's
`?address=` filters hash too (the admin also matches on domain). The key
lives in the environment, out of band like every other secret and never
in Postgres, so a database backup alone cannot be dictionary-attacked back
into addresses. Losing the key empties the list in effect. `migrate`
hashes rows written before this existed, and a row not yet hashed still
matches on its plain address, so nothing slips through mid-rollout.

## 9. Deliberately not built

- **Inbound mail.** The relay accepts a short RCPT allowlist — bounces,
  `abuse@`, `postmaster@`, DMARC reports — and rejects everything else
  before any content is accepted, which is what keeps it free of a
  filtering stack and comfortable in 2 GB. A real inbound MX means either
  a larger relay VM or content scanning next to the applications, and the
  second is the better answer.
- **An SMTP submission listener in postbud.** The API is the only way in;
  the relay accepts submission from nowhere but the delivery worker
  (section 7). Writing a submission server here would only be worth it to
  give SMTP callers the suppression list and the delivery record; if that
  day comes, it is a component, not a redesign.
- **Templates, scheduled sending, open/click tracking.** The applications
  own their content. Tracking pixels in particular are a reputation and
  privacy cost with no upside for transactional mail.
- **Multiple relays / failover.** One relay, one IP, one reputation. Adding
  a second IP splits reputation at exactly the volume where it is already
  thin.

## 10. The admin surface

`/admin` is a Svelte 5 + daisyUI app compiled into `ui/admin/dist`
(checked in, embedded into the binary with `include_dir` — cargo never
needs node; CI proves dist matches source).
It serves a dashboard, the delivery log with per-message attempt history
and joined bounces, the suppression list (block/lift, global or
per-tenant), tenant administration (create, edit domains, deactivate,
rotate key — rotation kills the old key in the same statement), and the
raw bounce feed.

The unbounded lists (messages, suppressions, bounces) are **keyset-paged**
end to end: the API returns `{items, next}` where `next` is the cursor for
the following page, discovered by fetching one row beyond the limit — no
OFFSET, no COUNT(*), so page fifty costs what page one costs. The message
detail is a route (`#messages/{id}`), so the browser's Back button returns
to the list with its filters and page intact. The tenant list is
deliberately unpaged — it is bounded by the number of sending systems.

Authentication has two independent paths:

- **OIDC login** (optional): postbud is a relying party against any
  spec-compliant issuer (`ADMIN_OIDC_ISSUER`, `ADMIN_OIDC_CLIENT_ID`).
  The SPA runs authorization-code + PKCE; the code exchange is proxied
  through `/admin/api/oidc/token` (no issuer CORS, optional client
  secret stays server-side); API calls carry the id_token, verified
  against the issuer's JWKS (iss, aud = our client id, exp, RS256).
  The issuer owns accounts and passwords; **authorization stays here**,
  in the `admin_user` table, managed from the Users section: each grant
  is an email or subject id with a role — `admin` (everything) or
  `viewer` (sees everything, changes nothing; mutations answer 403).
  Grants are soft-ended, never deleted; a role change is an end plus a
  new row; the last admin can be neither removed nor demoted (checked
  under row locks, so two concurrent removals cannot both succeed).
  While the table is empty, the `ADMIN_OIDC_USERS` environment
  allowlist governs — the bootstrap window — and the first row closes
  it, after which the variable can be dropped.
  Mutating endpoints take the `AdminWrite` extractor and read endpoints
  `Admin`, so no handler can forget to ask; every audit field
  (`suppression.source`, `removed_by`, `created_by`…) carries the
  actor's name, never a generic "admin".
- **`ADMIN_TOKEN`** — the break-glass and machine path, deliberately
  separate from the tenant keys: a tenant key sends mail, the admin
  credential mints and revokes tenant keys. An issuer outage must not
  lock the operator out of their own mail admin.

With neither configured the surface answers an honest 503. The API port
should never be on the public internet (firewall it to a private
network); these credentials are defence in depth, not the only wall.

**Keeping the session alive.** The issuer hands out a long-lived,
rotating refresh token on every code exchange. The proxy KEEPS it: it is
split out of the issuer's answer and returned as an HttpOnly cookie
(`Path=/admin/api/oidc`, `SameSite=Strict`), and `POST
/admin/api/oidc/refresh` is the only way to spend it — no request body,
the credential is the cookie. The id_token itself lives in a module
variable in the page and nowhere else. localStorage and sessionStorage
are equally open to an XSS (same origin, same JavaScript); what matters
is not the store but the LIFETIME of what sits in it, and a page that
can only spend the hour already running cannot mint itself a month. The
browser refreshes once on boot (nothing survives a reload in memory, so
the cookie is what says a session exists) and once on a 401, sharing one
in-flight exchange per tab so concurrent calls do not spend the cookie
several times. The route answers 401 when there is no cookie (do not
retry) and 400 when the issuer refused one (the rotation race between
two tabs — retry once), and it never passes the issuer's error body
through, because a reused-token error names the token.
`POST /admin/api/oidc/logout` clears the cookie, which sign-out awaits
before handing the navigation to the issuer: without it the refresh
token outlives the logout and the next visit signs the user back in, on
a shared machine as whoever was there before.

The cookie's `Max-Age` is 12 hours (`REFRESH_COOKIE_MAX_AGE` in
`oidc.rs`), well short of what the issuer would allow — long enough for a
working day, short enough not to carry the session overnight. That bound
is what pays for the session now surviving a closed tab, which the old
sessionStorage behaviour deliberately did not allow.

`Secure` is set when the request actually arrived over TLS
(`X-Forwarded-Proto`), and not otherwise. This is **weaker** than setting
it unconditionally, and it has to be: the admin surface is legitimately
served over plain HTTP on a private network — the hand-rolled SHA-256 in
`ui/admin/src/lib/oidc.js` exists for exactly that reason — and a
`Secure` cookie is never stored over plain HTTP on a non-loopback host,
so an unconditional flag would mean nobody could log in at all. Here the
tailnet, not TLS, is the confidentiality boundary: a deployment
property, not an oversight. Serving the admin over TLS (below) gets the
stronger flag automatically.

**It depends on the issuer reissuing an `id_token`, which is not
guaranteed.** OIDC Core §12.1 permits a refresh grant to answer with an
access token alone, and an issuer that does costs nothing visible: the
boot refresh gets its 200, postbud finds no credential it can
authenticate with, and the login gate appears anyway. That is why
`refreshSession` treats a 200 without an `id_token` as a failed refresh
rather than a success — there is no honest alternative short of
validating access tokens server-side, a larger change than this one.
This was not hypothetical: it was the deployed behaviour when the cookie
half shipped, measured 2026-10-31, and every refresh failed that check
for a day. `scope` already came back as `openid profile email`, so it was
never a missing scope on the request; the issuer simply did not mint an
id_token on that grant. Fixed where it belonged, at the issuer, and live
since 2026-11-01 — verified against the deployment rather than a mock:
the refresh endpoint answers with `id_token` present and `refresh_token`
absent, and the admin survives a reload.

The issuer **does** rotate on the refresh grant — it revokes the token
presented and returns its replacement — so the rotated cookie here and
the browser's 400 retry are live paths rather than speculation. Worth
stating because the replacement is invisible from the page by design: it
leaves only in `Set-Cookie`, never in the body, so spending the cookie
repeatedly from JavaScript looks exactly like a non-rotating issuer. It
is the cookie jar carrying each new value.

The window where only the cookie half worked is worth remembering for
what it cost: nothing was stored in the page, so a reload signed the
operator out, where the previous `sessionStorage` behaviour had survived
it. A feature can be complete on this side and still deliver a
regression, and no test here could have said so.

Two further honest limits. The issuer's `end_session` does not revoke the
refresh token, so a token already stolen dies when it expires; clearing
the cookie is all this side controls, and a revoke route belongs at the
issuer. And `ADMIN_TOKEN` is a static credential with no refresh behind
it: a break-glass session acquires no cookie, the refresh route answers
it 401, and it must be typed again after a reload.

**Serving it over TLS on a private network.** The plain HTTP port stays
reachable from the private network as the break-glass path, and a
reverse proxy on the same host adds `https://<host>/admin` on 443. Ours
is Tailscale Serve — a two-word command, an automatically renewed
Let's Encrypt certificate, and no listener on any public interface —
but any local proxy does. Worth doing even behind a VPN: the padlock
means the browser treats the origin as SECURE, which is what
`crypto.subtle`, service workers and cookie flags all gate on, and the
plain-HTTP fallbacks that exist for insecure origins stop being needed.
Remember to register the new origin's redirect URI with the OIDC issuer
alongside the old one, or login works on one address and silently 400s
on the other.

Everything the admin can do is READ or STATE: the evidence tables
(delivery attempts, bounce reports, suppression history) are only ever
read or superseded, never rewritten — lifting a suppression is a soft
delete with `removed_by`, the same discipline as everywhere else.

## 11. Domain verification

The Domains section holds the sending-domain registry: for each domain,
the expected SPF record, the DKIM selector and public key the message
is signed with (generated by postbud on registration), and the MX that routes bounces home. The UI renders these as
paste-ready DNS rows; the worker then checks reality against them —
every 15 minutes while anything is wrong (an operator mid-setup should
get feedback in minutes), daily once everything is green, because DNS
does not only start wrong, it also breaks later. Checks are insert-only
history: "when did it break, and for how long" is answerable.

The rules are pure (`postbud-core::dnscheck`) and encode two failures
that actually happened rather than hypotheticals: a SECOND SPF record on
the same name is reported as a PermError even when one of the two is
exactly right (RFC 7208 — receivers treat the domain as having no SPF at
all), and a published DKIM record is compared to the signing key
byte-for-byte, because a record with the wrong key looks fine to the eye
and fails at every receiver. DMARC follows the inheritance walk toward
the organizational domain, and a resolver failure SKIPS the check rather
than recording it — an outage at our resolver must not be written down
as every domain suddenly losing its DNS.

Checks use PUBLIC resolvers (Cloudflare, then Google), not the host's
own — found the hard way. A relay's ISP resolver had cached NXDOMAIN for
a name from before its records were published and kept serving that
negative answer, so the checker reported "missing" for records that were
live and correct everywhere else. The verdict must not depend on which
resolver the relay happens to be configured with; the question is what
the world's receivers see. `DNS_RESOLVERS` overrides (comma-separated
IPs, or `system` to restore the old behaviour).

**The relay's own identity is checked too**, on the same cadence and
shown above the domain list. A sending domain can have perfect SPF, DKIM
and DMARC and still be scored down, because receivers also judge the
machine mail came from on a three-way agreement: the host resolves
forward to the sending address, that address resolves back to the host
(the PTR), and the SMTP greeting announces the same host. Two of those
three rot silently — a provider hands out a generic PTR unless asked, and
a relay rebuilt from a fresh image greets as `localhost.localdomain`
until `myhostname` is set. Neither breaks a test send; both cost
reputation at the receivers that matter most.

`RELAY_PUBLIC_HOST` names what the relay should be called, deliberately
separate from `RELAY_HOST` (the private address mail is submitted
through). Unset means the check is off, and the UI says so rather than
showing a tick for a question nobody asked. The greeting is read straight
off the socket; a relay that cannot be reached records `unknown` rather
than a failure, because that is our outage and writing it down as a
misconfiguration would leave a lie in the history that outlives it.
There is one relay by design, so the expected host is configuration and
only the evidence is a table — `relay_check`, insert-only, migration
0005.
