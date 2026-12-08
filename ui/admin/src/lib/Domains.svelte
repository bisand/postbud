<script>
  import { api, me, fmtTime } from "./api.svelte.js";

  let rows = $state(null);
  let relay = $state(null);
  let error = $state("");
  let notice = $state("");
  let confirmEnd = $state(null);
  let copied = $state("");

  // Add form.
  let domain = $state("");
  let selector = $state("pb2026a");
  let publicKey = $state("");
  let spf = $state("");
  let mx = $state("");
  let dmarcPolicy = $state("");

  async function load() {
    error = "";
    try {
      // The relay's identity is not a property of any one domain — it is
      // the machine all of them leave from — so it loads beside the list
      // rather than inside it.
      const [domainRows, relayView] = await Promise.all([api("/domains"), api("/relay")]);
      rows = domainRows;
      relay = relayView;
    } catch (e) {
      error = e.message;
    }
  }

  async function add(event) {
    event.preventDefault();
    error = "";
    notice = "";
    try {
      const created = await api("/domains", {
        method: "POST",
        body: JSON.stringify({
          domain: domain.trim(),
          dkim_selector: selector.trim(),
          // Empty: postbud generates the key and signs itself.
          dkim_public_key: publicKey.trim() || null,
          spf_expected: spf.trim() || null,
          mx_expected: mx.trim() || null,
          dmarc_policy_expected: dmarcPolicy || null,
        }),
      });
      notice = `${created.domain} registered — publish the records below; the worker checks them within a minute, then every 15 minutes until all are green.`;
      domain = "";
      publicKey = "";
      dmarcPolicy = "";
      spf = "";
      mx = "";
      await load();
    } catch (e) {
      error = e.message;
    }
  }

  async function endDomain(id) {
    error = "";
    try {
      await api(`/domains/${id}`, { method: "DELETE" });
      confirmEnd = null;
      await load();
    } catch (e) {
      error = e.message;
      confirmEnd = null;
    }
  }

  async function copy(value, key) {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // Clipboard API can be denied; fall back to a prompt-free select.
      const ta = document.createElement("textarea");
      ta.value = value;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    copied = key;
    setTimeout(() => (copied = ""), 1500);
  }

  function statusOf(check, kind) {
    if (!check) return null;
    return check[`${kind}_status`];
  }
  function observedOf(check, kind) {
    return check?.[`${kind}_observed`];
  }
  const badgeClass = {
    ok: "badge-success",
    missing: "badge-warning",
    mismatch: "badge-error",
  };

  $effect(() => {
    load();
  });
</script>

<div class="flex flex-col gap-4">
  {#if notice}<div class="alert alert-success text-sm py-2">{notice}</div>{/if}
  {#if error}<div class="alert alert-error text-sm py-2">{error}</div>{/if}

  {#if relay}
    <div class="card bg-base-100 border {relay.check?.valid ? 'border-success/40' : 'border-base-300'}">
      <div class="card-body gap-3">
        <div>
          <h2 class="card-title text-base">
            Relay identity
            {#if relay.expected_host}<span class="font-mono text-sm opacity-70">{relay.expected_host}</span>{/if}
          </h2>
          <p class="text-xs opacity-60">
            {#if !relay.expected_host}
              RELAY_PUBLIC_HOST is not set — nothing to check against.
            {:else if relay.check}
              last checked {fmtTime(relay.check.checked_at)} —
              {#if relay.check.valid}
                <span class="text-success font-semibold">verified</span>, re-checked daily
              {:else}
                <span class="text-warning font-semibold">not verified</span>, re-checked every 15 min
              {/if}
            {:else}
              never checked yet — the worker picks it up within a minute
            {/if}
          </p>
        </div>

        {#if relay.check}
          <div class="overflow-x-auto">
            <table class="table table-sm">
              <tbody>
                <!-- Status first, like the domain tables: on a narrow screen
                     the row scrolls, and the verdict is the one column that
                     must never be the part that scrolls away. -->
                {#each [["forward", "Forward DNS", "the host resolves to the address mail comes from"], ["ptr", "Reverse DNS (PTR)", "that address resolves back to the host"], ["helo", "SMTP greeting", "the relay announces the same host"]] as [kind, label, why]}
                  <tr>
                    <td class="align-top">
                      {#if relay.check[`${kind}_status`]}
                        <span class="badge badge-sm {badgeClass[relay.check[`${kind}_status`]] ?? ''}">
                          {relay.check[`${kind}_status`]}
                        </span>
                      {:else}
                        <!-- helo only: the relay was unreachable. Our outage,
                             never its configuration. -->
                        <span class="badge badge-sm badge-ghost" title="the relay could not be reached">unknown</span>
                      {/if}
                    </td>
                    <td class="align-top">
                      <div>{label}</div>
                      <div class="text-xs opacity-50">{why}</div>
                    </td>
                    <td class="align-top font-mono text-xs opacity-70 break-all">
                      {relay.check[`${kind}_observed`] ?? "–"}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          <p class="text-xs opacity-60">
            Receivers judge a sending IP on all three agreeing. The PTR is set by
            whoever owns the address, not in any zone you control here.
          </p>
        {/if}
      </div>
    </div>
  {/if}

  {#if !rows}
    <span class="loading loading-spinner"></span>
  {:else}
    {#each rows as d (d.id)}
      <div class="card bg-base-100 border {d.check?.valid ? 'border-success/40' : 'border-base-300'}">
        <div class="card-body gap-3">
          <div class="flex items-start justify-between gap-2 flex-wrap">
            <div>
              <h2 class="card-title text-base">{d.domain}</h2>
              <p class="text-xs opacity-60">
                {#if d.check}
                  last checked {fmtTime(d.check.checked_at)} —
                  {#if d.check.valid}
                    <span class="text-success font-semibold">verified</span>, re-checked daily
                  {:else}
                    <span class="text-warning font-semibold">not verified</span>, re-checked every 15 min
                  {/if}
                {:else}
                  never checked yet — the worker picks it up within a minute
                {/if}
              </p>
            </div>
            {#if me.write}
              <div>
                {#if confirmEnd === d.id}
                  <button class="btn btn-xs btn-error" onclick={() => endDomain(d.id)}>Confirm remove</button>
                  <button class="btn btn-xs btn-ghost" onclick={() => (confirmEnd = null)}>Cancel</button>
                {:else}
                  <button class="btn btn-xs" onclick={() => (confirmEnd = d.id)}>Remove</button>
                {/if}
              </div>
            {/if}
          </div>

          <p class="text-sm opacity-70">
            Publish these records in the DNS zone for
            <code>{d.domain.split(".").slice(-2).join(".")}</code>. SPF, DKIM
            and MX must match exactly — the checker compares what DNS actually
            serves, including that the DKIM key is the one the relay signs
            with. The DMARC row is your published policy as last seen, not a
            value postbud requires.
          </p>

          <div class="overflow-x-auto">
            <table class="table table-sm">
              <thead>
                <tr><th>Status</th><th>Type</th><th class="hidden sm:table-cell">Name</th><th>Value</th><th></th></tr>
              </thead>
              <tbody>
                {#each d.records as r (r.kind)}
                  {@const st = statusOf(d.check, r.kind)}
                  <tr>
                    <td>
                      {#if st}
                        <span class="badge badge-sm {badgeClass[st] ?? ''}" title={observedOf(d.check, r.kind)}>{st}</span>
                      {:else}
                        <span class="badge badge-sm badge-ghost">pending</span>
                      {/if}
                    </td>
                    <td>{r.type}</td>
                    <td class="hidden sm:table-cell"><code class="text-xs break-all">{r.name}</code></td>
                    <td class="max-w-xs sm:max-w-md">
                      <code class="text-xs break-all line-clamp-2" title={r.value}>{r.value}</code>
                      {#if r.prescribed === false && r.note}
                        <div class="text-xs opacity-60 mt-1">{r.note}</div>
                      {/if}
                      {#if st === "mismatch" && observedOf(d.check, r.kind)}
                        <div class="text-xs text-error mt-1">seen: {observedOf(d.check, r.kind)}</div>
                      {/if}
                    </td>
                    <td class="text-right">
                      <button class="btn btn-xs" onclick={() => copy(r.value, d.id + r.kind)}>
                        {copied === d.id + r.kind ? "✓" : "Copy"}
                      </button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>

          <!-- A `rua` pointing at another domain is only honoured if that
               domain publishes its consent. Nothing else on this card
               notices it missing: the DMARC record itself stays valid
               while every receiver quietly stops sending reports. -->
          {#if d.check?.report_auth_status === "missing"}
            <div class="alert alert-warning text-sm py-2">
              <div>
                <span class="font-semibold">DMARC reports are not being delivered.</span>
                {d.check.report_auth_observed}
                <div class="opacity-80 mt-1">
                  Publish that name as a TXT record with the value
                  <code>v=DMARC1</code> in the receiving domain's zone.
                </div>
              </div>
            </div>
          {:else if d.check?.report_auth_status === "ok"}
            <p class="text-xs opacity-60">
              DMARC reports authorised: <code>{d.check.report_auth_observed}</code>
            </p>
          {/if}

          <!-- Every message from this domain leaves with
               bounces@<domain> as its envelope sender, and a DSN comes
               back to exactly that. If the relay will not take it the
               bounces are discarded in silence -- and a receiver that
               verifies the envelope sender may refuse the original mail
               over an address that does not resolve. -->
          {#if d.check?.bounce_status === "missing"}
            <div class="alert alert-warning text-sm py-2">
              <div>
                <span class="font-semibold">Bounces for this domain are being discarded.</span>
                {d.check.bounce_observed}
                <div class="opacity-80 mt-1">
                  Add <code>bounces@{d.domain}</code> to the relay's recipient
                  allowlist and route it to the bounce pipe. Until then no
                  address here can ever be suppressed, and a receiver that
                  verifies the envelope sender may reject the mail outright.
                </div>
              </div>
            </div>
          {:else if d.check?.bounce_status === "mismatch"}
            <div class="alert alert-warning text-sm py-2">
              <div>
                <span class="font-semibold">The relay is not the final destination for this domain.</span>
                {d.check.bounce_observed}
              </div>
            </div>
          {:else if d.check?.bounce_status === "ok"}
            <p class="text-xs opacity-60">
              Bounce mailbox reachable: <code>bounces@{d.domain}</code>
            </p>
          {/if}
        </div>
      </div>
    {:else}
      <div class="card bg-base-100 border border-base-300">
        <div class="card-body">
          <p class="text-sm opacity-70">
            No sending domains registered. Register the domains your tenants
            send as, and the worker will verify their DNS continuously.
          </p>
        </div>
      </div>
    {/each}
  {/if}

  {#if me.write}
    <div class="card bg-base-100 border border-base-300">
      <div class="card-body gap-3">
        <h2 class="card-title text-base">Register domain</h2>
        <p class="text-sm opacity-70">
          postbud generates the DKIM key and signs with it — publish the
          records it shows and you are done. Paste a public key only for a
          key the relay itself signs with; the checker then verifies DNS
          serves <em>exactly that key</em>.
        </p>
        <form class="flex flex-col gap-2" onsubmit={add}>
          <div class="flex flex-wrap gap-2">
            <label class="form-control">
              <span class="label-text text-xs mb-1">Domain</span>
              <input class="input input-bordered input-sm w-56" bind:value={domain} required placeholder="mail.example.com" />
            </label>
            <label class="form-control">
              <span class="label-text text-xs mb-1">DKIM selector</span>
              <input class="input input-bordered input-sm w-32" bind:value={selector} required />
            </label>
            <label class="form-control">
              <span class="label-text text-xs mb-1">MX target (optional)</span>
              <input class="input input-bordered input-sm w-56" bind:value={mx} placeholder="relay hostname for bounces" />
            </label>
            <!-- Optional, and blank is a real answer: with no level stated
                 the check still verifies the policy is READABLE, which
                 matters because DMARC fails open — an unparseable p= tag
                 protects nothing while still looking like a valid record. -->
            <label class="form-control">
              <span class="label-text text-xs mb-1">Expected DMARC policy (optional)</span>
              <select class="select select-bordered select-sm w-40" bind:value={dmarcPolicy}>
                <option value="">no opinion</option>
                <option value="none">p=none</option>
                <option value="quarantine">p=quarantine</option>
                <option value="reject">p=reject</option>
              </select>
            </label>
          </div>
          <label class="form-control">
            <span class="label-text text-xs mb-1">DKIM public key (blank = generate; paste only for a relay-held key)</span>
            <textarea class="textarea textarea-bordered textarea-sm font-mono text-xs" rows="2" bind:value={publicKey}></textarea>
          </label>
          <label class="form-control">
            <span class="label-text text-xs mb-1">Expected SPF (blank = installation default)</span>
            <input class="input input-bordered input-sm font-mono" bind:value={spf} placeholder="v=spf1 ip4:… -all" />
          </label>
          <div><button class="btn btn-sm btn-primary">Register</button></div>
        </form>
      </div>
    </div>
  {/if}
</div>
