# ADR-0085: Persistent collections with atomic, bounded, in-memory state

- **Status:** proposed
- **Date:** 2026-12-23
- **Version:** unreleased (post-v3.9.0)
- **PR:** none yet
- **Issue(s):** [#1227](https://github.com/corazawaf/coraza/issues/1227), [#1265](https://github.com/corazawaf/coraza/issues/1265)
- **Deciders:** @zedoraps
- **Category:** Feature

## Context and Problem

A rule in Coraza sees one transaction. It can't express "deny a client after 5 failed
logins in 10 minutes" or "300 requests per minute", which ModSecurity rules have
expressed with persistent collections for years. Today Coraza accepts `initcol` and
`expirevar` and ignores them, rejects `setvar:ip.x`, and loads `SecCollectionTimeout`
without effect. A copied rule set therefore loads and protects nothing.

Two earlier attempts ([#866](https://github.com/corazawaf/coraza/pull/866),
[#1261](https://github.com/corazawaf/coraza/pull/1261)) stopped at the same open
points: atomic updates, write-back semantics and TinyGo.

## Decision Drivers

- Counts must be exact when requests of one client run in parallel.
- An attacker chooses the keys (addresses, cookies). Memory, time per request and the
  life of an active block must not depend on that choice.
- Rule sets that exist must work unmodified: the OWASP CRS DoS plugins, CRS 3
  (`REQUEST-910`, `-912`, `-913`), the CRS 2.2 brute force rules, the rules posted in #1227.
- A configuration without state must cost and do what it did before.
- What is left out must fail when the rules are loaded.
- No new dependency, no background work, TinyGo.

## Considered Options

1. **Load at `initcol`, write back at the end** (ModSecurity v2). Two requests in flight
   both read 4 and both decide on 4. v2 repairs the stored sum by merging differences, but
   not the decision, and it needs a hook at the end of each transaction.
2. **A plain get/set engine** (#1261). `setvar:ip.x=+1` becomes a read and a write, so
   parallel requests lose counts.
3. **A rate limit action or operator** instead of collections. Smaller, but no existing
   rule set can use it, and "count on 401, block for 15 minutes, reset on success" would
   have to be configured in a new language.
4. **A store with atomic operations that every rule reads and writes directly.**

## Decision Outcome

Chosen: **option 4**. A persistent collection holds only the key it is bound to. Each
read asks the store and each action is one atomic operation on it. There is no copy in the
transaction, so there is nothing to write back or merge. A request that adds 1 and then
reads sees at least its own addition; a limit checked after the increment in the request
phase therefore can't be passed by sending in parallel.

### SecLang

| Construct | Behaviour |
| --- | --- |
| `initcol:<ip\|global\|session\|user>=<key>` | Binds the collection for this transaction. |
| `setsid:<key>`, `setuid:<key>` | Bind `SESSION` or `USER`; `SESSIONID` and `USERID` hold the key. |
| `setvar:ip.x`, `=v`, `=+n`, `=-n`, `setvar:!ip.x` | Set, add, subtract, remove. |
| `setvar:ip.timeout=<s>` | How long this record is kept after its last change. |
| `expirevar:ip.x=<s>` | Removes the variable after that time. |
| `SecCollectionTimeout <s>` | Default for `timeout`, 3600. |
| `IP:x`, `&IP:x`, `IP:/rx/`, `IP`, `!IP:x`, `%{ip.x}` | Read the live value. |
| `IP:KEY` | The key the collection is bound to, for logging. |
| `IP:__expire_x` | When `x` expires, in epoch seconds; absent without an expiry. |

`IP` and `GLOBAL` are what CRS uses. `SESSION` and `USER` are kept because they give a
second and third key within one request (address and account: only a counter per account sees
guesses spread over many addresses), because the rules in #1227 use `SESSION`, because
the session rules of CRS 2.2.9 use both, because `SESSIONID` and `USERID` load today and hold
nothing, and because each is one row in a table.

Left out. Rules that use these don't load, and the error names the replacement:

| Construct | Who uses it | Why not, and what instead |
| --- | --- | --- |
| `RESOURCE`, `setrsc` | the experimental profiling and scanner rules of CRS 2.2.9, and rule 981175 | It is a collection keyed by the path. `initcol:global=%{REQUEST_FILENAME}` gives the same, unless a rule set needs a site-wide `GLOBAL` as well. |
| `deprecatevar` | brute force tutorials (Loadbalancer.org, Liquid Web), with `deprecatevar=1/180` | It takes 1 off every 180 seconds, which is not the "n attempts in 3 minutes" these rules announce, and ModSecurity v3 refuses it. A window with `expirevar` is what they describe. |
| `IS_NEW` | CRS 2.2.9 rule 981054, "session id was not issued by us" | True for every session after a restart, an eviction or on a second server. With live reads it would also turn false at the first `setvar` of the same request. Test a variable of your own, `&SESSION:known "@eq 0"`. |
| `CREATE_TIME`, `LAST_UPDATE_TIME`, `UPDATE_COUNTER`, `UPDATE_RATE`, reading `TIMEOUT` | none that we found | A variable of your own holds the same: `TIME_EPOCH`, or a counter. |

### The store

`experimental/persistence` has the `Store` interface (`Get`, `All`, `Set`, `Add`, `Expire`,
`Delete`) and `MemoryStore`. A WAF gets its own `MemoryStore`;
`experimental.WAFConfigWithPersistence` passes one in, so a connector can keep it across a
reload or share it between WAFs on purpose.

`MemoryStore` has 16 shards, each a map behind a mutex, without goroutines, timers or scans.
Every operation does constant work. A client that floods one key keeps one shard busy, not the
others. Limits are constants: 16 MiB per collection (so that a flood of session ids
can't push out address counters), 32 variables per record, 64 bytes per name, 512 bytes per
value. Keys over 128 bytes are stored as their SHA-256. The size of a change is known before it is
stored: if it doesn't fit without evicting a block, it is refused and the old state kept. The
accounted size includes what the allocator adds; the tests hold the heap below 1.25 times the
limit, and below 1.4 times (measured: 1.29) when large records follow a flood of small ones, because a
Go map keeps the size of its peak. Reading creates nothing.

**Eviction.** Records are in one of three classes:

- *new*: no variable was written twice, a client seen once;
- *counted*: a variable was written again;
- *blocked*: hold a variable that was set (not added to) and has a running `expirevar`,
  which is how every surveyed rule set writes a block.

When a collection is full, the least recently used *new* record goes first while that class
holds more than a quarter of the space, then the least recently used *counted* one. *Blocked*
records are never evicted, but the class is capped at half of the space: past it, a further
block is kept as a *counted* record, and a record that is already *blocked* can't grow. So newcomers are always counted, the store never refuses
a client, and a flood can't lift a block that is in place. Blocks are recognised by how they
are written, not by name.

Without an `expirevar` flag (the plugin for ModSecurity v3, or a rule that denies on
the counter itself) a record is *counted*: a flood of addresses that each send one request
doesn't displace it, a flood of addresses that each send several can.

A million requests, each from another /64 and with another session id, leave 86,000 records in
33.5 MB (25 MiB on the heap), and a client that is blocked before stays blocked.

**Time.** Expiry uses the monotonic clock. A clock step neither lifts nor extends a block.
`__expire_x` is converted to wall time when it is read. A record lives until its timeout
after the last change or until its last variable expires, whichever is later. The clock is read
under the lock, so a request that waited can't move a deadline back.

**Failure policy: open.** If an operation fails, the rule continues as if the variable had not
changed. A limiter that denies everybody when its memory is full is the easier denial of
service. Refused operations and evictions of live records are logged as a warning with their
number, at most once a minute per WAF, as are times that are no number. `expirevar` counts such a
time as 0, as ModSecurity does, so that a block doesn't last forever by mistake; `ip.timeout` stays.
No log line has a key, which may be a session cookie, unless a rule logs it. The debug log at level
debug is the exception: it has each value that a rule compares, `SESSIONID` too.

**Multiphase evaluation** (a build tag) runs a rule before its phase when its variables are known. A
rule that initializes or changes a persistent collection, and a chain that reads one, runs only in its
own phase, or it would come before the `initcol` that it needs.

### Differences from ModSecurity

| | ModSecurity | Coraza |
| --- | --- | --- |
| Reads | v2: the state at `initcol` | live, as v3 |
| Second `initcol` of a collection | v2: ignored; v3: binds again | ignored; a warning if the key differs |
| `=-n` | v2: stops at 0, creates the variable; v3: no floor | stops at 0; no effect on an absent variable |
| `setvar:!x` | v2: the expiry stays | the expiry goes too |
| Record timeout against `expirevar` | v2: a record can go before its variable | the later of both |
| `expirevar` without a number | v2: 1 second or 0 | without `=`: 1 second; a literal that is no number doesn't load |
| Clock | wall | monotonic |
| Storage | v2: SDBM file shared by processes, `SecDataDir` | memory of the process, lost at a restart |
| `SecWebAppId` | part of the key | unused; each WAF has its own store |

`-n` on an absent variable does nothing so that a refund that arrives after the window can't
create a record. The first `initcol` wins because the rules in #1227 depend on it, and
because CRS 901320 (with `tx.enable_default_collections=1`) binds `IP` to the address *and a
hash of the User-Agent*: a client gets fresh counters by changing that header. A site that
counts must bind `IP` before CRS does.

### Recommended idioms

`expirevar` starts again on each call. With it on the counting rule, the window is "no hit
for n seconds", so a slow client is counted forever. A fixed window sets the expiry only if
none is running. Asking for the expiry, not for the variable, has no gap between two
requests:

```seclang
SecAction "id:1,phase:1,pass,nolog,setvar:ip.hits=+1"
SecRule &IP:__expire_hits "@eq 0" "id:2,phase:1,pass,nolog,expirevar:ip.hits=60"
```

Counting on a response lets the requests pass that were in flight when the limit was reached:
100 parallel wrong logins are 100 guesses. Where that matters, count in the request phase and
give back what was no failure. The [user guide](../persistent-collections.md) has both.

### Address keys

An IPv6 customer owns at least a /64, so a counter per address counts nothing. The new
transformation `t:ipv6Net64` turns an IPv6 address into its /64 and leaves an IPv4 address as
it is. A transformation also works on an address taken from a header, which a variable
`REMOTE_NET` would not.

### Compatibility

Configurations that contain these constructs change behaviour:

- `initcol:ip`, `expirevar:ip.x` and `SecCollectionTimeout` were ignored and now work.
- `setvar:ip.x` and `IP:x` were load errors and now load.
- `initcol` of an unknown collection, `expirevar:tx.x` and a `SecCollectionTimeout` that is no
  positive number loaded and are now load errors.
- `SESSIONID` and `USERID` never matched and now hold the key after `setsid` and `setuid`.
- `@rx` with a built-in key that Coraza lacks, `%{ip.timeout}`, was a pattern and is now a load error.

CRS 4 uses persistent collections only in rule 901320, off by default. It writes no
variable, so a default CRS configuration decides as before.

## Technical Discussion

The maintainers' triage of #1227 names what a new attempt has to solve:

> "#1261 is the open implementation PR (rebase of #866); it has conflicts with `main` and the engine interface still needs work before it can be merged (atomic updates for concurrent transactions on the same key, write-back semantics, TinyGo). A decision on whether to rebase it or restart from a redesigned interface is pending."
> — @fzipi ([comment](https://github.com/corazawaf/coraza/issues/1227#issuecomment-6099030795))

This record proposes the restart. From #1261 it takes the idea of a collection type that is
bound at `initcol` and the check of the collection name when the rule is loaded; no code was
copied.

## Participants

- @zedoraps — author
- @jptosso, @tty2 — earlier implementations (#866, #1261)
- @fzipi, @jcchavezs, @geoolekom — requirements and rule sets in #1227

## Consequences

- **Positive:** existing DoS and brute force rule sets work; counts are exact; memory is
  bounded; nothing changes for configurations without state.
- **Negative / follow-up:** state is per process, so two servers count separately and a restart
  forgets. People behind one address share its counters. A full store favours old blocks over
  new ones. A shared store (for instance Redis) fits the interface, but its latency is on the
  request path and it is not part of this change.

## References

- Issue: https://github.com/corazawaf/coraza/issues/1227
- Earlier PRs: https://github.com/corazawaf/coraza/pull/866, https://github.com/corazawaf/coraza/pull/1261
- ModSecurity v2 reference manual, "Persistent Storage"
- User guide: [Persistent collections](../persistent-collections.md)
