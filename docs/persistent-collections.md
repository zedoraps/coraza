# Persistent collections

A rule normally sees one request. A persistent collection keeps variables between requests, so
that rules can count and block: "deny a client after 5 failed logins in 10 minutes", "300
requests per minute". The design and the differences from ModSecurity are in
[ADR-0085](adr/0085-persistent-collections.md).

## Give the collection a key

A collection is empty until a rule says whose variables it holds. Do this in phase 1, before
any rule that counts, and before the Core Rule Set: the first key of a request stays.

```seclang
SecRule REMOTE_ADDR "@unconditionalMatch" \
    "id:100000,phase:1,pass,nolog,t:none,t:ipv6Net64,initcol:ip=%{MATCHED_VAR}"
```

`t:ipv6Net64` counts an IPv6 client by its /64 network. One customer owns at least that much, so
a counter per address would never reach its limit. IPv4 addresses stay as they are.

There are four collections: `IP` and `GLOBAL` (`initcol`), `SESSION` (`setsid`) and `USER`
(`setuid`).

A session id is a password for as long as the session lasts. Hash it before you use it as a key, so
that a rule that logs `%{session.key}` or `SESSIONID` doesn't log it. Coraza itself writes a key only
to a debug log of level 4 (debug) or higher, which has the value of every variable that a rule
compares, `SESSIONID` and `IP:KEY` as well as cookies.

```seclang
SecRule REQUEST_COOKIES:sid "!@rx ^$" "id:100001,phase:1,pass,nolog,t:none,chain"
    SecRule REQUEST_COOKIES:sid "@unconditionalMatch" "t:none,t:sha1,t:hexEncode,setsid:%{MATCHED_VAR}"
```

## Block after failed logins

Five wrong passwords within 10 minutes block logins from that client for 15 minutes. It works for
every login that sends an `Authorization` header and answers a wrong password with 401. The
browser's first request, without the header, doesn't count.

```seclang
# A blocked client can't log in, not even with the right password.
SecRule IP:login_block "@eq 1" "id:100010,phase:1,deny,status:429,nolog,chain"
    SecRule &REQUEST_HEADERS:Authorization "@ge 1" "t:none"

# Count a wrong password.
SecRule RESPONSE_STATUS "@streq 401" "id:100011,phase:3,pass,nolog,chain"
    SecRule &REQUEST_HEADERS:Authorization "@ge 1" "t:none,setvar:ip.login_failures=+1"

# The first one starts the window of 10 minutes.
SecRule &IP:login_failures "@eq 1" "id:100012,phase:3,pass,nolog,chain"
    SecRule &IP:__expire_login_failures "@eq 0" "t:none,expirevar:ip.login_failures=600"

# The fifth one starts the block of 15 minutes.
SecRule IP:login_failures "@ge 5" "id:100013,phase:3,pass,log,\
    msg:'Client blocked after failed logins',logdata:'%{ip.key}: %{MATCHED_VAR} failures',\
    setvar:ip.login_block=1,expirevar:ip.login_block=900,setvar:!ip.login_failures"
```

The last rule deletes the counter, so that a block that you make shorter than the window doesn't begin
again with the next failure. The price: failures that were on their way when the block began count from
1 again, and every fifth of them starts the time of the block again and logs a line. No further
guess passes by that.

Don't reset the counter after a successful login: somebody with one valid account would log in
between guesses at another one.

## Limit the request rate

More than 300 requests within 60 seconds block a client for 60 seconds. A page with images and
scripts is easily 50 requests, so measure your traffic before you choose a number. Exclude static
files if you want a lower one.

```seclang
SecRule IP:rate_block "@eq 1" "id:100020,phase:1,deny,status:429,nolog"

SecAction "id:100021,phase:1,pass,nolog,setvar:ip.requests=+1"

SecRule &IP:__expire_requests "@eq 0" "id:100022,phase:1,pass,nolog,expirevar:ip.requests=60"

SecRule IP:requests "@gt 300" "id:100023,phase:1,deny,status:429,log,\
    msg:'Client blocked for its request rate',logdata:'%{ip.key}: %{MATCHED_VAR} requests',\
    setvar:ip.rate_block=1,expirevar:ip.rate_block=60"
```

Rule 100023 doesn't delete the counter: requests that passed the check of the block just before it
began would count from 1 again and pass. So don't make the block shorter than the window, or the
client is blocked again by its next request.

A client that times its requests to the end of one window and the start of the next can send
twice the limit within a short time.

## Form logins: a limit that parallel requests can't pass

The rules for failed logins count when the response is known. If a client sends 100 wrong passwords
at the same time, the application checks all 100, and then the client is blocked. To bound that,
count each attempt before it reaches the application, and give it back when the application has
answered that it was right:

```seclang
SecRule REQUEST_METHOD "@streq POST" "id:100030,phase:1,pass,nolog,chain"
    SecRule REQUEST_FILENAME "@streq /login" "t:none,setvar:tx.login=1,setvar:ip.login_tries=+1"

SecRule TX:login "@eq 1" "id:100031,phase:1,pass,nolog,chain"
    SecRule &IP:__expire_login_tries "@eq 0" "t:none,expirevar:ip.login_tries=600"

SecRule TX:login "@eq 1" "id:100032,phase:1,deny,status:429,log,msg:'Too many logins',chain"
    SecRule IP:login_tries "@gt 5" "t:none,setvar:tx.login=0,setvar:ip.login_tries=-1"

SecRule TX:login "@eq 1" "id:100033,phase:5,pass,nolog,chain"
    SecRule RESPONSE_STATUS "@rx ^[23][0-9][0-9]$" "t:none,setvar:ip.login_tries=-1"
```

The application must answer a wrong password with a 4xx status, such as 401. An attempt without a
known success counts until the window ends: also one that ends in a server error, that another rule
refuses in the request phases, or whose client hangs up before the answer. Don't give those back with
`!@streq 401`: it also matches the empty `RESPONSE_STATUS` of a client that never waits for the
answer, and that client would have no limit.

So of the attempts that begin in one window, at most 5 are in the application, have failed or have no
known result. The price: a sixth simultaneous login from one address is refused even if all are
correct. Rule 100032 gives a refused attempt back at once, but it counts for that moment, so of many
parallel attempts fewer than 5 may pass. Don't use it for basic authentication, where every image of a
page is a login.

An attempt that begins in one window and is given back in the next lowers the count of the next. In
one window at most 5 wrong passwords pass, plus one for each such attempt. Only a successful login is
given back late, so that takes a valid account.

## Rules to know

- **`expirevar` starts the time again on every call.** Rules that count and call it on each
  request count until the client pauses, which can be never. Guard it with `&IP:__expire_x "@eq 0"`
  as above. Ask for the expiry, not for the variable: between the two, another request may count.
  Two requests that ask at the same moment both start the window, which makes no difference.
- **Write a block as a flag with its own time**, `setvar:ip.x=1,expirevar:ip.x=900`. If the store is
  full, such records are kept. A rule that denies on the counter itself works too, but its record
  can be evicted by a flood of clients that send several requests each.
- **State needs an engine that runs.** In `DetectionOnly` mode everything is counted and nothing
  blocked. After `ctl:ruleEngine=Off` the remaining rules of the request don't run and don't count.
- **`setvar` in a chain** belongs in the last rule. In an earlier rule it runs even if the rest
  of the chain doesn't match.

## Risks

- People behind one address (an office, a mobile network) share its counters and are blocked
  together.
- A /64 is the least that an IPv6 customer owns. Many have a /56 or /48, which is 256 or 65,536
  counters, so a limit slows them down less.
- A limit on an account name, `setuid:%{ARGS.username}`, sees guesses that come from many
  addresses, but it lets anybody lock the account of somebody else.
- The Core Rule Set can initialize `IP` itself (`tx.enable_default_collections=1`). Its key contains
  the User-Agent, so a client gets new counters by changing that header. Set your own key before
  the Core Rule Set is loaded.
- State is in the memory of one process. Two servers count separately, and a restart forgets
  everything, including blocks.

## Limits and failures

Each collection has 16 MiB, room for about 40,000 clients with one counter. A record holds 32
variables with values of up to 512 bytes. A record is dropped one hour after its last change
(`SecCollectionTimeout`), or when its last `expirevar` ends, if that is later. Deleting a variable with
`setvar:!ip.x` is no such change: it doesn't restart the hour.

The heap can be larger than these 16 MiB: Go doesn't shrink a map, so after a flood of small records
that is followed by large ones a collection takes up to 1.3 times as much.

If a collection is full, records of clients seen once go first, then the least recently used
counters. Running blocks stay. They may fill half of the space. After that a new block can be evicted
like a counter, and the record of a client that is already blocked can't grow.

If a change can't be stored, the request goes on as if there had been no limit. The debug log gets
one warning per minute at most, with the number of dropped changes and evicted records, and of times
that were no number. An `expirevar` with such a time removes the variable at once;
`setvar:ip.timeout` with one changes nothing.

## In Go

Each WAF has its own state. To keep it when a WAF is replaced, create the store yourself:

```go
store := persistence.NewMemoryStore(persistence.MemoryOptions{})
cfg := experimental.WAFConfigWithPersistence(coraza.NewWAFConfig(), store)
```

coraza-caddy does this for you: `state <name>` in `coraza_waf` keeps the collections across a reload, and
`inspect_handler_errors` lets the rules see the 401 of Caddy's own `basic_auth`.

WAFs with the same store share all counters and blocks. A changed `SecCollectionTimeout` applies to
a record from its next change, a changed `expirevar` from its next call; times that are running go
on.
