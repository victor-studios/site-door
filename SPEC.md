# The site-door protocol, version 1

This page is the wire format. It is written so that someone can build either side from it without reading our code. The four packages in this repository implement the website's side and the small pieces the other side needs, and `vectors.json` holds test vectors for everything on this page that is signed.

The words MUST, SHOULD and MAY are used as in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## 1. Who talks to whom

There are two parties.

- **The website.** An ordinary backend (Express, Django, Laravel, Rails or anything else) with its own users and its own data.
- **The caller.** A service that runs an AI agent on behalf of the website's owner or the website's signed-in users. It calls the website's tools, and it may keep a copy of some of the website's records.

They share three values, agreed out of band:

| Name | What it is | Who uses it for what |
| --- | --- | --- |
| `site` | A public id for the website: 1 to 64 of `A-Z a-z 0-9 _ -` | Both. It is signed into every user signature and identity token, so one secret cannot be replayed across two websites by accident. |
| `secret` | A signing secret, at least 16 characters, random | Both. HMAC-SHA256 key for pushes (section 3), signed users (section 4) and identity tokens (section 5). |
| `key` | A bearer key, at least 16 characters, random | The caller sends it to the website on every feed read and door call (section 2). |

`secret` and `key` are two different values on purpose. `key` answers "is this the caller I gave access to?". `secret` answers "did the holder of the secret say this, about this site, just now?".

All text is UTF-8. All JSON is [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259). All HMACs are HMAC-SHA256 with the UTF-8 bytes of `secret` as the key. Hex is lower case.

There are four flows. A website may implement any subset.

| Flow | Direction | Section |
| --- | --- | --- |
| The door: tool calls | caller → website | 6 |
| Push: signed change events | website → caller | 3 |
| The feed: catching up | caller → website | 8 |
| Identity tokens | website → browser → caller | 5 |

## 2. The bearer key

Every request from the caller to the website carries

```
Authorization: Bearer <key>
```

The website MUST compare the key in constant time and MUST answer `401` with `WWW-Authenticate: Bearer realm="site-door"` when it is missing or wrong, before it reads anything else from the request. The website MUST serve these endpoints over HTTPS.

## 3. Push: signed change events

When a record changes, the website appends an event to its outbox (section 3.3) and POSTs the waiting events to the caller's address.

```
POST <the caller's address>
Content-Type: application/json
X-Site-Door-Site: <site>
X-Site-Door-Timestamp: <unix seconds, decimal digits>
X-Site-Door-Signature: v1=<hex>
X-Site-Door-Delivery: <site>-<first seq>-<last seq>

{"events":[ <event>, ... ]}
```

### 3.1 The signature

```
signature = "v1=" + hex( HMAC-SHA256( secret, timestamp + "." + body ) )
```

`timestamp` is the exact text of the `X-Site-Door-Timestamp` header and `body` is the exact bytes of the request body. The receiver MUST verify over the bytes it received, before parsing them; re-serialising the JSON and signing that will not match.

The receiver MUST:

1. refuse (`401`) when the timestamp is not 1 to 12 decimal digits, or the signature is not `v1=` followed by 64 lower-case hex digits;
2. refuse (`401`) when the timestamp is more than 300 seconds from its own clock, in either direction;
3. compare signatures in constant time and refuse (`401`) on a mismatch.

### 3.2 Replay protection

The timestamp window alone lets a captured request be replayed for five minutes. So:

- The receiver MUST remember each `X-Site-Door-Delivery` value it has accepted for at least 10 minutes and answer a repeat with `200` without applying it again. The website sends the same delivery id when it retries the same batch.
- Events are also safe to apply twice. Each has a `seq` that only grows for a given website (section 3.3), and an `upsert` carries the whole record. A receiver that keeps the highest `seq` it has applied per `(kind, id)` and ignores anything lower is correct whatever order deliveries arrive in.

The signature does not cover the URL or the other headers. A receiver that serves several websites looks up the secret by `X-Site-Door-Site` (or by its own URL path); since that header is not signed, a request that names the wrong site simply fails verification.

### 3.3 Events and the outbox

```json
{
  "v": 1,
  "seq": 1767225600000000,
  "at": "2026-01-01T00:00:00.000Z",
  "type": "order.updated",
  "subject": "order:A-1001",
  "kind": "order",
  "op": "upsert",
  "id": "A-1001",
  "data": { "id": "A-1001", "status": "paid", "updatedAt": "2026-01-01T00:00:00.000Z" }
}
```

| Field | Meaning |
| --- | --- |
| `v` | Always `1`. A receiver MUST ignore events with a `v` it does not know. |
| `seq` | A whole number below 2^53 that is greater than every earlier event's from this website. The packages use `max(last + 1, unix time in microseconds)`, so numbers keep growing across restarts and after the clock steps back. |
| `at` | When the event was made: RFC 3339, UTC, milliseconds. |
| `kind` | What sort of record: 1 to 40 of `a-z 0-9 _`, starting with a letter. The two sides agree on the kinds they use; the protocol does not fix a list. |
| `id` | The record's id in the website's own system: 1 to 200 of `A-Z a-z 0-9 _ . : @ # / + -`. |
| `op` | `upsert` (here is the record as it is now), `delete` (it is gone) or `erase` (forget everything you hold about this subject: a privacy erasure). |
| `type`, `subject` | Free text for routing and logs. Defaults: `<kind>.updated` / `.deleted` / `.erased`, and `<kind>:<id>`. |
| `data` | For `upsert`: the record after redaction (section 7), always with `id` and `updatedAt`. For `delete` and `erase`: `id`, plus `email` and `updatedAt` when the website gave them. |

**The outbox.** The website MUST store an event durably before it tries to push it, and MUST only move its "pushed up to" mark forward after the caller answered `2xx`. A failed push leaves the events waiting; the next push sends them again, oldest first, in batches. This gives at-least-once delivery in `seq` order; with the rule in 3.2 it is effectively once.

**Answers.** `2xx`: accepted. `401`: signature refused. `413`: too big; the sender SHOULD retry with half as many events. Anything else, or no answer: the sender retries later with a growing wait. A sender MUST NOT follow a redirect: a followed `301` or `302` turns the push into a `GET` without its events. A receiver SHOULD answer within 15 seconds and do slow work after answering.

**Sizes.** A sender SHOULD keep a push under 1 MB and at most 500 events.

## 4. Signed users on a door call

A door call (section 6) is made either for **the business** (its owner or staff: no user is named) or for **one signed-in user of the website**. In the second case the caller adds this to the call's `params._meta`:

```json
"_meta": {
  "site-door/user": {
    "v": 1,
    "site": "example-shop",
    "id": "u-7",
    "email": "ana@example.com",
    "name": "Ana Example",
    "tool": "list_my_orders",
    "at": 1767225600,
    "signature": "<hex>"
  }
}
```

`email` and `name` are optional. `id` is the user's id in the website's own system, as a JSON string. `at` is unix seconds as a JSON number. `tool` is the name of the tool being called.

### 4.1 The signature

```
canonical = "v1" LF site LF id LF email LF name LF tool LF at
signature = hex( HMAC-SHA256( secret, canonical ) )
```

`LF` is one line feed (U+000A). An absent `email` or `name` is an empty line. `at` is written in decimal digits. So the canonical text is always exactly seven lines.

None of the seven fields may contain a character below U+0020. A signer MUST refuse to sign such a value and a verifier MUST refuse to accept one. That rule is what keeps the fields apart: no value can pretend to be two. (`vectors.json` has two users whose fields would join to the same text under a dot-separated scheme; here they sign differently.)

### 4.2 What the website checks

When `site-door/user` is present, the website MUST refuse the call with JSON-RPC error `-32001` unless all of these hold:

1. it is a JSON object with `v` equal to `1`; `id` is a non-empty string of at most 200 characters; `email` (at most 320) and `name` (at most 256) are strings when present; `at` is a whole number; `signature` is 64 lower-case hex digits; no control characters anywhere;
2. `site` equals the website's own `site`;
3. `tool` equals the name of the tool actually being called;
4. `at` is within 300 seconds of the website's clock, in either direction;
5. the signature matches, compared in constant time.

When it is absent, the call is for the business.

A website that has no `secret` configured MUST refuse every call that carries `site-door/user`, and MAY still serve calls for the business.

### 4.3 What this does and does not prove

It proves that a holder of `secret` named this user, for this website and this tool, within the last five minutes. That is all.

- It does **not** cover the tool's arguments. The website's tool code MUST decide what the user may touch from `id`, never from an argument ("the order number must be one of this user's orders").
- It is **not** single-use. Within five minutes the same signature can accompany another call to the same tool. Tools that must not run twice need their own idempotency key in their arguments.
- A caller that has only `key`, and not `secret`, cannot act as any user. It **can** call tools as the business. So tools that are dangerous in the business's hands need their own care, and `key` MUST be guarded as closely as `secret`.
- The caller is trusted to have signed in the user it names. The website cannot check that; section 5 is how the caller learns who is signed in.

## 5. Identity tokens

When a signed-in user opens a page that embeds the caller's widget, the website gives the page a short token that says who they are. The page hands it to the caller, which verifies it and from then on knows the website's own id for that user.

The token is a JWT ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)) signed with HS256 and `secret`:

```
header  = {"alg":"HS256","typ":"JWT"}
claims  = {"site":"example-shop","sub":"u-7","iat":1767225600,"exp":1767226200,"name":"Ana Example","email":"ana@example.com"}
token   = b64url(header) "." b64url(claims) "." b64url( HMAC-SHA256( secret, b64url(header) "." b64url(claims) ) )
```

- `sub` is the user's id as a string (1 to 200 characters). `name` (first 80 characters) and `email` (trimmed, lower case) are optional.
- `exp - iat` MUST be at most 600 seconds. The website makes a fresh token for each page view.
- The packages serialise the claims compactly, in the order shown, without escaping `/` or non-ASCII characters, so all four produce the same bytes for the same input (see the vectors). A verifier MUST NOT depend on that: it verifies the signature over the two base64url parts as received and then parses.

A verifier MUST refuse a token unless: it has three parts; the signature matches (constant time); the header's `alg` is exactly `HS256`; `site` equals the expected site; `sub` is a non-empty string; `iat` and `exp` are whole numbers with `iat < exp`, `exp - iat <= 600`, `exp` in the future and `iat` no more than 60 seconds ahead.

The token is a bearer token while it lasts. It MUST travel only over HTTPS and SHOULD NOT be logged.

## 6. The door: tool calls

The door is one HTTP endpoint that speaks a small part of the [Model Context Protocol](https://modelcontextprotocol.io): JSON-RPC 2.0 messages, one per `POST`, each answered with one JSON body.

```
POST /site-door/door          (the path is the website's choice)
Authorization: Bearer <key>
Content-Type: application/json

{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_my_orders","arguments":{},"_meta":{"site-door/user":{...}}}}
```

### 6.1 Methods

| Method | Answer |
| --- | --- |
| `initialize` | `{ protocolVersion, capabilities: { tools: { listChanged: false } }, serverInfo: { name, version } }`. `protocolVersion` is the one asked for when it is one of `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`; otherwise `2025-06-18`. |
| `ping` | `{}` |
| `tools/list` | `{ tools: [ { name, description, inputSchema } ] }`, all tools in one answer (no paging). |
| `tools/call` | See 6.2. |
| any message with no `id` (a notification, such as `notifications/initialized`) | `202 Accepted`, empty body. |
| anything else | error `-32601` |

### 6.2 Calling a tool

`params.name` names the tool. `params.arguments` is a JSON object (anything else is treated as `{}`). `params._meta["site-door/user"]` is the signed user, when the call is for one (section 4).

Each tool is open to `user` calls, `team` calls (the business) or `both`.

A successful answer:

```json
{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"orders\":[]}"}],"structuredContent":{"orders":[]}}}
```

`content[0].text` is the tool's result as JSON text, after redaction (section 7). `structuredContent` repeats it when it is a JSON object. A tool that returns nothing answers `{"ok":true}`.

A tool that refuses, or fails, answers with `isError`:

```json
{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"No order of yours by that number."}]}}
```

The text of a refusal is the website's own words and goes to the agent. When a tool fails unexpectedly the website MUST NOT pass on the error's own text; the packages answer "The website could not do that just now."

### 6.3 Errors

HTTP status is `200` for every JSON-RPC answer, including errors.

| Case | Answer |
| --- | --- |
| Missing or wrong key | HTTP `401` (section 2) |
| Not `POST` | HTTP `405` with `Allow: POST` |
| Body over 1 MB | HTTP `413` |
| Body is not JSON | `-32700`, `id` null |
| Not a JSON-RPC 2.0 request object (this includes a batch array) | `-32600` |
| Unknown method | `-32601` |
| No tool by that name | `-32602` |
| A `site-door/user` that fails section 4.2 | `-32001` |
| The tool is not open to this kind of caller, refused, or failed | a result with `isError: true` |

### 6.4 How this relates to MCP

The door answers a client that uses MCP's Streamable HTTP transport with the `initialize` handshake, sends a static `Authorization` header and needs only tools. We test that with the official TypeScript clients (see `interop/`).

It is deliberately a subset. The door does not: open an SSE stream (a `GET` is answered `405`, which that transport allows); keep sessions (no `Mcp-Session-Id`); serve resources, prompts, completions or logging; send requests of its own (sampling, elicitation, roots); page `tools/list`; send progress or cancellation; check the `Origin` or `MCP-Protocol-Version` headers; implement MCP's OAuth-based authorization; or implement the stateless `2026-07-28` revision. It does not validate `arguments` against `inputSchema`; tools check their own arguments.

The `site-door/user` key in `_meta` is this protocol's own addition. A client that does not know it sends no user, and every call it makes is a call for the business.

## 7. Redaction

Everything that leaves the website through these packages, in events and in tool results, first passes one filter. An implementation MUST apply it; a caller MUST NOT rely on it having been applied.

1. In every object at every depth, drop any key that matches this pattern, ignoring case:

   ```
   pass(word|wd|code)?$|^pwd$|card|cvv|cvc|security.?code|iban|bic|swift|account.?(number|no)|routing|sort.?code|bank|token|secret|cookie|session|ssn|social.?security|passport|national.?id|tax.?(id|number)|government|driver.?licen|^ip$|ip.?addr|^pin$|salt|hash$
   ```

2. Cut strings to their first 4,000 characters, and arrays and objects to their first 500 entries.
3. Drop any object or array nested more than six levels below the top value (the top value is level 0).
4. Drop numbers that are not finite.

The pattern is greedy on purpose: it drops `bicycle`, `postcard` and `sessions` along with `bic`, `card` and `session`. Losing an innocent field is the price of not leaking a secret one through a name nobody thought of. A website that needs such a field renames it before sending.

Redaction works on key names only. It cannot know that a field called `notes` holds a card number.

## 8. The feed: catching up

A caller that missed pushes (it was down, or it has just been connected) reads the outbox.

```
GET /site-door/changes?since=<seq>&limit=<n>
Authorization: Bearer <key>
```

answers

```json
{ "next": 1767225600000007, "events": [ <event>, ... ] }
```

`events` are those with `seq` greater than `since`, oldest first, at most `limit` (default 500, at most 1000). `next` is the `seq` of the last event returned, or `since` when there are none. The caller stores `next` and passes it as `since` next time; when an answer has no events, it has caught up.

`since=0` reads from the beginning of what the outbox still holds. An outbox MAY forget events the caller has acknowledged by a successful push; it MUST NOT forget events that have not been pushed while it has room.

**First read from the website's own data (optional).** An outbox only holds changes made since it was installed. An implementation MAY answer `since=0` by paging through the website's existing records as `upsert` events with small, growing cursors in `next`, and then hand over to the outbox by answering a `next` that is an ordinary `seq` from one minute before the read began. The caller needs to know nothing about this: it keeps passing `next` back. The Node and Python packages implement it (`changes({ snapshot })`, `changes(..., snapshot=)`); cursor values are opaque and below 10^15.

Errors: `401` (key), `405` (not `GET`), `400` (`since` is not a number from 0).

## 9. Test vectors

`vectors.json` is generated by `scripts/make-vectors.mjs`, which uses only `node:crypto` and its own reference code, never the packages. Every value in it is fake.

| Section of the file | What a port must show |
| --- | --- |
| `body_signatures` | `sign(secret, timestamp, body)` equals `signature` (section 3.1). |
| `user_signatures` | The canonical text and the signature match, and the `_meta` object it builds equals `meta` (section 4). |
| `identity_tokens` | With the clock at `now`, the token it makes equals `token` byte for byte, and verifying `token` gives `identity` (section 5). |
| `redaction` | Redacting `input` gives `output` (section 7). |
| `door.cases` | With the clock at `now` and the six tools below, sending `body` with `authorization` gives `expect.status`, and a body that parses to `expect.json` (or equals `expect.body`). |

The six tools: `echo` (both) returns `{ "echo": <its arguments>, "for": <the user's id, or "team"> }`; `whoami` (user) returns `{ "user": <the verified user> }`; `stats` (team) returns `{ "orders": 3 }`; `refuse` (both) refuses with "No order by that number."; `boom` (both) throws an ordinary error; `nothing` (both) returns nothing. `echo` declares the input schema `{"type":"object","properties":{"text":{"type":"string"}}}`; the rest declare none.

A new port is welcome when it passes all of them. See CONTRIBUTING.md.

## 10. Versioning

This is version 1 of the protocol: `v: 1` in events and signed users, `v1=` on push signatures, `v1` as the first line of the user canonical text. A change that an existing verifier would reject, or accept wrongly, gets a new version number in those places. Adding optional fields to events does not.
