# site-door

[![CI](https://github.com/victor-studios/site-door/actions/workflows/ci.yml/badge.svg)](https://github.com/victor-studios/site-door/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@victor-studios/site-door)](https://www.npmjs.com/package/@victor-studios/site-door)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/victor-studios/site-door/badge)](https://scorecard.dev/viewer/?uri=github.com/victor-studios/site-door)

**Let AI agents use your existing backend, safely, from one file.**

`site-door` gives an ordinary web backend three things:

1. **A door.** Your own functions, served as [MCP](https://modelcontextprotocol.io) tools over plain HTTP `POST`. No SDK, no session store, no long-lived connection.
2. **A signed user on each call.** When the agent acts for one of your signed-in users, the call says who, with an HMAC your server checks. Your tool gets `ctx.user.id` and decides what that user may touch.
3. **Signed change events with an outbox.** When a record changes, your server pushes a signed event. If the other side is down, the event waits and goes later, in order.

It comes as one dependency-free file for each of **Node, Python, PHP and Ruby**. All four speak the same wire format, written down in [SPEC.md](SPEC.md) and pinned by shared [test vectors](vectors.json).

```
                        POST /site-door/door      (MCP tools/call + who the user is, signed)
   ┌──────────────┐  ─────────────────────────────────────────────▶  ┌──────────────────┐
   │ agent        │   GET /site-door/changes     (catch up)           │ your backend     │
   │ platform     │  ─────────────────────────────────────────────▶  │ Express, Django, │
   │ (the caller) │                                                   │ Laravel, Rails…  │
   └──────────────┘  ◀─────────────────────────────────────────────  └──────────────────┘
                        POST <caller>             (signed change events, from the outbox)
```

Status: **0.1.0.** The Node package is [on npm](https://www.npmjs.com/package/@victor-studios/site-door); the Python, PHP and Ruby packages are not on a registry yet. The wire format is version 1 and has test vectors; the package APIs may still change before 1.0.

## Quick start (Node)

```sh
npm install @victor-studios/site-door
```

```ts
import express from "express";
import { createSiteDoor, Refusal } from "@victor-studios/site-door";

// Reads SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY and (optional) SITE_DOOR_URL.
const door = createSiteDoor();
const app = express();

app.post(
  "/site-door/door",
  door.door({
    list_my_orders: {
      description: "The signed-in customer's own orders, newest first.",
      who: "user", // only callable for a signed-in user
      input: { type: "object", properties: {} },
      run: (_args, ctx) => db.orders.findMany({ where: { customerId: ctx.user?.id } }),
    },
    cancel_order: {
      description: "Cancel an order that has not shipped.",
      input: { type: "object", properties: { number: { type: "string" } }, required: ["number"] },
      run: async ({ number }, ctx) => {
        const order = await db.orders.find(String(number));
        // The signature says who the user is. What they may touch is your code's decision.
        if (!order || (ctx.user && order.customerId !== ctx.user.id)) throw new Refusal("No order of yours by that number.");
        if (order.shipped) throw new Refusal("That order has already shipped.");
        return db.orders.cancel(order.id);
      },
    },
    sales_today: { description: "Today's order count and revenue.", who: "team", run: () => db.stats.today() },
  }),
);

// When something changes, say so. It is stored first, then pushed signed; a failed push waits and retries.
await door.send("order", { id: order.number, status: "paid", total: order.total });

// What a caller reads to catch up after it was down.
app.get("/site-door/changes", door.changes());
```

The environment variables:

| Variable | What it is |
| --- | --- |
| `SITE_DOOR_SITE` | A public id for this site, such as `example-shop`. |
| `SITE_DOOR_SECRET` | The signing secret you share with the caller. At least 16 random characters (`openssl rand -hex 32`). |
| `SITE_DOOR_KEY` | The bearer key the caller sends. A different random value. |
| `SITE_DOOR_URL` | Optional. The caller's https address for change events. Leave it unset and nothing is pushed; events wait for the feed. |
| `SITE_DOOR_OUTBOX` | Python, PHP and Ruby: the path of the outbox file. |

Any MCP client that can send a bearer header can now list and call those tools:

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { signUser } from "@victor-studios/site-door";

const client = new Client({ name: "my-agent", version: "1.0.0" });
await client.connect(new StreamableHTTPClientTransport(new URL("https://shop.example/site-door/door"), { requestInit: { headers: { authorization: `Bearer ${KEY}` } } }));

await client.callTool({ name: "sales_today", arguments: {} }); // for the business
await client.callTool({
  name: "list_my_orders",
  arguments: {},
  _meta: signUser(SECRET, "example-shop", { id: "u-7", email: "ana@example.com" }, "list_my_orders"), // for one user
});
```

That exact flow is a test in [`interop/`](interop/official-client.test.ts), run in CI against the official `@modelcontextprotocol/sdk` 1.x client and the `@modelcontextprotocol/client` 2.x client.

### Other frameworks

<details><summary><b>Next.js route handlers, Hono, Bun, Deno</b></summary>

```ts
// app/site-door/door/route.ts
import { door } from "@/lib/door";
const handler = door.door(tools);
export const POST = (request: Request) => handler.fetch(request);
```

`.fetch(request)` takes a web `Request` and returns a `Response`. For Fastify or anything else, `.answer({ method, url, headers, body })` returns `{ status, headers, body }`.

On serverless hosts a process may be frozen before a push finishes. Call `await door.flush()` before you return, and use an outbox backed by your database (implement the four-method `Outbox` interface) instead of memory or a file.
</details>

<details><summary><b>Python: Django, Flask, FastAPI</b></summary>

Copy [`packages/python/site_door.py`](packages/python/site_door.py) into your project (Python 3.9+, standard library only).

```python
from site_door import SiteDoor, Refusal, django_views

door = SiteDoor()

def list_my_orders(args, ctx):
    return {"orders": list(Order.objects.filter(customer_id=ctx["user"]["id"]).values("number", "status"))}

def cancel_order(args, ctx):
    order = Order.objects.filter(number=args.get("number")).first()
    if not order or (ctx["user"] and str(order.customer_id) != ctx["user"]["id"]):
        raise Refusal("No order of yours by that number.")
    order.cancel()
    return {"number": order.number, "status": "cancelled"}

TOOLS = {
    "list_my_orders": {"description": "The signed-in customer's own orders.", "who": "user", "run": list_my_orders},
    "cancel_order": {"description": "Cancel an order.", "input": {"type": "object", "properties": {"number": {"type": "string"}}}, "run": cancel_order},
}

# Django: urls.py
changes, door_view = django_views(door, TOOLS)
urlpatterns = [path("site-door/changes", changes), path("site-door/door", door_view)]

# Flask
@app.post("/site-door/door")
def door_route():
    status, headers, body = door.door(request.get_data(), request.headers.get("Authorization"), TOOLS)
    return body, status, headers

# Anywhere a record changes
door.send("order", {"id": order.number, "status": "paid"})
```
</details>

<details><summary><b>PHP: Laravel</b></summary>

Copy [`packages/php/src/SiteDoor.php`](packages/php/src/SiteDoor.php) (PHP 8.1+, no Composer packages).

```php
use SiteDoor\SiteDoor;
use SiteDoor\Refusal;

// routes/api.php
Route::post('/site-door/door', function (Request $request) {
    $door = new SiteDoor(['outbox' => storage_path('app/site-door-outbox.jsonl')]);
    [$status, $headers, $body] = $door->door($request->getContent(), $request->header('Authorization'), [
        'list_my_orders' => [
            'description' => "The signed-in customer's own orders.",
            'who' => 'user',
            'run' => fn (array $args, array $ctx) => ['orders' => Order::where('user_id', $ctx['user']['id'])->get(['number', 'status'])->toArray()],
        ],
        'cancel_order' => [
            'description' => 'Cancel an order.',
            'input' => ['type' => 'object', 'properties' => ['number' => ['type' => 'string']]],
            'run' => function (array $args, array $ctx) {
                $order = Order::where('number', $args['number'] ?? '')->first();
                if (!$order || ($ctx['user'] && (string) $order->user_id !== $ctx['user']['id'])) throw new Refusal('No order of yours by that number.');
                $order->cancel();
                return ['number' => $order->number, 'status' => 'cancelled'];
            },
        ],
    ]);
    return response($body, $status)->withHeaders($headers);
});

// In an observer or after a save
$door->send('order', ['id' => $order->number, 'status' => 'paid']);
```

Exclude the route from CSRF protection; it is authenticated by the bearer key.
</details>

<details><summary><b>Ruby: Rails</b></summary>

Copy [`packages/ruby/lib/site_door.rb`](packages/ruby/lib/site_door.rb) into `lib/` (Ruby 3.1+, no gems).

```ruby
# config/routes.rb
get  "site-door/changes", to: "site_door#changes"
post "site-door/door",    to: "site_door#door"

# app/controllers/site_door_controller.rb
class SiteDoorController < ActionController::API
  include SiteDoor::Rails

  private

  def site_door_tools
    {
      list_my_orders: { description: "The signed-in customer's own orders.", who: "user",
                        run: ->(_args, ctx) { { orders: Order.where(user_id: ctx[:user]["id"]).pluck(:number, :status) } } },
      cancel_order: { description: "Cancel an order.", input: { type: "object", properties: { number: { type: "string" } } },
                      run: lambda { |args, ctx|
                        order = Order.find_by(number: args["number"])
                        raise SiteDoor::Refusal, "No order of yours by that number." if order.nil? || (ctx[:user] && order.user_id.to_s != ctx[:user]["id"])
                        order.cancel!
                        { number: order.number, status: "cancelled" }
                      } },
    }
  end
end

# In a model callback or a job
SiteDoor::Door.new.send_change("order", { id: order.number, status: "paid" })
```
</details>

## What it does, exactly

- **Serves tools over MCP's HTTP transport**: `initialize`, `ping`, `tools/list`, `tools/call`, and `202` for notifications. One JSON answer per `POST`.
- **Checks a bearer key** on every request, in constant time, before reading the body.
- **Verifies the signed user** on a call: right site, right tool, signed within five minutes, signature matches. A tool marked `who: "user"` cannot be called without one; a tool marked `who: "team"` cannot be called with one.
- **Turns your errors into safe answers.** Throw `Refusal("…")` and the agent gets your words. Throw anything else and the agent gets "The website could not do that just now."; the real message never leaves your server.
- **Redacts on the way out.** Keys that look like passwords, cards, tokens, sessions, bank details or government ids are dropped from every event and every tool result, at any depth ([the list](SPEC.md#7-redaction)).
- **Keeps an outbox.** Events are stored before they are sent, numbered so they only grow, pushed in order with a signature, a timestamp and a delivery id, and retried with a growing wait until the receiver says `2xx`.
- **Serves a feed** so a receiver that was down can catch up from the last number it saw.
- **Makes identity tokens**: a ten-minute HS256 JWT your page can hand to an embedded agent widget so it knows which of your users it is talking to.
- **Gives the other side its tools too**: `signUser`, `verifyBody` and `verifyIdentity` are in every package, so you can build or test a caller with the same file.

## What it does not do

Read this before you depend on it.

- **It is a subset of MCP, not an MCP SDK.** Tools only. No resources, prompts, sampling, elicitation, progress, cancellation, sessions or server-sent streams. No `tools/list` paging. It answers the `initialize` handshake for revisions `2024-11-05` to `2025-11-25`. It does **not** implement the stateless `2026-07-28` revision; a client that speaks only that revision will not connect.
- **No OAuth.** Access is a static bearer key that you hand to the caller. That fits a server-to-server link you set up once. It does not fit "any user connects their own Claude or ChatGPT account to my app": MCP's OAuth-based authorization is built for that, and the official SDKs implement it.
- **The signed user is asserted by the caller.** The signature proves that whoever holds the secret named this user, for this site and tool, in the last five minutes. It does not prove the user is at their keyboard, it does not cover the tool's arguments, and it is not single-use within those five minutes. Your tool code must scope every query by `ctx.user.id`. [SPEC.md section 4.3](SPEC.md#43-what-this-does-and-does-not-prove) spells this out.
- **A caller with only the key can call tools as the business.** Guard `SITE_DOOR_KEY` as closely as the secret, and mark tools `who: "user"` when they should never run without one.
- **Arguments are not validated against your JSON Schema.** The schema is shown to the agent. Check arguments in `run`.
- **Redaction is by key name only**, and greedy: a field called `bicycle` is dropped because it contains `bic`. It cannot see a card number inside a field called `notes`.
- **Replay protection for pushes needs the receiver's help.** The sender signs a timestamp and sends a stable delivery id. The receiver must reject old timestamps (`verifyBody` does) and remember delivery ids (yours to store). Events are also safe to apply twice.
- **No rate limiting, no audit log, no HTTPS.** Those belong to your framework and your proxy.
- **The file outbox is for one server.** With several workers or machines, back the outbox with your database (Node: implement `Outbox`; other languages: see below).

### Differences between the four packages

| | Node | Python | PHP | Ruby |
| --- | --- | --- | --- | --- |
| Door, signed users, identity tokens, redaction, verify helpers | ✓ | ✓ | ✓ | ✓ |
| Passes the shared vectors | ✓ | ✓ | ✓ | ✓ |
| Outbox | memory, file, or your own (`Outbox` interface) | file | file | file |
| Push | in the background, batched, retries by itself | inside `send()`; retried on the next `send()` or `flush()` | same as Python | same as Python |
| Outbox file trimmed as it grows | ✓ | ✓ | ✓ | ✓ |
| First feed read from your own tables (`snapshot`) | ✓ | ✓ | not yet | not yet |
| Handles method and body-size checks itself | ✓ | your framework | your framework | your framework |
| Platforms | Node 18+ | Python 3.9+, Unix (uses `fcntl`) | PHP 8.1+ with `mbstring` | Ruby 3.1+ |

In Python, PHP and Ruby a push happens inside your request and can take up to the timeout (15 seconds by default) when the receiver is slow. Pass `push=False` / `['push' => false]` / `push: false` and call `flush()` from a worker or a scheduled job if that matters.

In PHP, an empty array is a JSON list. Return `new \stdClass` from a tool when you mean an empty object.

## How it compares

We read each project's README on 15 December 2026. Check them yourself before you choose; they move fast.

| | site-door | Official MCP SDKs ([TypeScript](https://github.com/modelcontextprotocol/typescript-sdk), [Python](https://github.com/modelcontextprotocol/python-sdk), [PHP](https://github.com/modelcontextprotocol/php-sdk), [Ruby](https://github.com/modelcontextprotocol/ruby-sdk)) | [mcp-handler](https://github.com/vercel-labs/mcp-handler) | [Cloudflare Agents](https://github.com/cloudflare/agents) | [laravel/mcp](https://github.com/laravel/mcp) |
| --- | --- | --- | --- | --- | --- |
| What it is | One file that adds a tools endpoint, signed users and an event outbox to an existing backend | Full implementations of the protocol, servers and clients | An MCP server handler for "Next.js, Nuxt, Svelte, and more" | A framework for building and hosting agents on Cloudflare, which can act as MCP servers or clients | MCP servers for Laravel applications |
| MCP coverage | Tools only, 2025-era handshake | Tools, resources and prompts; stdio and Streamable HTTP. The PHP SDK's README states support for both the `initialize` handshake and the `2026-07-28` revision | Serves `2026-07-28` and falls back to stateless Streamable HTTP | HTTP, SSE, RPC, elicitation (per its README) | See its docs |
| Authorization | Static bearer key | OAuth helpers (TypeScript), OAuth 2.1 resource-server protection (Ruby), authorization (PHP) | Bearer-token verification and OAuth protected-resource metadata | See its docs | See its docs |
| End-user identity on a call | Built in: HMAC-signed, per call | Through OAuth access tokens (MCP's authorization model) | Through OAuth access tokens | See its docs | See its docs |
| Change events to the agent side | Built in: signed, with an outbox and a catch-up feed | Not part of an MCP SDK | Not in scope | Not in scope | Not in scope |
| Dependencies | None | The SDK and its dependencies | MCP SDK v2, zod 4, Node 20+ | Cloudflare Workers | Laravel |
| Languages | Node, Python, PHP, Ruby, one wire format | One SDK per language | TypeScript | TypeScript | PHP |

**Use an official SDK instead when** you need more of MCP than tools (resources, prompts, streaming, sampling, elicitation), when third-party MCP clients must connect with OAuth, when you need the `2026-07-28` revision, or when you are writing an MCP client. They are the reference implementations, they track the specification, and there is now an official one for PHP and for Ruby as well. `mcp-handler` is the shorter path on Vercel-style hosts, and `laravel/mcp` is the native choice in a Laravel codebase.

**Use site-door when** you have an existing backend, one trusted agent platform on the other side, and you want: no new dependencies, the same small protocol in four languages, the user's identity on every call without running an OAuth server, and a push channel so the agent's copy of your data stays current.

They also combine. An official SDK client can call a door (that is what `interop/` tests), and nothing stops you from running an official SDK server next to one.

One thing we could not verify from the READMEs: whether any of these projects offers per-call signed end-user identity or an event outbox as an extension. We did not find either described.

## Security notes

- Generate `SITE_DOOR_SECRET` and `SITE_DOOR_KEY` separately, with a real random source. Never put either in a page or a mobile app.
- Serve the endpoints over HTTPS only.
- All signature and key comparisons are constant-time. Signatures are HMAC-SHA256.
- The library never logs secrets, signatures, tokens or record contents. Its only log lines say that a push failed or recovered, or that a tool threw.
- Report a vulnerability privately: see [SECURITY.md](SECURITY.md).

## Repository layout

```
SPEC.md              the wire format
vectors.json         test vectors every package must pass (made by scripts/make-vectors.mjs)
packages/node        @victor-studios/site-door (TypeScript, ESM, types)
packages/python      site_door.py
packages/php         src/SiteDoor.php
packages/ruby        lib/site_door.rb
interop/             the official MCP clients talking to a door
```

Run the tests:

```bash
(cd packages/node && npm install && npm test)
python3 -m unittest discover -s packages/python/tests
php packages/php/tests/run.php
ruby packages/ruby/test/site_door_test.rb
(cd interop && npm install && npm test)
```

## Related

[safe-fetch-mcp](https://github.com/victor-studios/safe-fetch-mcp) (an MCP fetch server that refuses private addresses); [safe-ui-blocks](https://github.com/victor-studios/safe-ui-blocks) (UI blocks a model may send and an app may draw safely).

## Contributing

Bug reports, new test vectors and ports to other languages are welcome. A port is accepted when it passes `vectors.json`. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Apache-2.0](LICENSE). Copyright Victor Studios.

---

Built by [Victor Studios](https://github.com/victor-studios). Documentation: [victor-studios.github.io/open-source](https://victor-studios.github.io/open-source/packages/site-door).
