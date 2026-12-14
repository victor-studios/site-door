# @victor-studios/site-door

The Node package of [site-door](https://github.com/victor-studios/site-door): MCP tool calls over plain HTTP, an HMAC-signed user on each call, and signed change events with an outbox. TypeScript, ESM, types included, no dependencies, Node 18+.

```ts
import { createSiteDoor, Refusal, fileOutbox } from "@victor-studios/site-door";

const door = createSiteDoor({ outbox: fileOutbox("./data/site-door-outbox.jsonl") });
// reads SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL

app.post("/site-door/door", door.door({
  list_my_orders: {
    description: "The signed-in customer's own orders.",
    who: "user",
    run: (_args, ctx) => ordersOf(ctx.user?.id),
  },
}));
app.get("/site-door/changes", door.changes());

await door.send("order", { id: "A-1001", status: "paid" });
const token = door.identify({ id: user.id, email: user.email, name: user.name });
```

Each handler works three ways: `handler(req, res)` for node:http, Express and Connect; `handler.fetch(request)` for Next.js route handlers, Hono, Bun and Deno; `handler.answer({ method, url, headers, body })` for anything else.

## API

| Export | What it is |
| --- | --- |
| `createSiteDoor(options)` | Returns `{ identify, send, changes, door, flush, status, close }`. |
| `memoryOutbox()`, `fileOutbox(path)` | Where events wait. Implement the `Outbox` interface over your own table for several workers. |
| `Refusal` | Throw it from a tool to refuse in your own words. |
| `SiteDoorError` | What the library throws for a developer mistake; `.code` is stable. |
| `signUser`, `userSignature`, `userCanonical` | The calling side: sign who a call is for. |
| `signBody`, `verifyBody` | Sign and check a push. |
| `verifyIdentity` | Check a token made by `identify`. |
| `redact` | The filter applied to everything that leaves the server. |

What it does and does not do, the wire format and the comparison with the official MCP SDKs are in the [main README](https://github.com/victor-studios/site-door#readme) and [SPEC.md](https://github.com/victor-studios/site-door/blob/main/SPEC.md).

Licence: Apache-2.0.
