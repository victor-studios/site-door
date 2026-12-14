// Runs against the built package (packages/node/dist) on the oldest Node the package supports, where the TypeScript tests cannot run.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createSiteDoor, redact, signBody, userSignature, verifyIdentity } from "../packages/node/dist/index.js";

const V = JSON.parse(readFileSync(new URL("../vectors.json", import.meta.url), "utf8"));
for (const v of V.body_signatures) assert.equal(signBody(v.secret, v.timestamp, v.body), v.signature, v.name);
for (const v of V.user_signatures) assert.equal(userSignature(v.secret, v.site, v.user, v.tool, v.at), v.signature, v.name);
for (const v of V.redaction) assert.deepEqual(redact(v.input), v.output, v.name);
for (const v of V.identity_tokens) {
  const door = createSiteDoor({ site: v.site, secret: v.secret, url: false, log: false, now: () => new Date(v.now * 1000) });
  assert.equal(door.identify(v.user, { seconds: v.seconds }), v.token, v.name);
  assert.deepEqual(verifyIdentity(v.secret, v.token, v.site, { now: new Date(v.now * 1000) }), v.identity, v.name);
}
const door = createSiteDoor({ site: V.site, secret: V.secret, key: V.key, url: false, log: false }).door({ stats: { description: "x", run: () => ({ orders: 3 }) } });
const got = await door.answer({ method: "POST", headers: { authorization: `Bearer ${V.key}` }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"stats"}}' });
assert.deepEqual(JSON.parse(got.body).result.structuredContent, { orders: 3 });
console.log(`built package ok on Node ${process.versions.node}`);
