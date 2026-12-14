import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createSiteDoor, redact, signBody, signUser, userCanonical, userSignature, verifyBody, verifyIdentity } from "../src/index.ts";
import { TOOLS, type Vectors } from "./tools.ts";

const V = JSON.parse(readFileSync(new URL("../../../vectors.json", import.meta.url), "utf8")) as Vectors;
const at = (seconds: number) => () => new Date(seconds * 1000);

test("vectors: push signatures", () => {
  assert.ok(V.body_signatures.length >= 4);
  for (const v of V.body_signatures) {
    assert.equal(signBody(v.secret, v.timestamp, v.body), v.signature, v.name);
    assert.equal(signBody(v.secret, v.timestamp, Buffer.from(v.body, "utf8")), v.signature, `${v.name} (bytes)`);
    assert.equal(verifyBody(v.secret, String(v.timestamp), v.body, v.signature, { now: new Date(v.timestamp * 1000) }), true, v.name);
    assert.equal(verifyBody(v.secret, String(v.timestamp), `${v.body} `, v.signature, { now: new Date(v.timestamp * 1000) }), false, `${v.name} (changed)`);
  }
});

test("vectors: signed users", () => {
  assert.ok(V.user_signatures.length >= 5);
  for (const v of V.user_signatures) {
    assert.equal(userCanonical(v.site, v.user, v.tool, v.at), v.canonical, v.name);
    assert.equal(userSignature(v.secret, v.site, v.user, v.tool, v.at), v.signature, v.name);
    assert.deepEqual(signUser(v.secret, v.site, v.user, v.tool, v.at), v.meta, v.name);
  }
  const signatures = new Set(V.user_signatures.map((v) => v.signature));
  assert.equal(signatures.size, V.user_signatures.length, "no two vectors sign alike");
});

test("vectors: identity tokens are the same bytes, and are taken back", () => {
  assert.ok(V.identity_tokens.length >= 6);
  for (const v of V.identity_tokens) {
    const door = createSiteDoor({ site: v.site, secret: v.secret, url: false, now: at(v.now), log: false });
    assert.equal(door.identify(v.user, { seconds: v.seconds }), v.token, v.name);
    assert.deepEqual(verifyIdentity(v.secret, v.token, v.site, { now: new Date(v.now * 1000) }), v.identity, v.name);
    assert.deepEqual(JSON.parse(Buffer.from(v.token.split(".")[1] as string, "base64url").toString()), v.claims, v.name);
  }
});

test("vectors: redaction", () => {
  assert.ok(V.redaction.length >= 8);
  for (const v of V.redaction) assert.deepEqual(redact(v.input), v.output, v.name);
});

test("vectors: the door answers every case as written", async () => {
  assert.ok(V.door.cases.length >= 30);
  const door = createSiteDoor({ site: V.site, secret: V.secret, key: V.key, url: false, now: at(V.now), log: false }).door(TOOLS);
  for (const c of V.door.cases) {
    const got = await door.answer({ method: "POST", headers: c.authorization ? { authorization: c.authorization } : {}, body: c.body });
    assert.equal(got.status, c.expect.status, c.name);
    if (c.expect.json !== undefined) assert.deepEqual(JSON.parse(got.body), c.expect.json, c.name);
    else assert.equal(got.body, c.expect.body, c.name);
  }
});
