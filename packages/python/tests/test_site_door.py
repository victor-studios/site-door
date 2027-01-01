"""Tests for the Python port: the shared vectors (../../vectors.json) and the port's own behaviour. Standard library only."""
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import site_door  # noqa: E402
from site_door import Refusal, SiteDoor, SiteDoorError, redact, sign_body, sign_user, user_canonical, user_signature, verify_body, verify_identity  # noqa: E402

with open(os.path.join(HERE, "..", "..", "..", "vectors.json"), encoding="utf-8") as f:
    V = json.load(f)
SITE, SECRET, KEY, NOW = V["site"], V["secret"], V["key"], V["now"]


def refuse(args, ctx):
    raise Refusal("No order by that number.")


def boom(args, ctx):
    raise RuntimeError("database password is hunter2")


# The six tools every port's test serves (SPEC.md section 9).
TOOLS = {
    "echo": {"description": "Gives back what it was given.", "input": {"type": "object", "properties": {"text": {"type": "string"}}},
             "run": lambda args, ctx: {"echo": args, "for": ctx["user"]["id"] if ctx["user"] else "team"}},
    "whoami": {"description": "Says who the call is for.", "who": "user", "run": lambda args, ctx: {"user": ctx["user"]}},
    "stats": {"description": "Numbers for the business.", "who": "team", "run": lambda args, ctx: {"orders": 3}},
    "refuse": {"description": "Always refuses.", "run": refuse},
    "boom": {"description": "Always breaks.", "run": boom},
    "nothing": {"description": "Answers nothing.", "run": lambda args, ctx: None},
}


class Receiver:
    """A receiver on this machine: checks each push the way SPEC.md says."""

    def __init__(self, secret=SECRET):
        self.pushes, self.answer = [], 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                ok = verify_body(secret, self.headers.get("X-Site-Door-Timestamp"), raw, self.headers.get("X-Site-Door-Signature"))
                status = outer.answer or (200 if ok else 401)
                outer.pushes.append({"ok": ok, "headers": dict(self.headers), "raw": raw.decode("utf-8"), "events": json.loads(raw)["events"] if ok else []})
                self.send_response(status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hooks/site-door"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Vectors(unittest.TestCase):
    def test_push_signatures(self):
        self.assertGreaterEqual(len(V["body_signatures"]), 4)
        for v in V["body_signatures"]:
            self.assertEqual(sign_body(v["secret"], v["timestamp"], v["body"]), v["signature"], v["name"])
            self.assertEqual(sign_body(v["secret"], v["timestamp"], v["body"].encode("utf-8")), v["signature"], v["name"])
            self.assertTrue(verify_body(v["secret"], str(v["timestamp"]), v["body"], v["signature"], now=v["timestamp"]), v["name"])
            self.assertFalse(verify_body(v["secret"], str(v["timestamp"]), v["body"] + " ", v["signature"], now=v["timestamp"]), v["name"])

    def test_signed_users(self):
        self.assertGreaterEqual(len(V["user_signatures"]), 5)
        for v in V["user_signatures"]:
            u = v["user"]
            self.assertEqual(user_canonical(v["site"], u["id"], u.get("email"), u.get("name"), v["tool"], v["at"]), v["canonical"], v["name"])
            self.assertEqual(user_signature(v["secret"], v["site"], u["id"], u.get("email"), u.get("name"), v["tool"], v["at"]), v["signature"], v["name"])
            self.assertEqual(sign_user(v["secret"], v["site"], u["id"], v["tool"], email=u.get("email"), name=u.get("name"), at=v["at"]), v["meta"], v["name"])

    def test_identity_tokens_are_the_same_bytes(self):
        self.assertGreaterEqual(len(V["identity_tokens"]), 6)
        for v in V["identity_tokens"]:
            door = SiteDoor(site=v["site"], secret=v["secret"], url=False, now=lambda v=v: v["now"])
            u = v["user"]
            self.assertEqual(door.identify(u["id"], u.get("email"), u.get("name"), seconds=v["seconds"]), v["token"], v["name"])
            self.assertEqual(verify_identity(v["secret"], v["token"], v["site"], now=v["now"]), v["identity"], v["name"])

    def test_redaction(self):
        self.assertGreaterEqual(len(V["redaction"]), 8)
        for v in V["redaction"]:
            self.assertEqual(redact(v["input"]), v["output"], v["name"])

    def test_the_door_answers_every_case_as_written(self):
        self.assertGreaterEqual(len(V["door"]["cases"]), 30)
        door = SiteDoor(site=SITE, secret=SECRET, key=KEY, url=False, now=lambda: NOW)
        for c in V["door"]["cases"]:
            status, _headers, body = door.door(c["body"], c["authorization"], TOOLS)
            self.assertEqual(status, c["expect"]["status"], c["name"])
            if "json" in c["expect"]:
                self.assertEqual(json.loads(body), c["expect"]["json"], c["name"])
            else:
                self.assertEqual(body, c["expect"]["body"], c["name"])
            status, _headers, same = door.door(c["body"].encode("utf-8"), c["authorization"], TOOLS)
            self.assertEqual(same, body, c["name"] + " (bytes)")


class Port(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.outbox = os.path.join(self.dir.name, "deep", "outbox.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def test_send_is_pushed_signed_and_never_a_password_or_a_card(self):
        r = Receiver()
        try:
            door = SiteDoor(site=SITE, secret=SECRET, key=KEY, url=r.url, outbox=self.outbox)
            event = door.send("order", {"id": "A-1002", "status": "paid", "total": "EXAMPLE 9.00", "password": "never", "cardNumber": "never", "buyer": {"email": "ana@example.com", "sessionToken": "never"}})
            self.assertEqual([event["v"], event["kind"], event["op"], event["id"], event["type"], event["subject"]], [1, "order", "upsert", "A-1002", "order.updated", "order:A-1002"])
            self.assertEqual(len(r.pushes), 1)
            push = r.pushes[0]
            self.assertTrue(push["ok"], "the receiver's own check takes the signature")
            self.assertEqual(push["headers"]["X-Site-Door-Site"], SITE)
            self.assertEqual(push["headers"]["X-Site-Door-Delivery"], f"{SITE}-{event['seq']}-{event['seq']}")
            self.assertNotIn("never", push["raw"])
            self.assertEqual(push["events"][0]["data"]["buyer"], {"email": "ana@example.com"})
            self.assertEqual(door.flush(), {"waiting": 0})
            self.assertEqual(stat.S_IMODE(os.stat(self.outbox).st_mode), 0o600)
            # The feed serves the same event, and only to the key.
            status, _h, body = door.changes("0", None, f"Bearer {KEY}")
            self.assertEqual([status, [e["id"] for e in json.loads(body)["events"]], json.loads(body)["next"]], [200, ["A-1002"], event["seq"]])
            self.assertEqual(door.changes("0", None, "Bearer wrong-key-wrong-key-wrong")[0], 401)
            self.assertEqual(door.changes("0", None, None)[0], 401)
        finally:
            r.close()

    def test_a_wrong_secret_or_a_receiver_that_is_down_leaves_the_change_waiting(self):
        r = Receiver()
        try:
            wrong = SiteDoor(site=SITE, secret="another-secret-not-real-0123456789", url=r.url, outbox=self.outbox)
            wrong.send("order", {"id": "A-1", "status": "shipped"}, push=False)
            got = wrong.flush()
            self.assertEqual(got["waiting"], 1)
            self.assertTrue(got["problem"].startswith("The receiver refused the signature"))
            self.assertNotIn("another-secret", got["problem"])
            r.answer = 503
            right = SiteDoor(site=SITE, secret=SECRET, url=r.url, outbox=self.outbox)
            right.send("order", {"id": "A-2"})
            self.assertEqual(right.flush(), {"waiting": 2, "problem": "The receiver answered 503. The changes wait in the outbox."})
            r.answer = 0
            self.assertEqual(right.flush(), {"waiting": 0})
            self.assertEqual([e["id"] for e in r.pushes[-1]["events"]], ["A-1", "A-2"])
            down = SiteDoor(site=SITE, secret=SECRET, url="http://127.0.0.1:9/hooks", outbox=self.outbox, timeout=2)
            down.send("order", {"id": "A-3"})
            self.assertEqual(down.flush(), {"waiting": 1, "problem": "The receiver did not answer. The changes wait in the outbox."})
        finally:
            r.close()

    def test_a_redirect_is_not_followed_so_a_receiver_that_moved_loses_nothing(self):
        methods = []

        class Moved(BaseHTTPRequestHandler):
            def answer(self):
                methods.append(self.command)
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(301 if self.path == "/old" else 200)
                self.send_header("Location", "/new")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = answer

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Moved)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            door = SiteDoor(site=SITE, secret=SECRET, url=f"http://127.0.0.1:{server.server_port}/old", outbox=self.outbox)
            door.send("order", {"id": 1}, push=False)
            self.assertEqual(door.flush(), {"waiting": 1, "problem": "The receiver answered 301. The changes wait in the outbox."})
            self.assertEqual(methods, ["POST"])
        finally:
            server.shutdown()
            server.server_close()

    def test_deletes_erasures_kinds_and_ids(self):
        door = SiteDoor(url=False, outbox=self.outbox, now=lambda: NOW)
        gone = door.send("order", {"id": 7, "deleted": True, "status": "paid"})
        self.assertEqual([gone["op"], gone["type"], gone["id"], gone["data"], gone["at"]], ["delete", "order.deleted", "7", {"id": "7"}, "2026-01-01T00:00:00.000Z"])
        erased = door.send("customer", {"id": "u-9", "erased": True, "email": "ana@example.com", "name": "Ana"})
        self.assertEqual([erased["op"], erased["data"]], ["erase", {"id": "u-9", "email": "ana@example.com"}])
        self.assertGreater(erased["seq"], gone["seq"])
        self.assertEqual(gone["seq"], NOW * 1_000_000)
        for kind, record in (("Order", {"id": 1}), ("order", {"id": "has space"}), ("order", {}), ("order", {"id": "x\ny"})):
            with self.assertRaises(SiteDoorError):
                door.send(kind, record)
        self.assertEqual(door.flush(), {"waiting": 2})
        # A line cut short by a crash is skipped; numbers keep growing after a restart.
        with open(self.outbox, "a", encoding="utf-8") as f:
            f.write('{"v":1,"seq":')
        again = SiteDoor(url=False, outbox=self.outbox, key=KEY, now=lambda: NOW - 100)
        later = again.send("order", {"id": "A-9"})
        self.assertEqual(later["seq"], erased["seq"] + 1, "a clock that went back does not reuse a number")
        status, _h, body = again.changes(str(gone["seq"]), "1", f"Bearer {KEY}")
        self.assertEqual([e["id"] for e in json.loads(body)["events"]], ["u-9"])
        self.assertEqual(again.flush(), {"waiting": 3}, "the first event after a cut line is kept")
        self.assertEqual(again.changes("-1", None, f"Bearer {KEY}")[0], 400)
        self.assertEqual(again.changes("abc", None, f"Bearer {KEY}")[0], 400)
        self.assertEqual(json.loads(again.changes("2000000000000000", None, f"Bearer {KEY}")[2]), {"next": 2000000000000000, "events": []})

    def test_the_outbox_file_is_trimmed_as_it_grows_and_loses_nothing_unpushed(self):
        door = SiteDoor(url=False, outbox=self.outbox, key=KEY, keep=3)

        def lines():
            with open(self.outbox, encoding="utf-8") as f:
                return f.read().splitlines()

        sent = [door.send("order", {"id": f"A-{i}"}) for i in range(6)]
        self.assertEqual(len(lines()), 6, "up to twice keep, nothing is rewritten")
        sent.append(door.send("order", {"id": "A-6"}))
        self.assertEqual(len(lines()), 7, "nothing pushed yet: everything is kept past keep")
        with open(self.outbox + ".pushed", "w", encoding="utf-8") as f:
            f.write(str(sent[4]["seq"]))
        sent.append(door.send("order", {"id": "A-7"}))
        self.assertEqual([json.loads(line)["id"] for line in lines()], ["A-5", "A-6", "A-7"], "the newest keep, and all that is not pushed")
        self.assertEqual(stat.S_IMODE(os.stat(self.outbox).st_mode), 0o600)
        self.assertFalse(os.path.exists(self.outbox + ".tmp"))
        self.assertEqual(door.flush(), {"waiting": 3})
        for i in range(8, 12):
            sent.append(door.send("order", {"id": f"A-{i}"}))
        self.assertEqual([json.loads(line)["id"] for line in lines()], [f"A-{i}" for i in range(5, 12)], "past twice keep, the unpushed are all kept")
        with open(self.outbox + ".pushed", "w", encoding="utf-8") as f:
            f.write(str(10**17))
        sent.append(door.send("order", {"id": "A-12"}))
        self.assertEqual([json.loads(line)["id"] for line in lines()], ["A-10", "A-11", "A-12"], "all pushed: the file shrank to keep")
        sent.append(door.send("order", {"id": "A-13"}))
        sent.append(door.send("order", {"id": "A-14"}))
        self.assertTrue(all(b["seq"] > a["seq"] for a, b in zip(sent, sent[1:])), "numbers only grow across rewrites")
        again = SiteDoor(url=False, outbox=self.outbox, key=KEY, keep=3, now=lambda: NOW)
        self.assertEqual(again.send("order", {"id": "A-15"})["seq"], sent[-1]["seq"] + 1, "and after a restart with the clock behind")
        status, _h, body = again.changes(str(sent[-2]["seq"]), None, f"Bearer {KEY}")
        self.assertEqual([e["id"] for e in json.loads(body)["events"]], ["A-14", "A-15"])
        for bad in (0, -1, 1.5, True, "3"):
            with self.assertRaises(SiteDoorError):
                SiteDoor(url=False, outbox=self.outbox, keep=bad)

    def test_the_feeds_first_read_pages_through_the_sites_own_data(self):
        start = 1767225600  # 2026-01-01T00:00:00Z
        customers = [{"id": f"u{i + 1}", "name": f"Person {i + 1}", "passwordHash": "x", "updatedAt": "2025-12-01T10:00:00Z"} for i in range(30)]
        orders = [{"id": f"A-{1000 + i}", "status": "paid"} for i in range(75)]
        clock = [start]
        door = SiteDoor(key=KEY, url=False, outbox=self.outbox, now=lambda: clock[0])
        snapshot = {
            "customer": lambda offset, limit: customers[offset:offset + limit],
            "order": lambda offset, limit: orders[offset:offset + limit],
            "ticket": lambda offset, limit: [] if offset else [{"id": "t-1", "subject": "Where is my parcel"}, {"id": "not a valid id"}],
        }
        self.assertEqual(door.changes("0", None, None, snapshot=snapshot)[0], 401)
        seen, since, pages = [], 0, 0
        while True:
            status, _h, body = door.changes(str(since), "20", f"Bearer {KEY}", snapshot=snapshot)
            self.assertEqual(status, 200)
            page = json.loads(body)
            pages += 1
            seen.extend(page["events"])
            if not page["events"] and page["next"] == since:
                break
            since = page["next"]
            self.assertLess(pages, 50, "the read ends")
        self.assertEqual([len([e for e in seen if e["kind"] == k]) for k in ("customer", "order", "ticket")], [30, 75, 1])
        self.assertTrue(all(b["seq"] > a["seq"] for a, b in zip(seen, seen[1:])), "numbers only grow through the read")
        self.assertEqual(seen[0]["data"]["updatedAt"], "2025-12-01T10:00:00Z")
        self.assertEqual(seen[30]["data"]["updatedAt"], "2026-01-01T00:00:00.000Z", "a record with no date gets the time of the read")
        self.assertEqual([seen[0]["type"], seen[0]["subject"], seen[0]["op"]], ["customer.updated", "customer:u1", "upsert"])
        self.assertNotIn("passwordHash", json.dumps(seen))
        self.assertEqual(since, start * 1_000_000 - 60_000_000, "after the read the cursor is a minute before it began")
        # A change sent after the read is found from that cursor; one made a minute earlier would be too.
        clock[0] = start + 5
        door.send("order", {"id": "A-1001", "status": "refunded"})
        after = json.loads(door.changes(str(since), None, f"Bearer {KEY}", snapshot=snapshot)[2])
        self.assertEqual([[e["id"], e["data"]["status"]] for e in after["events"]], [["A-1001", "refunded"]])
        # Without a snapshot, since=0 reads the outbox as before.
        self.assertEqual([e["id"] for e in json.loads(door.changes("0", None, f"Bearer {KEY}")[2])["events"]], ["A-1001"])
        with self.assertRaisesRegex(SiteDoorError, "snapshot kind"):
            door.changes("0", None, f"Bearer {KEY}", snapshot={"Order": lambda offset, limit: []})

    def test_options_say_what_is_missing_in_plain_words(self):
        for bad in ({"site": "not a site"}, {"secret": "short"}, {"key": "short"}, {"url": "http://receiver.example/hooks"}):
            with self.assertRaises(SiteDoorError):
                SiteDoor(**bad)
        bare = SiteDoor(url=False)
        with self.assertRaisesRegex(SiteDoorError, "SITE_DOOR_SITE is not set"):
            bare.identify(1)
        with self.assertRaisesRegex(SiteDoorError, "SITE_DOOR_KEY is not set"):
            bare.door("{}", None, {})
        door = SiteDoor(site=SITE, secret=SECRET, url=False)
        with self.assertRaisesRegex(SiteDoorError, "at most ten minutes"):
            door.identify(1, seconds=601)
        with self.assertRaisesRegex(SiteDoorError, "needs the signed-in user's id"):
            door.identify("")
        old = dict(os.environ)
        try:
            os.environ.update({"SITE_DOOR_SITE": SITE, "SITE_DOOR_SECRET": SECRET, "SITE_DOOR_KEY": KEY, "SITE_DOOR_OUTBOX": self.outbox})
            os.environ.pop("SITE_DOOR_URL", None)
            env = SiteDoor()
            self.assertEqual(len(env.identify(1).split(".")), 3)
            self.assertEqual(env.outbox, self.outbox)
            self.assertIsNone(env.url)
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_verifiers_refuse_what_they_should(self):
        body, t = '{"events":[]}', NOW
        good = sign_body(SECRET, t, body)
        self.assertTrue(verify_body(SECRET, t, body, good, now=NOW + 300))
        self.assertFalse(verify_body(SECRET, t, body, good, now=NOW + 301))
        self.assertFalse(verify_body(SECRET, t, body, good, now=NOW - 301))
        self.assertTrue(verify_body(SECRET, t, body, good, now=NOW + 301, tolerance=600))
        for ts, sig in ((str(t + 1), good), (None, good), (str(t), None), ("1e9", good), (str(t), good[3:]), (str(t), good.upper()), (True, good), (str(t), "v1=" + "0" * 64)):
            self.assertFalse(verify_body(SECRET, ts, body, sig, now=NOW))
        self.assertFalse(verify_body("another-secret-not-real-0123456789", t, body, good, now=NOW))
        door = SiteDoor(site=SITE, secret=SECRET, url=False, now=lambda: NOW)
        token = door.identify(7, "Seven@Example.com", "Seven")
        who = {"id": "7", "email": "seven@example.com", "name": "Seven"}
        self.assertEqual(verify_identity(SECRET, token, SITE, now=NOW + 599), who)
        self.assertIsNone(verify_identity(SECRET, token, SITE, now=NOW + 600))
        self.assertIsNone(verify_identity(SECRET, token, SITE, now=NOW - 61))
        self.assertIsNone(verify_identity(SECRET, token, "another-shop", now=NOW))
        self.assertIsNone(verify_identity("another-secret-not-real-0123456789", token, SITE, now=NOW))
        head, claims, _sig = token.split(".")
        none = site_door._b64(b'{"alg":"none","typ":"JWT"}')
        for bad in (f"{none}.{claims}.", f"{head}.{claims}", "", None, 5, "a.b.c", f"{head}.{claims}.é"):
            self.assertIsNone(verify_identity(SECRET, bad, SITE, now=NOW))
        with self.assertRaises(SiteDoorError):
            sign_user(SECRET, SITE, "u-7\nadmin", "whoami")
        meta = sign_user(SECRET, SITE, "u-7", "whoami", name="Ana", at=NOW)
        call = lambda m: json.loads(SiteDoor(site=SITE, secret=SECRET, key=KEY, url=False, now=lambda: NOW).door(  # noqa: E731
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "_meta": m}}, f"Bearer {KEY}", TOOLS)[2])
        self.assertEqual(call(meta)["result"]["structuredContent"], {"user": {"id": "u-7", "name": "Ana"}})
        renamed = {"site-door/user": {**meta["site-door/user"], "name": "Eve"}}
        self.assertIn("not signed with this site's secret", call(renamed)["error"]["message"])
        for change in ({"id": 7}, {"at": True}, {"at": 1.5}, {"v": True}, {"name": "a\nb"}, {"email": 5}, {"id": "x" * 201}):
            self.assertEqual(call({"site-door/user": {**meta["site-door/user"], **change}})["error"]["message"], "The signed-in user on this call is not signed.")
        no_secret = SiteDoor(key=KEY, url=False).door({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "whoami", "_meta": meta}}, f"Bearer {KEY}", TOOLS)
        self.assertEqual(json.loads(no_secret[2])["error"]["code"], -32001)


if __name__ == "__main__":
    unittest.main()
