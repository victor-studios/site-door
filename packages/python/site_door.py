"""
site-door for Python (Django, Flask, FastAPI and any Python server): let AI agents use your existing backend through one
small, signed door. The wire format is in SPEC.md; vectors.json holds the test vectors every port must pass.

    door = SiteDoor()                                # reads SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL, SITE_DOOR_OUTBOX
    door.identify(user.id, user.email, user.name)    # a short signed token that says who is signed in (HS256, ten minutes)
    door.send("order", order)                        # a change: kept in the outbox, pushed signed until the receiver has it
    GET  /site-door/changes  -> door.changes(since, limit, authorization)
    POST /site-door/door     -> door.door(body, authorization, tools)

Each handler returns (status, headers, body) for any framework to send; django_views(door, tools) gives Django's two views.
No dependencies: Python 3.9 or newer (the standard library; the file outbox locks with fcntl, so Linux, macOS and BSD).
Nothing here logs a secret, a signature or a person's data.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from datetime import date, datetime, timezone

__version__ = "0.1.0"
__all__ = ["SiteDoor", "SiteDoorError", "Refusal", "redact", "sign_body", "verify_body", "user_canonical", "user_signature", "sign_user", "verify_identity", "django_views"]

# Keys never sent wherever they appear: passwords, cards, bank accounts, tokens, sessions, government ids, IP addresses.
NEVER = re.compile(r"pass(word|wd|code)?$|^pwd$|card|cvv|cvc|security.?code|iban|bic|swift|account.?(number|no)|routing|sort.?code|bank|token|secret|cookie|session|ssn|social.?security|passport|national.?id|tax.?(id|number)|government|driver.?licen|^ip$|ip.?addr|^pin$|salt|hash$", re.I)
ID = re.compile(r"^[A-Za-z0-9_.:@#/+-]{1,200}\Z")
KIND = re.compile(r"^[a-z][a-z0-9_]{0,39}\Z")
SITE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
CONTROL = re.compile(r"[\x00-\x1f]")
IDENTIFY_MAX = 600
USER_MAX_AGE = 300
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-06-18"
USER_META = "site-door/user"
# Snapshot cursors: <minute the read began> * 1e7 + <kind's place> * 1e6 + <offset>; real event numbers (microseconds) are far above.
SNAP_MINUTE = 10_000_000
SNAP_KIND = 1_000_000
SNAP_TOP = 10**15
_DROP = object()


class SiteDoorError(Exception):
    """One plain sentence for the developer of the website."""


class Refusal(Exception):
    """Raised by a door tool to refuse in plain words ("No order of yours by that number."); the words go back to the agent."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _dumps(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _redact(value, depth):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        if depth > 6:
            return _DROP
        out = {}
        for k, v in list(value.items())[:500]:
            if NEVER.search(str(k)):
                continue
            c = _redact(v, depth + 1)
            if c is not _DROP:
                out[str(k)] = c
        return out
    if isinstance(value, (list, tuple)):
        if depth > 6:
            return _DROP
        return [c for c in (_redact(v, depth + 1) for v in list(value)[:500]) if c is not _DROP]
    if isinstance(value, str):
        return value[:4000]
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else _DROP
    return str(value)[:4000]


def redact(value):
    """What leaves the server: every key matching NEVER dropped at any depth, text cut to 4,000 characters, lists and objects
    to 500 entries, and anything nested deeper than six levels dropped (SPEC.md section 7)."""
    out = _redact(value, 0)
    return None if out is _DROP else out


def _bytes(value) -> bytes:
    return value if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")


def sign_body(secret: str, timestamp: int, body) -> str:
    """The signature on a push: "v1=" and the hex HMAC-SHA256 of "<timestamp>.<body>" with the site secret."""
    return "v1=" + hmac.new(secret.encode(), str(int(timestamp)).encode() + b"." + _bytes(body), hashlib.sha256).hexdigest()


def verify_body(secret: str, timestamp, body, signature, now=None, tolerance=300) -> bool:
    """Checks a push: the signature over the exact bytes received, and a timestamp within `tolerance` seconds of now."""
    if isinstance(timestamp, bool) or not isinstance(timestamp, (int, str)) or not re.fullmatch(r"[0-9]{1,12}", str(timestamp)):
        return False
    if not isinstance(signature, str) or not re.fullmatch(r"v1=[0-9a-f]{64}", signature):
        return False
    t = int(timestamp)
    if abs((time.time() if now is None else now) - t) > tolerance:
        return False
    return hmac.compare_digest(sign_body(secret, t, body), signature)


def user_canonical(site: str, user_id, email, name, tool: str, at: int) -> str:
    """The text that is signed for a user on a door call: seven lines, "v1" first (SPEC.md section 4)."""
    parts = ["v1", site, str(user_id), email or "", name or "", tool, str(int(at))]
    if any(CONTROL.search(p) for p in parts):
        raise SiteDoorError("A signed user's fields may not hold line breaks or other control characters.")
    return "\n".join(parts)


def user_signature(secret: str, site: str, user_id, email, name, tool: str, at: int) -> str:
    return hmac.new(secret.encode(), user_canonical(site, user_id, email, name, tool, at).encode("utf-8"), hashlib.sha256).hexdigest()


def sign_user(secret: str, site: str, user_id, tool: str, email=None, name=None, at=None) -> dict:
    """For the caller's side (the agent platform): the `_meta` to put on a tools/call made for a signed-in user."""
    at = int(time.time()) if at is None else int(at)
    user = {"v": 1, "site": site, "id": str(user_id)}
    if email:
        user["email"] = email
    if name:
        user["name"] = name
    user.update({"tool": tool, "at": at, "signature": user_signature(secret, site, user_id, email, name, tool, at)})
    return {USER_META: user}


def verify_identity(secret: str, token, site: str, now=None):
    """For the receiver's side: checks a token made by identify() and says who it is for ({"id", "email"?, "name"?}), or None."""
    if not isinstance(token, str) or len(token) > 4096:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    head, body, sig = parts
    want = _b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want.encode(), sig.encode("utf-8", "replace")):
        return None
    try:
        header, claims = json.loads(_unb64(head)), json.loads(_unb64(body))
    except (ValueError, TypeError):
        return None
    if not isinstance(header, dict) or header.get("alg") != "HS256" or not isinstance(claims, dict):
        return None
    now = time.time() if now is None else now
    sub, iat, exp = claims.get("sub"), claims.get("iat"), claims.get("exp")
    if claims.get("site") != site or not isinstance(sub, str) or not sub or len(sub) > 200:
        return None
    if isinstance(iat, bool) or isinstance(exp, bool) or not isinstance(iat, int) or not isinstance(exp, int):
        return None
    if exp <= now or iat > now + 60 or exp - iat > IDENTIFY_MAX or exp <= iat:
        return None
    who = {"id": sub}
    if isinstance(claims.get("email"), str) and claims["email"]:
        who["email"] = claims["email"]
    if isinstance(claims.get("name"), str) and claims["name"]:
        who["name"] = claims["name"]
    return who


def _json(status, body, headers=None):
    head = {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", **(headers or {})}
    return status, head, "" if body is None else _dumps(body)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A followed 301 or 302 becomes a GET with no events in it, and its 200 would look like an answer to the push."""

    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


class SiteDoor:
    def __init__(self, site=None, secret=None, key=None, url=None, outbox=None, now=None, timeout=15, keep=10_000):
        """url: the receiver's full https address for pushes (env SITE_DOOR_URL); unset or False pushes nothing.
        outbox: the path of the outbox file (env SITE_DOOR_OUTBOX; a file in the temp folder unless given: set it).
        now: a function giving the time in seconds, for tests. timeout: seconds a push may take.
        keep: once the outbox file holds more than twice this many events, it is rewritten to the newest `keep` (and all not yet pushed)."""
        env = lambda name: (os.environ.get(name) or "").strip() or None  # noqa: E731
        self.site = site or env("SITE_DOOR_SITE")
        self.secret = secret or env("SITE_DOOR_SECRET")
        self.key = key or env("SITE_DOOR_KEY")
        self.url = None if url is False else ((url or env("SITE_DOOR_URL") or "").rstrip("/") or None)
        self.outbox = outbox or env("SITE_DOOR_OUTBOX") or os.path.join(tempfile.gettempdir(), "site-door-outbox.jsonl")
        self.timeout = timeout
        self.keep = keep
        self._now = now or time.time
        if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
            raise SiteDoorError("keep is how many events the outbox file keeps: a whole number from 1.")
        if self.site is not None and not SITE.match(self.site):
            raise SiteDoorError('SITE_DOOR_SITE may have only letters, digits, "_" and "-" (up to 64).')
        if self.secret is not None and len(self.secret) < 16:
            raise SiteDoorError("SITE_DOOR_SECRET is too short: make it at least 16 random characters.")
        if self.key is not None and len(self.key) < 16:
            raise SiteDoorError("SITE_DOOR_KEY is too short: make it at least 16 random characters.")
        if self.url and not re.match(r"^https://|^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/|$)", self.url):
            raise SiteDoorError("SITE_DOOR_URL must be an https address (http only for a receiver on this machine).")

    def _need(self, what, why):
        if what == "site" and not self.site:
            raise SiteDoorError(f"SITE_DOOR_SITE is not set: {why} needs this site's id.")
        if what == "secret" and not self.secret:
            raise SiteDoorError(f"SITE_DOOR_SECRET is not set: {why} needs the shared signing secret.")
        if what == "key" and not self.key:
            raise SiteDoorError(f"SITE_DOOR_KEY is not set: {why} needs the key callers send (any long random text; give the caller the same).")

    def _key_ok(self, authorization):
        # The scheme is required: a bare key without "Bearer " is refused (SPEC.md section 2).
        m = re.match(r"Bearer\s+(\S.*)\Z", authorization or "", flags=re.I | re.S)
        got = m.group(1).strip() if m else ""
        return bool(self.key) and bool(got) and hmac.compare_digest(self.key.encode(), got.encode("utf-8", "replace"))

    @staticmethod
    def _wrong_key():
        return _json(401, {"error": "Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token."}, {"WWW-Authenticate": 'Bearer realm="site-door"'})

    def identify(self, user_id, email=None, name=None, seconds=IDENTIFY_MAX):
        """A short signed token that says who is signed in: a JWT, HS256 with the site secret, ten minutes at most."""
        self._need("site", "identify")
        self._need("secret", "identify")
        uid = "" if user_id is None else str(user_id).strip()
        if not uid or len(uid) > 200:
            raise SiteDoorError("identify needs the signed-in user's id.")
        if not 0 < seconds <= IDENTIFY_MAX:
            raise SiteDoorError("identify makes tokens that last at most ten minutes (600 seconds); make a new one for each page.")
        iat = int(self._now())
        claims = {"site": self.site, "sub": uid, "iat": iat, "exp": iat + max(1, int(seconds))}
        if name:
            claims["name"] = str(name)[:80]
        if email:
            claims["email"] = str(email).strip().lower()
        head, body = _b64(_dumps({"alg": "HS256", "typ": "JWT"}).encode()), _b64(_dumps(claims).encode())
        return f"{head}.{body}." + _b64(hmac.new(self.secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())

    # ── The outbox: one JSON line an event, and <file>.pushed for how far the receiver has it ──
    def _events(self):
        if not os.path.exists(self.outbox):
            return []
        out = []
        with open(self.outbox, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                    if isinstance(e, dict) and isinstance(e.get("seq"), int):
                        out.append(e)
                except ValueError:
                    pass  # a line cut short by a crash
        return out

    def _pushed(self):
        try:
            with open(self.outbox + ".pushed", encoding="utf-8") as f:
                return int(f.read().strip() or 0)
        except (OSError, ValueError):
            return 0

    def _locked(self):
        """The outbox file, open for appending and locked. A rewrite by another process replaces the file while this one waits for
        the lock, so the lock is only kept once it is on the file that is at the path now."""
        while True:
            fd = os.open(self.outbox, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            f = os.fdopen(fd, "a+", encoding="utf-8")
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                here = os.stat(self.outbox)
                mine = os.fstat(f.fileno())
                if (here.st_dev, here.st_ino) == (mine.st_dev, mine.st_ino):
                    return f
            except FileNotFoundError:
                pass
            f.close()

    def _rewrite(self, events):
        """Rewrites the outbox file (under its lock) to the newest `keep` events and every event not yet pushed."""
        pushed = self._pushed()
        waiting = next((i for i, e in enumerate(events) if e["seq"] > pushed), len(events))
        start = max(0, min(len(events) - self.keep, waiting))
        fd = os.open(self.outbox + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as t:
            os.fchmod(t.fileno(), 0o600)
            t.write("".join(_dumps(e) + "\n" for e in events[start:]))
        os.replace(self.outbox + ".tmp", self.outbox)

    def send(self, kind, record, type=None, subject=None, push=True):
        """A change: kept in the outbox, then pushed signed. A push that fails waits there and goes with the next one.
        The push happens inside this call; pass push=False and call flush() from a worker to keep it out of the request."""
        if self.url:
            self._need("site", "send")
            self._need("secret", "send")
        if not isinstance(kind, str) or not KIND.match(kind):
            raise SiteDoorError('send takes a kind in small letters, digits and "_" (up to 40), such as "order".')
        record = dict(record)
        rid = "" if record.get("id") is None else str(record.get("id")).strip()
        if not ID.match(rid):
            raise SiteDoorError(f"send('{kind}', record) needs the record's id: up to 200 letters, digits and _.:@#/+-.")
        at = datetime.fromtimestamp(self._now(), timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        op = "erase" if record.pop("erased", False) is True else "delete" if record.pop("deleted", False) is True else "upsert"
        record.pop("deleted", None)
        if op == "upsert":
            data = redact({**record, "id": rid, "updatedAt": record.get("updatedAt") or at})
        else:
            data = redact({k: v for k, v in {"id": rid, "email": record.get("email"), "updatedAt": record.get("updatedAt")}.items() if v})
        os.makedirs(os.path.dirname(os.path.abspath(self.outbox)), exist_ok=True)
        with self._locked() as f:
            events = self._events()
            last = max([e["seq"] for e in events] or [0])
            event = {"v": 1, "seq": max(last + 1, int(self._now() * 1e6)), "at": at, "type": type or f"{kind}.{ {'upsert': 'updated', 'delete': 'deleted', 'erase': 'erased'}[op] }",
                     "subject": subject or f"{kind}:{rid}", "kind": kind, "op": op, "id": rid, "data": data}
            # A line cut short by a crash is ended first, or this event would be written onto it and lost.
            size = os.fstat(f.fileno()).st_size
            cut = size > 0 and os.pread(f.fileno(), 1, size - 1) != b"\n"
            f.write(("\n" if cut else "") + _dumps(event) + "\n")
            f.flush()
            events.append(event)
            if len(events) > 2 * self.keep:
                self._rewrite(events)
            fcntl.flock(f, fcntl.LOCK_UN)
        if self.url and push:
            self.flush()
        return event

    def flush(self):
        """Pushes what waits (at most 100 at a time); says how many are still waiting and why, when they are."""
        if not self.url:
            return {"waiting": len([e for e in self._events() if e["seq"] > self._pushed()])}
        self._need("site", "flush")
        self._need("secret", "flush")
        while True:
            start = self._pushed()
            batch = [e for e in self._events() if e["seq"] > start][:100]
            if not batch:
                return {"waiting": 0}
            body = _dumps({"events": batch}).encode("utf-8")
            t = int(self._now())
            req = urllib.request.Request(self.url, data=body, method="POST", headers={
                "Content-Type": "application/json", "User-Agent": f"site-door-python/{__version__}", "X-Site-Door-Site": self.site, "X-Site-Door-Timestamp": str(t),
                "X-Site-Door-Signature": sign_body(self.secret, t, body), "X-Site-Door-Delivery": f"{self.site}-{batch[0]['seq']}-{batch[-1]['seq']}"})
            try:
                with _opener.open(req, timeout=self.timeout) as res:
                    status = res.status
            except urllib.error.HTTPError as e:
                status = e.code
                e.close()
            except (urllib.error.URLError, OSError):
                status = 0
            if not 200 <= status < 300:
                waiting = len([e for e in self._events() if e["seq"] > start])
                problem = ("The receiver did not answer. The changes wait in the outbox." if status == 0
                           else "The receiver refused the signature: check SITE_DOOR_SECRET and this server's clock. The changes wait in the outbox." if status == 401
                           else f"The receiver answered {status}. The changes wait in the outbox.")
                return {"waiting": waiting, "problem": problem}
            with open(self.outbox + ".pushed.tmp", "w", encoding="utf-8") as f:
                f.write(str(batch[-1]["seq"]))
            os.replace(self.outbox + ".pushed.tmp", self.outbox + ".pushed")

    def changes(self, since, limit, authorization, snapshot=None):
        """GET /site-door/changes?since=&limit= with "Authorization: Bearer <SITE_DOOR_KEY>": { next, events }, oldest first.
        snapshot: optional, a dict from kind to a function (offset, limit) -> list of records. The first read (since=0) then pages
        through the site's own records, kind after kind, before it hands over to the outbox (SPEC.md section 8)."""
        self._need("key", "changes")
        kinds = [k for k, fn in (snapshot or {}).items() if callable(fn)]
        for k in kinds:
            if not isinstance(k, str) or not KIND.match(k):
                raise SiteDoorError(f'The snapshot kind "{str(k)[:40]}" must be small letters, digits and "_" (up to 40).')
        if not self._key_ok(authorization):
            return self._wrong_key()
        try:
            since = float(since or 0)
        except (TypeError, ValueError):
            since = -1
        if not since >= 0 or since == float("inf"):
            return _json(400, {"error": "since must be a number from 0 (the next value of the last answer)."})
        try:
            limit = max(1, min(1000, int(limit or 500)))
        except (TypeError, ValueError):
            limit = 500
        if kinds and (since == 0 or SNAP_MINUTE <= since < SNAP_TOP):
            return _json(200, self._snapshot(snapshot, kinds, int(since), limit))
        events = [e for e in self._events() if e["seq"] > since][:limit]
        return _json(200, {"next": events[-1]["seq"] if events else int(since), "events": events})

    def _snapshot(self, snapshot, kinds, since, limit):
        """A full read from the site's own data, kind after kind; then the outbox from a minute before the read began."""
        minute, k, offset = since // SNAP_MINUTE, since % SNAP_MINUTE // SNAP_KIND, since % SNAP_KIND
        now = self._now()
        if since == 0:
            minute, k, offset = int(now // 60), 0, 0
        at = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        events = []
        while len(events) < limit and k < len(kinds):
            kind = kinds[k]
            want = min(limit - len(events), SNAP_KIND - 1 - offset)
            records = snapshot[kind](offset, want) if want > 0 else []
            for r in list(records)[:want] if isinstance(records, (list, tuple)) else []:
                offset += 1
                try:
                    r = dict(r)
                except (TypeError, ValueError):
                    continue
                rid = "" if r.get("id") is None else str(r.get("id")).strip()
                if not ID.match(rid):
                    continue
                r.pop("deleted", None)
                r.pop("erased", None)
                events.append({"v": 1, "seq": minute * SNAP_MINUTE + k * SNAP_KIND + offset, "at": at, "type": f"{kind}.updated", "subject": f"{kind}:{rid}",
                               "kind": kind, "op": "upsert", "id": rid, "data": redact({**r, "id": rid, "updatedAt": at if r.get("updatedAt") is None else r["updatedAt"]})})
            if not isinstance(records, (list, tuple)) or len(records) < want or want <= 0:
                k, offset = k + 1, 0
        return {"next": minute * SNAP_MINUTE + k * SNAP_KIND + offset if k < len(kinds) else (minute - 1) * 60_000_000, "events": events}

    def door(self, body, authorization, tools, name="website", version="1.0"):
        """
        POST /site-door/door: your own actions as MCP tools (the Model Context Protocol over HTTP, JSON-RPC 2.0). tools maps a name to
        {"description", "input" (JSON Schema), "who": "user" | "team" | "both", "run": fn(args, ctx)}; ctx has "user" (a signed-in user
        of the website, signed by the caller) or "team" True (no user on the call: the business itself).
        """
        self._need("key", "door")
        if not self._key_ok(authorization):
            return self._wrong_key()
        rpc = lambda i, result: _json(200, {"jsonrpc": "2.0", "id": i, "result": result})  # noqa: E731
        fail = lambda i, code, message: _json(200, {"jsonrpc": "2.0", "id": i, "error": {"code": code, "message": message}})  # noqa: E731
        tool_error = lambda i, message: rpc(i, {"isError": True, "content": [{"type": "text", "text": message}]})  # noqa: E731
        msg = body
        if isinstance(body, (str, bytes, bytearray)):
            try:
                msg = json.loads(body)
            except ValueError:
                return fail(None, -32700, "The request is not JSON.")
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return fail(msg.get("id") if isinstance(msg, dict) else None, -32600, "The request is not a JSON-RPC 2.0 call.")
        if msg.get("id") is None:
            return 202, {}, ""
        i, params = msg["id"], msg.get("params") if isinstance(msg.get("params"), dict) else {}
        method = msg["method"]
        if method == "initialize":
            asked = params.get("protocolVersion")
            return rpc(i, {"protocolVersion": asked if asked in PROTOCOLS else DEFAULT_PROTOCOL, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": name, "version": version}})
        if method == "ping":
            return rpc(i, {})
        if method == "tools/list":
            return rpc(i, {"tools": [{"name": n, "description": str(t.get("description", ""))[:1000], "inputSchema": t.get("input") or {"type": "object", "properties": {}}} for n, t in tools.items()]})
        if method == "tools/call":
            tool = params.get("name")
            if not isinstance(tool, str) or tool not in tools:
                return fail(i, -32602, f"The door has no tool named {tool[:80] if isinstance(tool, str) and tool else '(none)'}.")
            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            user, refused = self._user_of(meta.get(USER_META), tool)
            if refused:
                return fail(i, -32001, refused)
            who = tools[tool].get("who", "both")
            if who == "user" and not user:
                return tool_error(i, "This needs a signed-in user of the website.")
            if who == "team" and user:
                return tool_error(i, "Only the business can do that, not a signed-in user.")
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            try:
                result = tools[tool]["run"](args, {"user": user, "team": not user, "tool": tool})
            except (Refusal, SiteDoorError) as e:
                return tool_error(i, str(e)[:500])
            except Exception:  # noqa: BLE001 - the door says it plainly; the website's own log keeps the rest
                return tool_error(i, "The website could not do that just now.")
            value = redact({"ok": True} if result is None else result)
            return rpc(i, {"content": [{"type": "text", "text": _dumps(value)}], **({"structuredContent": value} if isinstance(value, dict) else {})})
        return fail(i, -32601, f"The door does not know {method[:60]}.")

    def _user_of(self, u, tool):
        """Who a call is for: none is the business; a site-door/user must be signed with the site secret, for this site and tool, within five minutes."""
        if u is None:
            return None, None
        if not self.secret or not self.site:
            return None, "This door cannot check signed users: SITE_DOOR_SITE and SITE_DOOR_SECRET are not set on the website's server."
        unsigned = (None, "The signed-in user on this call is not signed.")
        if not isinstance(u, dict):
            return unsigned
        uid, email, name, at, sig = u.get("id"), u.get("email", ""), u.get("name", ""), u.get("at"), u.get("signature")
        if u.get("v") != 1 or isinstance(u.get("v"), bool) or not isinstance(sig, str) or not re.fullmatch(r"[0-9a-f]{64}", sig) or not isinstance(uid, str) or not uid or isinstance(at, bool) or not isinstance(at, int):
            return unsigned
        if not isinstance(email, str) or not isinstance(name, str) or len(uid) > 200 or len(email) > 320 or len(name) > 256 or CONTROL.search(uid + email + name):
            return unsigned
        if u.get("site") != self.site:
            return None, "The signed-in user on this call is for another site."
        if u.get("tool") != tool:
            return None, "The signed-in user on this call was signed for another tool."
        if abs(self._now() - at) > USER_MAX_AGE:
            return None, "The signed-in user on this call was signed more than five minutes ago."
        if not hmac.compare_digest(user_signature(self.secret, self.site, uid, email, name, tool, at), sig):
            return None, "The signed-in user on this call is not signed with this site's secret."
        user = {"id": uid}
        if email:
            user["email"] = email
        if name:
            user["name"] = name
        return user, None


def django_views(door, tools, snapshot=None):
    """Django's two views: (changes, door). In urls.py: path("site-door/changes", changes), path("site-door/door", door).
    snapshot: optional, as for SiteDoor.changes."""
    from django.http import HttpResponse
    from django.views.decorators.csrf import csrf_exempt

    def send(got):
        status, headers, body = got
        response = HttpResponse(body, status=status)
        for k, v in headers.items():
            response[k] = v
        return response

    def changes_view(request):
        if request.method != "GET":
            return HttpResponse(status=405, headers={"Allow": "GET"})
        return send(door.changes(request.GET.get("since"), request.GET.get("limit"), request.headers.get("Authorization"), snapshot))

    @csrf_exempt
    def door_view(request):
        if request.method != "POST":
            return HttpResponse(status=405, headers={"Allow": "POST"})
        return send(door.door(request.body, request.headers.get("Authorization"), tools))

    return changes_view, door_view
