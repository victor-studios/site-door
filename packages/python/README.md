# site-door (Python)

The Python package of [site-door](https://github.com/victor-studios/site-door): MCP tool calls over plain HTTP, an HMAC-signed user on each call, and signed change events with an outbox. One file, standard library only, Python 3.9+ on Linux, macOS or BSD (the file outbox locks with `fcntl`).

Not on PyPI yet. Copy `site_door.py` into your project.

```python
from site_door import SiteDoor, Refusal

door = SiteDoor()   # SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL, SITE_DOOR_OUTBOX

TOOLS = {
    "list_my_orders": {
        "description": "The signed-in customer's own orders.",
        "who": "user",
        "run": lambda args, ctx: {"orders": orders_of(ctx["user"]["id"])},
    },
}

status, headers, body = door.door(request_body, authorization_header, TOOLS)   # POST /site-door/door
status, headers, body = door.changes(since, limit, authorization_header)       # GET  /site-door/changes
door.send("order", {"id": "A-1001", "status": "paid"})
token = door.identify(user.id, user.email, user.name)
```

`ctx["user"]` is `{"id": ..., "email": ..., "name": ...}` or `None` when the call is for the business. `django_views(door, TOOLS)` returns Django's two views.

The push happens inside `send()`. Pass `push=False` and call `door.flush()` from a worker to keep it out of the request. The outbox is a file: set `SITE_DOOR_OUTBOX` to a path that survives deploys.

Test: `python3 -m unittest discover -s tests`. Licence: Apache-2.0.
