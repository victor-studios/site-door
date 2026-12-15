# site_door (Ruby)

The Ruby package of [site-door](https://github.com/victor-studios/site-door): MCP tool calls over plain HTTP, an HMAC-signed user on each call, and signed change events with an outbox. One file, no gems, Ruby 3.1+.

Not on RubyGems yet. Copy `lib/site_door.rb` into your app.

```ruby
require_relative "lib/site_door"

door = SiteDoor::Door.new   # SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL, SITE_DOOR_OUTBOX

tools = {
  list_my_orders: { description: "The signed-in customer's own orders.", who: "user",
                    run: ->(_args, ctx) { { orders: Order.where(user_id: ctx[:user]["id"]).pluck(:number) } } },
}

status, headers, body = door.door(request_body, authorization_header, tools)   # POST /site-door/door
status, headers, body = door.changes(since, limit, authorization_header)       # GET  /site-door/changes
door.send_change("order", { id: "A-1001", status: "paid" })
token = door.identify(user.id, user.email, user.name)
```

Tool definitions use symbol keys (`:description`, `:input`, `:who`, `:run`). `ctx[:user]` is a hash with string keys (`"id"`, `"email"`, `"name"`) or `nil` when the call is for the business.

For Rails, `include SiteDoor::Rails` in a controller and define `site_door_tools`; see the main README.

The push happens inside `send_change`. Pass `push: false` and call `door.flush` from a job to keep it out of the request. The outbox is a file: set `SITE_DOOR_OUTBOX` to a path that survives deploys, and use one server process per file. Once it holds more than twice `keep` events (`SiteDoor::Door.new(keep: 10_000)`), it is rewritten to the newest `keep` and every event not yet pushed.

Test: `ruby -w test/site_door_test.rb`. Licence: Apache-2.0.
