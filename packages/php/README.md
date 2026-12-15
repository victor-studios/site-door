# site-door (PHP)

The PHP package of [site-door](https://github.com/victor-studios/site-door): MCP tool calls over plain HTTP, an HMAC-signed user on each call, and signed change events with an outbox. One file, no Composer packages, PHP 8.1+ with `mbstring`.

Not on Packagist yet. Copy `src/SiteDoor.php` into your app and `require` it (or add it to your autoloader's classmap).

```php
use SiteDoor\SiteDoor;
use SiteDoor\Refusal;

$door = new SiteDoor();   // SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL, SITE_DOOR_OUTBOX

$tools = [
    'list_my_orders' => [
        'description' => "The signed-in customer's own orders.",
        'who' => 'user',
        'run' => fn (array $args, array $ctx) => ['orders' => ordersOf($ctx['user']['id'])],
    ],
];

[$status, $headers, $body] = $door->door(file_get_contents('php://input'), $_SERVER['HTTP_AUTHORIZATION'] ?? null, $tools);  // POST /site-door/door
[$status, $headers, $body] = $door->changes($_GET['since'] ?? null, $_GET['limit'] ?? null, $_SERVER['HTTP_AUTHORIZATION'] ?? null);  // GET /site-door/changes
$door->send('order', ['id' => 'A-1001', 'status' => 'paid']);
$token = $door->identify($user->id, $user->email, $user->name);
```

Things to know:

- `$ctx['user']` is `['id' => ..., 'email' => ..., 'name' => ...]` or `null` when the call is for the business.
- An empty PHP array is a JSON list. Return `new \stdClass` from a tool when you mean an empty object.
- `$args` is always an array. When the caller sent `{}`, a list or text as the arguments, it is `[]`, so a tool that gives its arguments back should return `$args ?: new \stdClass`.
- The push happens inside `send()`. Pass `['push' => false]` as the third argument and call `$door->flush()` from a queue worker or a scheduled command to keep it out of the request.
- The outbox is a file: set `SITE_DOOR_OUTBOX` (or the `outbox` option) to a path that survives deploys. Once it holds more than twice `keep` events (`['keep' => 10000]`), it is rewritten to the newest `keep` and every event not yet pushed.
- Some servers do not pass `Authorization` to PHP. With Apache, add `CGIPassAuth On` or `SetEnvIf Authorization "(.*)" HTTP_AUTHORIZATION=$1`.

Test: `php tests/run.php`. Licence: Apache-2.0.
