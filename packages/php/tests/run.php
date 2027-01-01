<?php
// Tests for the PHP port: the shared vectors (../../vectors.json) and the port's own behaviour. No dependencies: php tests/run.php
declare(strict_types=1);
require __DIR__ . '/../src/SiteDoor.php';

use SiteDoor\Refusal;
use SiteDoor\SiteDoor;
use SiteDoor\SiteDoorError;

$passed = 0; $failed = [];
$current = '';
/** Objects with their keys in order, so two JSON values compare whatever order their keys came in; {} and [] stay different. */
function canon(mixed $v): mixed
{
    if ($v instanceof stdClass) { $a = get_object_vars($v); ksort($a, SORT_STRING); return (object) array_map('canon', $a); }
    if (is_array($v)) { if ($v && !array_is_list($v)) { ksort($v, SORT_STRING); return (object) array_map('canon', $v); } return array_map('canon', $v); }
    return $v;
}
function j(mixed $v): string { return json_encode(canon($v), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR); }
function same(mixed $got, mixed $want, string $what): void
{
    global $passed, $failed, $current;
    if (j($got) === j($want)) { $passed++; return; }
    $failed[] = "$current: $what\n    got:  " . mb_substr(j($got), 0, 400) . "\n    want: " . mb_substr(j($want), 0, 400);
}
function ok(bool $cond, string $what): void { same($cond, true, $what); }
function throws(callable $fn, string $pattern, string $what): void
{
    try { $fn(); } catch (SiteDoorError $e) { ok((bool) preg_match($pattern, $e->getMessage()), "$what (said: {$e->getMessage()})"); return; }
    ok(false, "$what: nothing was thrown");
}
function test(string $name, callable $fn): void
{
    global $current, $failed;
    $current = $name; $before = count($failed);
    try { $fn(); } catch (Throwable $e) { $failed[] = "$name: threw " . get_class($e) . ': ' . $e->getMessage() . ' at line ' . $e->getLine(); }
    echo (count($failed) === $before ? 'ok   ' : 'FAIL ') . $name . "\n";
}

$text = (string) file_get_contents(__DIR__ . '/../../../vectors.json');
$V = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
$VO = json_decode($text, false, 512, JSON_THROW_ON_ERROR);
['site' => $SITE, 'secret' => $SECRET, 'key' => $KEY, 'now' => $NOW] = $V;

// The six tools every port's test serves (SPEC.md section 9).
$TOOLS = [
    'echo' => ['description' => 'Gives back what it was given.', 'input' => ['type' => 'object', 'properties' => ['text' => ['type' => 'string']]],
        // $args is [] when the caller sent {}, a list or text: as the README says, an empty object is returned as stdClass.
        'run' => fn (array $args, array $ctx) => ['echo' => $args ?: new \stdClass(), 'for' => $ctx['user'] ? $ctx['user']['id'] : 'team']],
    'whoami' => ['description' => 'Says who the call is for.', 'who' => 'user', 'run' => fn (array $args, array $ctx) => ['user' => $ctx['user']]],
    'stats' => ['description' => 'Numbers for the business.', 'who' => 'team', 'run' => fn () => ['orders' => 3]],
    'refuse' => ['description' => 'Always refuses.', 'run' => fn () => throw new Refusal('No order by that number.')],
    'boom' => ['description' => 'Always breaks.', 'run' => fn () => throw new RuntimeException('database password is hunter2')],
    'nothing' => ['description' => 'Answers nothing.', 'run' => fn () => null],
];
$dir = sys_get_temp_dir() . '/site-door-php-' . bin2hex(random_bytes(6));
mkdir($dir, 0700, true);

test('vectors: push signatures', function () use ($V) {
    ok(count($V['body_signatures']) >= 4, 'there are vectors');
    foreach ($V['body_signatures'] as $v) {
        same(SiteDoor::signBody($v['secret'], $v['timestamp'], $v['body']), $v['signature'], $v['name']);
        ok(SiteDoor::verifyBody($v['secret'], (string) $v['timestamp'], $v['body'], $v['signature'], (float) $v['timestamp']), $v['name'] . ' (verified)');
        ok(!SiteDoor::verifyBody($v['secret'], (string) $v['timestamp'], $v['body'] . ' ', $v['signature'], (float) $v['timestamp']), $v['name'] . ' (changed)');
    }
});

test('vectors: signed users', function () use ($V) {
    ok(count($V['user_signatures']) >= 5, 'there are vectors');
    foreach ($V['user_signatures'] as $v) {
        $u = $v['user'];
        same(SiteDoor::userCanonical($v['site'], $u['id'], $u['email'] ?? null, $u['name'] ?? null, $v['tool'], $v['at']), $v['canonical'], $v['name']);
        same(SiteDoor::userSignature($v['secret'], $v['site'], $u['id'], $u['email'] ?? null, $u['name'] ?? null, $v['tool'], $v['at']), $v['signature'], $v['name']);
        same(SiteDoor::signUser($v['secret'], $v['site'], $u['id'], $v['tool'], $u['email'] ?? null, $u['name'] ?? null, $v['at']), $v['meta'], $v['name']);
    }
});

test('vectors: identity tokens are the same bytes, and are taken back', function () use ($V) {
    ok(count($V['identity_tokens']) >= 6, 'there are vectors');
    foreach ($V['identity_tokens'] as $v) {
        $door = new SiteDoor(['site' => $v['site'], 'secret' => $v['secret'], 'url' => false, 'now' => fn () => $v['now']]);
        $u = $v['user'];
        same($door->identify($u['id'], $u['email'] ?? null, $u['name'] ?? null, $v['seconds']), $v['token'], $v['name']);
        same(SiteDoor::verifyIdentity($v['secret'], $v['token'], $v['site'], (float) $v['now']), $v['identity'], $v['name'] . ' (verified)');
    }
});

test('vectors: redaction', function () use ($VO) {
    ok(count($VO->redaction) >= 8, 'there are vectors');
    foreach ($VO->redaction as $v) same(SiteDoor::redact($v->input), $v->output, $v->name);
});

test('vectors: the door answers every case as written', function () use ($VO, $SITE, $SECRET, $KEY, $NOW, $TOOLS) {
    ok(count($VO->door->cases) >= 30, 'there are vectors');
    $door = new SiteDoor(['site' => $SITE, 'secret' => $SECRET, 'key' => $KEY, 'url' => false, 'now' => fn () => $NOW]);
    foreach ($VO->door->cases as $c) {
        [$status, , $body] = $door->door($c->body, $c->authorization, $TOOLS);
        same($status, $c->expect->status, $c->name . ' (status)');
        if (property_exists($c->expect, 'json')) same(json_decode($body, false, 512, JSON_THROW_ON_ERROR), $c->expect->json, $c->name);
        else same($body, $c->expect->body, $c->name);
    }
});

test('send is pushed signed, never a password or a card; a wrong secret or a receiver that is down leaves the change waiting', function () use ($SITE, $SECRET, $KEY, $dir) {
    $log = "$dir/receiver.log";
    $port = 0;
    $sock = stream_socket_server('tcp://127.0.0.1:0'); $port = (int) substr(strrchr(stream_socket_get_name($sock, false), ':'), 1); fclose($sock);
    $proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/receiver.php'], [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pipes, null,
        ['RECEIVER_SECRET' => $SECRET, 'RECEIVER_LOG' => $log, 'PATH' => getenv('PATH')]);
    $url = "http://127.0.0.1:$port/hooks/site-door";
    for ($i = 0; $i < 100; $i++) { $c = @fsockopen('127.0.0.1', $port, $e1, $e2, 0.1); if ($c) { fclose($c); break; } usleep(50000); }
    $pushes = fn () => array_map(fn ($l) => json_decode($l, true), is_file($log) ? file($log, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) : []);
    try {
        $outbox = "$dir/deep/outbox.jsonl";
        $door = new SiteDoor(['site' => $SITE, 'secret' => $SECRET, 'key' => $KEY, 'url' => $url, 'outbox' => $outbox]);
        $event = $door->send('order', ['id' => 'A-1002', 'status' => 'paid', 'total' => 'EXAMPLE 9.00', 'password' => 'never', 'cardNumber' => 'never', 'buyer' => ['email' => 'ana@example.com', 'sessionToken' => 'never']]);
        same([$event['v'], $event['kind'], $event['op'], $event['id'], $event['type'], $event['subject']], [1, 'order', 'upsert', 'A-1002', 'order.updated', 'order:A-1002'], 'the event');
        $got = $pushes();
        same(count($got), 1, 'one push');
        ok($got[0]['ok'] === true, "the receiver's own check takes the signature");
        same([$got[0]['site'], $got[0]['delivery']], [$SITE, "$SITE-{$event['seq']}-{$event['seq']}"], 'site and delivery id');
        ok(str_starts_with((string) $got[0]['agent'], 'site-door-php/'), 'user agent');
        ok(!str_contains($got[0]['raw'], 'never'), 'nothing private left the server');
        same(json_decode($got[0]['raw'], true)['events'][0]['data']['buyer'], ['email' => 'ana@example.com'], 'nested private keys dropped');
        same($door->flush(), ['waiting' => 0], 'nothing waits');
        same(fileperms($outbox) & 0777, 0600, 'the outbox is private');
        [$status, , $body] = $door->changes('0', null, "Bearer $KEY");
        same([$status, array_column(json_decode($body, true)['events'], 'id'), json_decode($body, true)['next']], [200, ['A-1002'], $event['seq']], 'the feed serves it');
        same($door->changes('0', null, 'Bearer wrong-key-wrong-key-wrong')[0], 401, 'a wrong key');
        same($door->changes('0', null, null)[0], 401, 'no key');

        $wrong = new SiteDoor(['site' => $SITE, 'secret' => 'another-secret-not-real-0123456789', 'url' => $url, 'outbox' => "$dir/second.jsonl"]);
        $wrong->send('order', ['id' => 'A-1'], ['push' => false]);
        $st = $wrong->flush();
        same($st['waiting'], 1, 'a wrong secret: the change waits');
        ok(str_starts_with($st['problem'], 'The receiver refused the signature') && !str_contains($st['problem'], 'another-secret'), 'a plain reason with no secret in it');
        file_put_contents("$log.answer", '503');
        $right = new SiteDoor(['site' => $SITE, 'secret' => $SECRET, 'url' => $url, 'outbox' => "$dir/second.jsonl"]);
        $right->send('order', ['id' => 'A-2']);
        same($right->flush(), ['waiting' => 2, 'problem' => 'The receiver answered 503. The changes wait in the outbox.'], 'the receiver is failing');
        unlink("$log.answer");
        same($right->flush(), ['waiting' => 0], 'it is back');
        $all = $pushes();
        same(array_column(json_decode($all[count($all) - 1]['raw'], true)['events'], 'id'), ['A-1', 'A-2'], 'both went, in order');
        $down = new SiteDoor(['site' => $SITE, 'secret' => $SECRET, 'url' => 'http://127.0.0.1:9/hooks', 'outbox' => "$dir/third.jsonl", 'timeout' => 2]);
        $down->send('order', ['id' => 'A-3']);
        same($down->flush(), ['waiting' => 1, 'problem' => 'The receiver did not answer. The changes wait in the outbox.'], 'nothing answers');
    } finally { proc_terminate($proc); proc_close($proc); }
});

test('deletes, erasures, kinds and ids; a cut line is skipped; numbers keep growing', function () use ($KEY, $NOW, $dir) {
    $outbox = "$dir/fourth.jsonl";
    $door = new SiteDoor(['url' => false, 'outbox' => $outbox, 'now' => fn () => $NOW]);
    $gone = $door->send('order', ['id' => 7, 'deleted' => true, 'status' => 'paid']);
    same([$gone['op'], $gone['type'], $gone['id'], $gone['data'], $gone['at'], $gone['seq']], ['delete', 'order.deleted', '7', ['id' => '7'], '2026-01-01T00:00:00.000Z', $NOW * 1000000], 'a delete');
    $erased = $door->send('customer', ['id' => 'u-9', 'erased' => true, 'email' => 'ana@example.com', 'name' => 'Ana']);
    same([$erased['op'], $erased['data'], $erased['seq']], ['erase', ['id' => 'u-9', 'email' => 'ana@example.com'], $gone['seq'] + 1], 'an erasure');
    foreach ([['Order', ['id' => 1]], ['order', ['id' => 'has space']], ['order', []], ['order', ['id' => "x\ny"]], ['order', ['id' => ['a']]]] as [$kind, $record])
        throws(fn () => $door->send($kind, $record), '/send/', "send($kind) with a bad kind or id");
    same($door->flush(), ['waiting' => 2], 'with no address the changes wait for the feed');
    file_put_contents($outbox, '{"v":1,"seq":', FILE_APPEND);
    $again = new SiteDoor(['url' => false, 'outbox' => $outbox, 'key' => $KEY, 'now' => fn () => $NOW - 100]);
    same($again->send('order', ['id' => 'A-9'])['seq'], $erased['seq'] + 1, 'a clock that went back does not reuse a number');
    same(array_column(json_decode($again->changes((string) $gone['seq'], '1', "Bearer $KEY")[2], true)['events'], 'id'), ['u-9'], 'since and limit');
    same($again->flush(), ['waiting' => 3], 'the first event after a cut line is kept');
    same([$again->changes('-1', null, "Bearer $KEY")[0], $again->changes('abc', null, "Bearer $KEY")[0]], [400, 400], 'a bad since');
    same(json_decode($again->changes('2000000000000000', null, "Bearer $KEY")[2], true), ['next' => 2000000000000000, 'events' => []], 'nothing new');
});

test('the outbox file is trimmed as it grows and loses nothing that is not pushed', function () use ($KEY, $NOW, $dir) {
    $outbox = "$dir/trim.jsonl";
    $door = new SiteDoor(['url' => false, 'outbox' => $outbox, 'key' => $KEY, 'keep' => 3]);
    $ids = fn (): array => array_map(fn (string $l) => json_decode($l, true)['id'], file($outbox, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
    $sent = [];
    for ($i = 0; $i < 6; $i++) $sent[] = $door->send('order', ['id' => "A-$i", 'meta' => new stdClass()]);
    same(count($ids()), 6, 'up to twice keep, nothing is rewritten');
    $sent[] = $door->send('order', ['id' => 'A-6']);
    same(count($ids()), 7, 'nothing pushed yet: everything is kept past keep');
    file_put_contents("$outbox.pushed", (string) $sent[4]['seq']);
    $sent[] = $door->send('order', ['id' => 'A-7']);
    same($ids(), ['A-5', 'A-6', 'A-7'], 'the newest keep, and all that is not pushed');
    clearstatcache();
    same(fileperms($outbox) & 0777, 0600, 'the rewritten outbox is private');
    ok(!file_exists("$outbox.tmp"), 'no temporary file is left');
    ok(str_contains((string) file_get_contents($outbox), '"meta":{}'), 'lines are copied as they were written');
    same($door->flush(), ['waiting' => 3], 'the unpushed still wait');
    for ($i = 8; $i < 12; $i++) $sent[] = $door->send('order', ['id' => "A-$i"]);
    same($ids(), ['A-5', 'A-6', 'A-7', 'A-8', 'A-9', 'A-10', 'A-11'], 'past twice keep, the unpushed are all kept');
    file_put_contents("$outbox.pushed", '100000000000000000');
    $sent[] = $door->send('order', ['id' => 'A-12']);
    same($ids(), ['A-10', 'A-11', 'A-12'], 'all pushed: the file shrank to keep');
    $sent[] = $door->send('order', ['id' => 'A-13']);
    $sent[] = $door->send('order', ['id' => 'A-14']);
    $grows = true;
    for ($i = 1; $i < count($sent); $i++) $grows = $grows && $sent[$i]['seq'] > $sent[$i - 1]['seq'];
    ok($grows, 'numbers only grow across rewrites');
    $again = new SiteDoor(['url' => false, 'outbox' => $outbox, 'key' => $KEY, 'keep' => 3, 'now' => fn () => $NOW]);
    $last = $again->send('order', ['id' => 'A-15']);
    same($last['seq'], $sent[count($sent) - 1]['seq'] + 1, 'and after a restart with the clock behind');
    same(array_column(json_decode($again->changes((string) $sent[count($sent) - 2]['seq'], null, "Bearer $KEY")[2], true)['events'], 'id'), ['A-14', 'A-15'], 'the feed reads the rewritten file');
    foreach ([0, -1, 1.5, true, '3'] as $bad) throws(fn () => new SiteDoor(['url' => false, 'outbox' => $outbox, 'keep' => $bad]), '/keep/', 'a bad keep');
});

test('options say what is missing in plain words; the environment is read', function () use ($SITE, $SECRET, $KEY, $dir) {
    foreach ([['site' => 'not a site'], ['secret' => 'short'], ['key' => 'short'], ['url' => 'http://receiver.example/hooks']] as $bad)
        throws(fn () => new SiteDoor($bad), '/SITE_DOOR_/', 'a bad option: ' . key($bad));
    $bare = new SiteDoor(['url' => false]);
    throws(fn () => $bare->identify(1), '/SITE_DOOR_SITE is not set/', 'no site');
    throws(fn () => $bare->door('{}', null, []), '/SITE_DOOR_KEY is not set/', 'no key');
    $door = new SiteDoor(['site' => $SITE, 'secret' => $SECRET, 'url' => false]);
    throws(fn () => $door->identify(1, null, null, 601), '/at most ten minutes/', 'too long');
    throws(fn () => $door->identify(''), "/needs the signed-in user's id/", 'no id');
    putenv("SITE_DOOR_SITE=$SITE"); putenv("SITE_DOOR_SECRET=$SECRET"); putenv("SITE_DOOR_KEY=$KEY"); putenv("SITE_DOOR_OUTBOX=$dir/env.jsonl"); putenv('SITE_DOOR_URL');
    $env = new SiteDoor();
    same(count(explode('.', $env->identify(1))), 3, 'a token from the environment');
    same($env->flush(), ['waiting' => 0], 'no address: nothing is pushed');
    foreach (['SITE_DOOR_SITE', 'SITE_DOOR_SECRET', 'SITE_DOOR_KEY', 'SITE_DOOR_OUTBOX'] as $n) putenv($n);
});

test('verifiers refuse what they should', function () use ($SITE, $SECRET, $KEY, $NOW, $TOOLS) {
    $body = '{"events":[]}'; $good = SiteDoor::signBody($SECRET, $NOW, $body);
    ok(SiteDoor::verifyBody($SECRET, $NOW, $body, $good, $NOW + 300.0), '300 s old is taken');
    ok(!SiteDoor::verifyBody($SECRET, $NOW, $body, $good, $NOW + 301.0), '301 s old is refused');
    ok(!SiteDoor::verifyBody($SECRET, $NOW, $body, $good, $NOW - 301.0), '301 s ahead is refused');
    ok(SiteDoor::verifyBody($SECRET, $NOW, $body, $good, $NOW + 301.0, 600), 'a wider window');
    foreach ([[(string) ($NOW + 1), $good], [null, $good], [(string) $NOW, null], ['1e9', $good], [(string) $NOW, substr($good, 3)], [(string) $NOW, strtoupper($good)], [true, $good], ["$NOW\n", $good], [(string) $NOW, 'v1=' . str_repeat('0', 64)]] as [$ts, $sig])
        ok(!SiteDoor::verifyBody($SECRET, $ts, $body, $sig, (float) $NOW), 'refused: ' . json_encode([$ts, is_string($sig) ? substr($sig, 0, 8) : $sig]));
    ok(!SiteDoor::verifyBody('another-secret-not-real-0123456789', $NOW, $body, $good, (float) $NOW), 'another secret');
    $door = new SiteDoor(['site' => $SITE, 'secret' => $SECRET, 'key' => $KEY, 'url' => false, 'now' => fn () => $NOW]);
    $token = $door->identify(7, 'Seven@Example.com', 'Seven');
    $who = ['id' => '7', 'email' => 'seven@example.com', 'name' => 'Seven'];
    same(SiteDoor::verifyIdentity($SECRET, $token, $SITE, $NOW + 599.0), $who, 'taken until it expires');
    same(SiteDoor::verifyIdentity($SECRET, $token, $SITE, $NOW + 600.0), null, 'expired');
    same(SiteDoor::verifyIdentity($SECRET, $token, $SITE, $NOW - 61.0), null, 'made in the future');
    same(SiteDoor::verifyIdentity($SECRET, $token, 'another-shop', (float) $NOW), null, 'another site');
    same(SiteDoor::verifyIdentity('another-secret-not-real-0123456789', $token, $SITE, (float) $NOW), null, 'another secret');
    [$head, $claims] = explode('.', $token);
    $none = rtrim(strtr(base64_encode('{"alg":"none","typ":"JWT"}'), '+/', '-_'), '=');
    foreach (["$none.$claims.", "$head.$claims", '', null, 5, 'a.b.c'] as $bad) same(SiteDoor::verifyIdentity($SECRET, $bad, $SITE, (float) $NOW), null, 'a bad token: ' . json_encode($bad));
    throws(fn () => SiteDoor::signUser($SECRET, $SITE, "u-7\nadmin", 'whoami'), '/control characters/', 'a line break cannot be signed');
    $meta = SiteDoor::signUser($SECRET, $SITE, 'u-7', 'whoami', null, 'Ana', $NOW);
    $call = fn (array $m) => json_decode($door->door(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => ['name' => 'whoami', '_meta' => $m]], "Bearer $KEY", $TOOLS)[2], true);
    same($call($meta)['result']['structuredContent'], ['user' => ['id' => 'u-7', 'name' => 'Ana']], 'a signed user is taken');
    ok(str_contains($call(['site-door/user' => ['name' => 'Eve'] + $meta['site-door/user']])['error']['message'], "not signed with this site's secret"), 'the name is signed too');
    foreach ([['id' => 7], ['at' => true], ['at' => 1.5], ['v' => true], ['v' => '1'], ['name' => "a\nb"], ['email' => 5], ['id' => str_repeat('x', 201)]] as $change)
        same($call(['site-door/user' => $change + $meta['site-door/user']])['error']['message'], 'The signed-in user on this call is not signed.', 'refused: ' . json_encode(array_keys($change)));
    $noSecret = (new SiteDoor(['key' => $KEY, 'url' => false]))->door(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => ['name' => 'whoami', '_meta' => $meta]], "Bearer $KEY", $TOOLS);
    same(json_decode($noSecret[2], true)['error']['code'], -32001, 'a door with no secret refuses any signed user');
    $emptied = $door->door(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => ['name' => 'p']], "Bearer $KEY", ['p' => ['run' => fn () => ['password' => 'x']]]);
    ok(str_contains($emptied[2], '"text":"{}"') && str_contains($emptied[2], '"structuredContent":{}'), 'an object emptied by redaction is still an object');
});

// Clean up, then say how it went.
$rm = function (string $p) use (&$rm) { foreach (glob("$p/{,.}*", GLOB_BRACE) ?: [] as $f) { if (in_array(basename($f), ['.', '..'], true)) continue; is_dir($f) ? $rm($f) : unlink($f); } @rmdir($p); };
$rm($dir);
echo "\n$passed checks passed, " . count($failed) . " failed\n";
foreach ($failed as $f) echo "  FAILED $f\n";
exit($failed ? 1 : 0);
