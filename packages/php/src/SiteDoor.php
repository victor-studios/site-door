<?php
/**
 * site-door for PHP (Laravel, Symfony and any PHP server): let AI agents use your existing backend through one small, signed door.
 * The wire format is in SPEC.md; vectors.json holds the test vectors every port must pass.
 *
 *   $door = new SiteDoor\SiteDoor();                  // reads SITE_DOOR_SITE, SITE_DOOR_SECRET, SITE_DOOR_KEY, SITE_DOOR_URL, SITE_DOOR_OUTBOX
 *   $door->identify($user->id, $user->email, $user->name)   // a short signed token that says who is signed in (HS256, ten minutes)
 *   $door->send('order', $order)                      // a change: kept in the outbox, pushed signed until the receiver has it
 *   GET  /site-door/changes  => $door->changes($since, $limit, $authorization)
 *   POST /site-door/door     => $door->door($body, $authorization, $tools)
 *
 * Each handler returns [status, headers, body] for any framework to send. No dependencies: PHP 8.1 or newer with the json, hash and
 * mbstring extensions. Nothing here logs a secret, a signature or a person's data.
 */
declare(strict_types=1);

namespace SiteDoor;

/** One plain sentence for the developer of the website. */
final class SiteDoorError extends \RuntimeException {}
/** Thrown by a door tool to refuse in plain words ("No order of yours by that number."); the words go back to the agent. */
final class Refusal extends \RuntimeException {}

final class SiteDoor
{
    public const VERSION = '0.1.0';
    /** Keys never sent wherever they appear: passwords, cards, bank accounts, tokens, sessions, government ids, IP addresses. */
    public const NEVER = '/pass(word|wd|code)?$|^pwd$|card|cvv|cvc|security.?code|iban|bic|swift|account.?(number|no)|routing|sort.?code|bank|token|secret|cookie|session|ssn|social.?security|passport|national.?id|tax.?(id|number)|government|driver.?licen|^ip$|ip.?addr|^pin$|salt|hash$/iD';
    public const USER_META = 'site-door/user';
    public const PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
    private const DEFAULT_PROTOCOL = '2025-06-18';
    private const IDENTIFY_MAX = 600;
    private const USER_MAX_AGE = 300;
    private const JSON = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS;

    private ?string $site;
    private ?string $secret;
    private ?string $key;
    private ?string $url;
    private string $outbox;
    private int $timeout;
    private int $keep;
    /** @var callable(): float */
    private $now;

    /**
     * @param array{site?: string, secret?: string, key?: string, url?: string|false, outbox?: string, timeout?: int, now?: callable, keep?: int} $o
     *   url: the receiver's full https address for pushes (env SITE_DOOR_URL); unset or false pushes nothing.
     *   outbox: the path of the outbox file (env SITE_DOOR_OUTBOX; a file in the temp folder unless given: set it).
     *   keep: once the outbox file holds more than twice this many events, it is rewritten to the newest `keep` (and all not yet pushed).
     */
    public function __construct(array $o = [])
    {
        $env = static function (string $n): ?string { $v = getenv($n); return $v !== false && trim($v) !== '' ? trim($v) : null; };
        $this->site = $o['site'] ?? $env('SITE_DOOR_SITE');
        $this->secret = $o['secret'] ?? $env('SITE_DOOR_SECRET');
        $this->key = $o['key'] ?? $env('SITE_DOOR_KEY');
        $url = array_key_exists('url', $o) ? $o['url'] : $env('SITE_DOOR_URL');
        $this->url = $url === false || $url === null || $url === '' ? null : rtrim((string) $url, '/');
        $this->outbox = $o['outbox'] ?? $env('SITE_DOOR_OUTBOX') ?? (sys_get_temp_dir() . '/site-door-outbox.jsonl');
        $this->timeout = (int) ($o['timeout'] ?? 15);
        $this->now = $o['now'] ?? static fn (): float => microtime(true);
        $keep = $o['keep'] ?? 10000;
        if (!is_int($keep) || $keep < 1) throw new SiteDoorError('keep is how many events the outbox file keeps: a whole number from 1.');
        $this->keep = $keep;
        if ($this->site !== null && !preg_match('/^[A-Za-z0-9_-]{1,64}$/D', $this->site)) throw new SiteDoorError('SITE_DOOR_SITE may have only letters, digits, "_" and "-" (up to 64).');
        if ($this->secret !== null && strlen($this->secret) < 16) throw new SiteDoorError('SITE_DOOR_SECRET is too short: make it at least 16 random characters.');
        if ($this->key !== null && strlen($this->key) < 16) throw new SiteDoorError('SITE_DOOR_KEY is too short: make it at least 16 random characters.');
        if ($this->url !== null && !preg_match('#^https://|^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/|$)#', $this->url)) throw new SiteDoorError('SITE_DOOR_URL must be an https address (http only for a receiver on this machine).');
    }

    // ── Signing: the functions every port has (SPEC.md sections 3 to 5, vectors.json) ──

    /** The signature on a push: "v1=" and the hex HMAC-SHA256 of "<timestamp>.<body>" with the site secret. */
    public static function signBody(string $secret, int $timestamp, string $body): string
    {
        return 'v1=' . hash_hmac('sha256', $timestamp . '.' . $body, $secret);
    }

    /** Checks a push: the signature over the exact bytes received, and a timestamp within $tolerance seconds of now. */
    public static function verifyBody(string $secret, mixed $timestamp, string $body, mixed $signature, ?float $now = null, int $tolerance = 300): bool
    {
        if (!(is_int($timestamp) || is_string($timestamp)) || !preg_match('/^[0-9]{1,12}$/D', (string) $timestamp)) return false;
        if (!is_string($signature) || !preg_match('/^v1=[0-9a-f]{64}$/D', $signature)) return false;
        $t = (int) $timestamp;
        if (abs(($now ?? microtime(true)) - $t) > $tolerance) return false;
        return hash_equals(self::signBody($secret, $t, $body), $signature);
    }

    /** The text that is signed for a user on a door call: seven lines, "v1" first (SPEC.md section 4). */
    public static function userCanonical(string $site, string|int $id, ?string $email, ?string $name, string $tool, int $at): string
    {
        $parts = ['v1', $site, (string) $id, $email ?? '', $name ?? '', $tool, (string) $at];
        foreach ($parts as $p) if (preg_match('/[\x00-\x1f]/', $p)) throw new SiteDoorError("A signed user's fields may not hold line breaks or other control characters.");
        return implode("\n", $parts);
    }

    public static function userSignature(string $secret, string $site, string|int $id, ?string $email, ?string $name, string $tool, int $at): string
    {
        return hash_hmac('sha256', self::userCanonical($site, $id, $email, $name, $tool, $at), $secret);
    }

    /** For the caller's side (the agent platform): the `_meta` to put on a tools/call made for a signed-in user. */
    public static function signUser(string $secret, string $site, string|int $id, string $tool, ?string $email = null, ?string $name = null, ?int $at = null): array
    {
        $at ??= time();
        $user = ['v' => 1, 'site' => $site, 'id' => (string) $id];
        if ($email !== null && $email !== '') $user['email'] = $email;
        if ($name !== null && $name !== '') $user['name'] = $name;
        return [self::USER_META => $user + ['tool' => $tool, 'at' => $at, 'signature' => self::userSignature($secret, $site, $id, $email, $name, $tool, $at)]];
    }

    /** For the receiver's side: checks a token made by identify() and says who it is for (['id', 'email'?, 'name'?]), or null. */
    public static function verifyIdentity(string $secret, mixed $token, string $site, ?float $now = null): ?array
    {
        if (!is_string($token) || strlen($token) > 4096) return null;
        $parts = explode('.', $token);
        if (count($parts) !== 3) return null;
        [$head, $body, $sig] = $parts;
        if (!hash_equals(self::b64(hash_hmac('sha256', "$head.$body", $secret, true)), $sig)) return null;
        $header = json_decode((string) self::unb64($head), true);
        $claims = json_decode((string) self::unb64($body), true);
        if (!is_array($header) || ($header['alg'] ?? null) !== 'HS256' || !is_array($claims)) return null;
        $now ??= microtime(true);
        $sub = $claims['sub'] ?? null; $iat = $claims['iat'] ?? null; $exp = $claims['exp'] ?? null;
        if (($claims['site'] ?? null) !== $site || !is_string($sub) || $sub === '' || mb_strlen($sub) > 200) return null;
        if (!is_int($iat) || !is_int($exp)) return null;
        if ($exp <= $now || $iat > $now + 60 || $exp - $iat > self::IDENTIFY_MAX || $exp <= $iat) return null;
        $who = ['id' => $sub];
        if (is_string($claims['email'] ?? null) && $claims['email'] !== '') $who['email'] = $claims['email'];
        if (is_string($claims['name'] ?? null) && $claims['name'] !== '') $who['name'] = $claims['name'];
        return $who;
    }

    /**
     * What leaves the server: every key matching NEVER dropped at any depth, text cut to 4,000 characters, lists and objects to
     * 500 entries, and anything nested deeper than six levels dropped (SPEC.md section 7). A PHP list stays a list; an array with
     * keys, or an object, is a JSON object. An empty PHP array is a list: return new \stdClass for an empty object.
     */
    public static function redact(mixed $value): mixed
    {
        $out = self::clean($value, 0);
        return $out === self::drop() ? null : $out;
    }

    private static function drop(): \stdClass { static $drop; return $drop ??= new \stdClass(); }
    private static function clean(mixed $value, int $depth): mixed
    {
        if ($value instanceof \DateTimeInterface) return $value->format('Y-m-d\TH:i:s.vP');
        if ($value instanceof \JsonSerializable) return self::clean($value->jsonSerialize(), $depth);
        $isObject = is_object($value);
        if ($isObject) $value = get_object_vars($value);
        if (is_array($value)) {
            if ($depth > 6) return self::drop();
            $list = !$isObject && array_is_list($value);
            $out = [];
            foreach (array_slice($value, 0, 500, true) as $k => $v) {
                if (!$list && preg_match(self::NEVER, (string) $k)) continue;
                $c = self::clean($v, $depth + 1);
                if ($c === self::drop()) continue;
                if ($list) $out[] = $c; else $out[(string) $k] = $c;
            }
            return !$list && !$out ? new \stdClass() : $out;
        }
        if (is_string($value)) return mb_substr($value, 0, 4000);
        if (is_float($value)) return is_finite($value) ? $value : self::drop();
        return is_int($value) || is_bool($value) || $value === null ? $value : self::drop();
    }

    private static function b64(string $v): string { return rtrim(strtr(base64_encode($v), '+/', '-_'), '='); }
    private static function unb64(string $v): string|false { return base64_decode(strtr($v, '-_', '+/'), true); }
    private static function encode(mixed $v): string { return json_encode($v, self::JSON | JSON_THROW_ON_ERROR); }
    private static function json(int $status, mixed $body, array $headers = []): array
    {
        return [$status, ['Content-Type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store'] + $headers, $body === null ? '' : self::encode($body)];
    }
    private function time(): float { return (float) ($this->now)(); }
    private function need(string $what, string $why): void
    {
        if ($what === 'site' && !$this->site) throw new SiteDoorError("SITE_DOOR_SITE is not set: $why needs this site's id.");
        if ($what === 'secret' && !$this->secret) throw new SiteDoorError("SITE_DOOR_SECRET is not set: $why needs the shared signing secret.");
        if ($what === 'key' && !$this->key) throw new SiteDoorError("SITE_DOOR_KEY is not set: $why needs the key callers send (any long random text; give the caller the same).");
    }
    private function keyOk(?string $authorization): bool
    {
        // The scheme is required: a bare key without "Bearer " is refused (SPEC.md section 2).
        $got = preg_match('/^Bearer\s+(\S.*)$/is', (string) $authorization, $m) === 1 ? trim($m[1]) : '';
        return $this->key !== null && $got !== '' && hash_equals($this->key, $got);
    }
    private static function wrongKey(): array
    {
        return self::json(401, ['error' => 'Wrong key. Call this with the key the website was given (SITE_DOOR_KEY) as a Bearer token.'], ['WWW-Authenticate' => 'Bearer realm="site-door"']);
    }

    /** A short signed token that says who is signed in: a JWT, HS256 with the site secret, ten minutes at most. */
    public function identify(string|int|null $id, ?string $email = null, ?string $name = null, int $seconds = self::IDENTIFY_MAX): string
    {
        $this->need('site', 'identify'); $this->need('secret', 'identify');
        $id = trim((string) $id);
        if ($id === '' || mb_strlen($id) > 200) throw new SiteDoorError("identify needs the signed-in user's id.");
        if ($seconds < 1 || $seconds > self::IDENTIFY_MAX) throw new SiteDoorError('identify makes tokens that last at most ten minutes (600 seconds); make a new one for each page.');
        $iat = (int) floor($this->time());
        $claims = ['site' => $this->site, 'sub' => $id, 'iat' => $iat, 'exp' => $iat + $seconds];
        if ($name !== null && $name !== '') $claims['name'] = mb_substr($name, 0, 80);
        if ($email !== null && $email !== '') $claims['email'] = mb_strtolower(trim($email));
        $head = self::b64('{"alg":"HS256","typ":"JWT"}');
        $body = self::b64(self::encode($claims));
        return "$head.$body." . self::b64(hash_hmac('sha256', "$head.$body", (string) $this->secret, true));
    }

    // ── The outbox: one JSON line an event, and <file>.pushed for how far the receiver has it ──
    private function events(): array { return array_column($this->lines(), 0); }
    /** Each event in the outbox file with the line it was read from. */
    private function lines(): array
    {
        if (!is_file($this->outbox)) return [];
        $out = [];
        foreach (file($this->outbox, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $e = json_decode($line, true);
            if (is_array($e) && is_int($e['seq'] ?? null)) $out[] = [$e, $line];   // a line cut short by a crash is skipped
        }
        return $out;
    }
    /**
     * The outbox file, open and locked. A rewrite by another process replaces the file while this one waits for the lock, so the
     * lock is only kept once it is on the file that is at the path now.
     * @return resource
     */
    private function lock()
    {
        for (;;) {
            $fresh = !file_exists($this->outbox);
            $fh = fopen($this->outbox, 'c+');
            if ($fh === false) throw new SiteDoorError('The outbox file cannot be opened: check SITE_DOOR_OUTBOX.');
            if ($fresh) @chmod($this->outbox, 0600);
            flock($fh, LOCK_EX);
            clearstatcache(true, $this->outbox);
            $here = @stat($this->outbox);
            $mine = fstat($fh);
            if ($here !== false && $mine !== false && $here['dev'] === $mine['dev'] && $here['ino'] === $mine['ino']) return $fh;
            fclose($fh);
        }
    }
    /** Rewrites the outbox file (under its lock) to the newest `keep` events and every event not yet pushed. Lines are copied as they are. */
    private function rewrite(): void
    {
        $lines = $this->lines();
        $pushed = $this->pushedTo();
        $waiting = count($lines);
        foreach ($lines as $i => [$e]) if ($e['seq'] > $pushed) { $waiting = $i; break; }
        $kept = array_slice($lines, max(0, min(count($lines) - $this->keep, $waiting)));
        $tmp = "{$this->outbox}.tmp";
        $t = fopen($tmp, 'w');
        if ($t === false) throw new SiteDoorError('The outbox file cannot be rewritten: check that its folder can be written to.');
        @chmod($tmp, 0600);
        fwrite($t, implode('', array_map(static fn (array $l): string => $l[1] . "\n", $kept)));
        fclose($t);
        rename($tmp, $this->outbox);
    }
    private function pushedTo(): int { return is_file("{$this->outbox}.pushed") ? (int) trim((string) file_get_contents("{$this->outbox}.pushed")) : 0; }
    private function waiting(int $from): array { return array_values(array_filter($this->events(), static fn (array $e): bool => $e['seq'] > $from)); }

    /**
     * A change: kept in the outbox, then pushed signed. A push that fails waits there and goes with the next one. The push happens
     * inside this call; pass ['push' => false] and call flush() from a queue worker or a scheduled command to keep it out of the request.
     * @param array{type?: string, subject?: string, push?: bool} $opts
     */
    public function send(string $kind, array $record, array $opts = []): array
    {
        if ($this->url !== null) { $this->need('site', 'send'); $this->need('secret', 'send'); }
        if (!preg_match('/^[a-z][a-z0-9_]{0,39}$/D', $kind)) throw new SiteDoorError('send takes a kind in small letters, digits and "_" (up to 40), such as "order".');
        $id = isset($record['id']) && is_scalar($record['id']) ? trim((string) $record['id']) : '';
        if (!preg_match('#^[A-Za-z0-9_.:@\#/+-]{1,200}$#D', $id)) throw new SiteDoorError("send('$kind', \$record) needs the record's id: up to 200 letters, digits and _.:@#/+-.");
        $now = $this->time();
        $at = gmdate('Y-m-d\TH:i:s', (int) floor($now)) . sprintf('.%03dZ', (int) floor(($now - floor($now)) * 1000));
        $op = ($record['erased'] ?? false) === true ? 'erase' : (($record['deleted'] ?? false) === true ? 'delete' : 'upsert');
        unset($record['deleted'], $record['erased']);
        $data = $op === 'upsert'
            ? self::redact(['id' => $id, 'updatedAt' => $record['updatedAt'] ?? $at] + $record)
            : self::redact(array_filter(['id' => $id, 'email' => $record['email'] ?? null, 'updatedAt' => $record['updatedAt'] ?? null]));
        if (!is_dir(dirname($this->outbox))) @mkdir(dirname($this->outbox), 0700, true);
        $fh = $this->lock();
        $events = $this->events();
        $last = 0;
        foreach ($events as $e) $last = max($last, $e['seq']);
        $word = ['upsert' => 'updated', 'delete' => 'deleted', 'erase' => 'erased'][$op];
        $event = ['v' => 1, 'seq' => max($last + 1, (int) floor($now * 1e6)), 'at' => $at, 'type' => $opts['type'] ?? "$kind.$word", 'subject' => $opts['subject'] ?? "$kind:$id",
            'kind' => $kind, 'op' => $op, 'id' => $id, 'data' => $data];
        // A line cut short by a crash is ended first, or this event would be written onto it and lost.
        $cut = fseek($fh, -1, SEEK_END) === 0 && fread($fh, 1) !== "\n";
        fseek($fh, 0, SEEK_END);
        fwrite($fh, ($cut ? "\n" : '') . self::encode($event) . "\n");
        fflush($fh);
        if (count($events) + 1 > 2 * $this->keep) $this->rewrite();
        flock($fh, LOCK_UN);
        fclose($fh);
        if ($this->url !== null && ($opts['push'] ?? true)) $this->flush();
        return $event;
    }

    /** Pushes what waits (at most 100 at a time); says how many are still waiting and why, when they are. */
    public function flush(): array
    {
        if ($this->url === null) return ['waiting' => count($this->waiting($this->pushedTo()))];
        $this->need('site', 'flush'); $this->need('secret', 'flush');
        for (;;) {
            $from = $this->pushedTo();
            $batch = array_slice($this->waiting($from), 0, 100);
            if (!$batch) return ['waiting' => 0];
            $body = self::encode(['events' => $batch]);
            $t = (int) floor($this->time());
            $lastSeq = $batch[count($batch) - 1]['seq'];
            $status = $this->post($this->url, $body, [
                'Content-Type: application/json', 'User-Agent: site-door-php/' . self::VERSION, "X-Site-Door-Site: {$this->site}", "X-Site-Door-Timestamp: $t",
                'X-Site-Door-Signature: ' . self::signBody((string) $this->secret, $t, $body), "X-Site-Door-Delivery: {$this->site}-{$batch[0]['seq']}-$lastSeq"]);
            if ($status < 200 || $status >= 300) {
                $problem = $status === 0 ? 'The receiver did not answer. The changes wait in the outbox.'
                    : ($status === 401 ? "The receiver refused the signature: check SITE_DOOR_SECRET and this server's clock. The changes wait in the outbox." : "The receiver answered $status. The changes wait in the outbox.");
                return ['waiting' => count($this->waiting($from)), 'problem' => $problem];
            }
            file_put_contents("{$this->outbox}.pushed.tmp", (string) $lastSeq);
            rename("{$this->outbox}.pushed.tmp", "{$this->outbox}.pushed");
        }
    }
    private function post(string $url, string $body, array $headers): int
    {
        $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => implode("\r\n", $headers), 'content' => $body, 'timeout' => $this->timeout, 'ignore_errors' => true, 'follow_location' => 0]]);
        $got = @file_get_contents($url, false, $ctx);
        $head = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []);
        if ($got === false && !$head) return 0;
        return preg_match('#^HTTP/\S+\s+(\d+)#', $head[0] ?? '', $m) ? (int) $m[1] : 0;
    }

    /** GET /site-door/changes?since=&limit= with "Authorization: Bearer <SITE_DOOR_KEY>": { next, events }, oldest first. */
    public function changes(mixed $since, mixed $limit, ?string $authorization): array
    {
        $this->need('key', 'changes');
        if (!$this->keyOk($authorization)) return self::wrongKey();
        $since = $since === null || $since === '' ? 0 : $since;
        if (!is_numeric($since) || $since < 0 || !is_finite((float) $since)) return self::json(400, ['error' => 'since must be a number from 0 (the next value of the last answer).']);
        $limit = is_numeric($limit) && (int) $limit >= 1 ? min(1000, (int) $limit) : 500;
        $events = array_slice(array_values(array_filter($this->events(), static fn (array $e): bool => $e['seq'] > (float) $since)), 0, $limit);
        return self::json(200, ['next' => $events ? $events[count($events) - 1]['seq'] : (int) $since, 'events' => $events]);
    }

    /**
     * POST /site-door/door: your own actions as MCP tools (the Model Context Protocol over HTTP, JSON-RPC 2.0). $tools maps a name to
     * ['description' => ..., 'input' => JSON Schema, 'who' => 'user'|'team'|'both', 'run' => fn (array $args, array $ctx)]; $ctx has 'user'
     * (a signed-in user of the website, signed by the caller) or 'team' true (no user on the call: the business itself).
     */
    public function door(mixed $body, ?string $authorization, array $tools, string $name = 'website', string $version = '1.0'): array
    {
        $this->need('key', 'door');
        if (!$this->keyOk($authorization)) return self::wrongKey();
        $rpc = static fn ($id, $result): array => self::json(200, ['jsonrpc' => '2.0', 'id' => $id, 'result' => $result]);
        $fail = static fn ($id, int $code, string $message): array => self::json(200, ['jsonrpc' => '2.0', 'id' => $id, 'error' => ['code' => $code, 'message' => $message]]);
        $toolError = static fn ($id, string $message): array => $rpc($id, ['isError' => true, 'content' => [['type' => 'text', 'text' => $message]]]);
        $msg = $body;
        if (is_string($body)) {
            $msg = json_decode($body, true);
            if (json_last_error() !== JSON_ERROR_NONE) return $fail(null, -32700, 'The request is not JSON.');
        }
        $isCall = is_array($msg) && !($msg && array_is_list($msg));
        if (!$isCall || ($msg['jsonrpc'] ?? null) !== '2.0' || !is_string($msg['method'] ?? null)) return $fail($isCall ? ($msg['id'] ?? null) : null, -32600, 'The request is not a JSON-RPC 2.0 call.');
        if (!isset($msg['id'])) return [202, [], ''];
        $id = $msg['id'];
        $params = is_array($msg['params'] ?? null) ? $msg['params'] : [];
        switch ($msg['method']) {
            case 'initialize':
                $asked = $params['protocolVersion'] ?? '';
                return $rpc($id, ['protocolVersion' => in_array($asked, self::PROTOCOLS, true) ? $asked : self::DEFAULT_PROTOCOL, 'capabilities' => ['tools' => ['listChanged' => false]], 'serverInfo' => ['name' => $name, 'version' => $version]]);
            case 'ping':
                return $rpc($id, new \stdClass());
            case 'tools/list':
                $list = [];
                foreach ($tools as $n => $t) $list[] = ['name' => (string) $n, 'description' => mb_substr((string) ($t['description'] ?? ''), 0, 1000), 'inputSchema' => $t['input'] ?? ['type' => 'object', 'properties' => new \stdClass()]];
                return $rpc($id, ['tools' => $list]);
            case 'tools/call':
                $tool = $params['name'] ?? '';
                if (!is_string($tool) || $tool === '' || !isset($tools[$tool])) return $fail($id, -32602, 'The door has no tool named ' . (is_string($tool) && $tool !== '' ? mb_substr($tool, 0, 80) : '(none)') . '.');
                $meta = is_array($params['_meta'] ?? null) ? $params['_meta'] : [];
                [$user, $refused] = $this->userOf(array_key_exists(self::USER_META, $meta) ? $meta[self::USER_META] : null, $tool);
                if ($refused !== null) return $fail($id, -32001, $refused);
                $who = $tools[$tool]['who'] ?? 'both';
                if ($who === 'user' && !$user) return $toolError($id, 'This needs a signed-in user of the website.');
                if ($who === 'team' && $user) return $toolError($id, 'Only the business can do that, not a signed-in user.');
                $args = is_array($params['arguments'] ?? null) && !($params['arguments'] && array_is_list($params['arguments'])) ? $params['arguments'] : [];
                try {
                    $result = self::redact(($tools[$tool]['run'])($args, ['user' => $user, 'team' => !$user, 'tool' => $tool]) ?? ['ok' => true]);
                    $isObject = $result instanceof \stdClass || (is_array($result) && $result && !array_is_list($result));
                    return $rpc($id, ['content' => [['type' => 'text', 'text' => self::encode($result)]]] + ($isObject ? ['structuredContent' => $result] : []));
                } catch (Refusal | SiteDoorError $e) {
                    return $toolError($id, mb_substr($e->getMessage(), 0, 500));
                } catch (\Throwable $e) {
                    return $toolError($id, 'The website could not do that just now.');
                }
            default:
                return $fail($id, -32601, 'The door does not know ' . mb_substr($msg['method'], 0, 60) . '.');
        }
    }

    /** Who a call is for: no site-door/user is the business; one must be signed with the site secret, for this site and tool, within five minutes. */
    private function userOf(mixed $u, string $tool): array
    {
        if ($u === null) return [null, null];
        if (!$this->secret || !$this->site) return [null, 'This door cannot check signed users: SITE_DOOR_SITE and SITE_DOOR_SECRET are not set on the website\'s server.'];
        $unsigned = [null, 'The signed-in user on this call is not signed.'];
        if (!is_array($u) || ($u && array_is_list($u))) return $unsigned;
        $id = $u['id'] ?? null; $email = $u['email'] ?? ''; $name = $u['name'] ?? ''; $at = $u['at'] ?? null; $sig = $u['signature'] ?? null;
        if (($u['v'] ?? null) !== 1 || !is_string($sig) || !preg_match('/^[0-9a-f]{64}$/D', $sig) || !is_string($id) || $id === '' || !is_int($at)) return $unsigned;
        if (!is_string($email) || !is_string($name) || mb_strlen($id) > 200 || mb_strlen($email) > 320 || mb_strlen($name) > 256 || preg_match('/[\x00-\x1f]/', $id . $email . $name)) return $unsigned;
        if (($u['site'] ?? null) !== $this->site) return [null, 'The signed-in user on this call is for another site.'];
        if (($u['tool'] ?? null) !== $tool) return [null, 'The signed-in user on this call was signed for another tool.'];
        if (abs($this->time() - $at) > self::USER_MAX_AGE) return [null, 'The signed-in user on this call was signed more than five minutes ago.'];
        if (!hash_equals(self::userSignature($this->secret, $this->site, $id, $email, $name, $tool, $at), $sig)) return [null, "The signed-in user on this call is not signed with this site's secret."];
        $user = ['id' => $id];
        if ($email !== '') $user['email'] = $email;
        if ($name !== '') $user['name'] = $name;
        return [$user, null];
    }
}
