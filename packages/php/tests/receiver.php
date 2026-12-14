<?php
// A receiver for the push test, served by PHP's own web server: checks each push the way SPEC.md says and notes it in a file.
declare(strict_types=1);
require __DIR__ . '/../src/SiteDoor.php';

use SiteDoor\SiteDoor;

$raw = (string) file_get_contents('php://input');
$ok = SiteDoor::verifyBody((string) getenv('RECEIVER_SECRET'), $_SERVER['HTTP_X_SITE_DOOR_TIMESTAMP'] ?? null, $raw, $_SERVER['HTTP_X_SITE_DOOR_SIGNATURE'] ?? null);
$forced = is_file(getenv('RECEIVER_LOG') . '.answer') ? (int) file_get_contents(getenv('RECEIVER_LOG') . '.answer') : 0;
file_put_contents((string) getenv('RECEIVER_LOG'), json_encode(['ok' => $ok, 'site' => $_SERVER['HTTP_X_SITE_DOOR_SITE'] ?? null, 'delivery' => $_SERVER['HTTP_X_SITE_DOOR_DELIVERY'] ?? null,
    'agent' => $_SERVER['HTTP_USER_AGENT'] ?? null, 'raw' => $raw]) . "\n", FILE_APPEND);
http_response_code($forced ?: ($ok ? 200 : 401));
header('Content-Type: application/json');
echo '{}';
