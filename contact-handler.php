<?php
declare(strict_types=1);

session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
    'cookie_secure'   => !empty($_SERVER['HTTPS']),
]);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

/* ================= SETTINGS: EDIT THESE ================= */
$TO          = 'ambalika@ermaconsulting.in';        // where enquiries are delivered
$FROM        = 'no-reply@integrominereclamation.com';    // must be an address on YOUR domain
$SITE_NAME   = 'Integro Mine Reclamation';
$MIN_SECONDS = 4;       // form submitted faster than this = bot
$MAX_SECONDS = 7200;    // token older than this = expired
$RATE_MAX    = 3;       // max submissions per IP ...
$RATE_WINDOW = 900;     // ... within this many seconds (900 = 15 min)
$INQUIRY_TYPES = [
    'Mining Lessee / PSU',
    'Government and Policy Bodies',
    'Research and Academic Institution',
];
/* ======================================================== */

function respond(bool $ok, string $msg, int $code = 200): void {
    http_response_code($code);
    echo json_encode(['success' => $ok, 'message' => $msg]);
    exit;
}

function clean_line(string $v, int $max): string {
    $v = strip_tags($v);
    $v = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $v) ?? '';   // removes CR/LF too (header injection)
    return mb_substr(trim($v), 0, $max);
}

function clean_text(string $v, int $max): string {
    $v = strip_tags($v);
    $v = str_replace(["\r\n", "\r"], "\n", $v);
    $v = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $v) ?? '';
    return mb_substr(trim($v), 0, $max);
}

/* ---------- 1. Token endpoint (called by the page on load) ---------- */
if ($_SERVER['REQUEST_METHOD'] === 'GET' && ($_GET['action'] ?? '') === 'token') {
    $_SESSION['csrf']      = bin2hex(random_bytes(32));
    $_SESSION['form_time'] = time();
    echo json_encode(['token' => $_SESSION['csrf']]);
    exit;
}

/* ---------- 2. Only POST from here ---------- */
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    respond(false, 'Invalid request.', 405);
}

/* ---------- 3. Same-origin check ---------- */
$source = $_SERVER['HTTP_ORIGIN'] ?? ($_SERVER['HTTP_REFERER'] ?? '');
if ($source !== '') {
    $srcHost = (string) parse_url($source, PHP_URL_HOST);
    $myHost  = preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? '');
    if ($srcHost === '' || strcasecmp($srcHost, $myHost) !== 0) {
        respond(false, 'Request not allowed.', 403);
    }
}

/* ---------- 4. Honeypot: real people never fill this ---------- */
if (!empty($_POST['website'])) {
    respond(true, 'Thank you! Your enquiry has been sent.');   // fake success, bot learns nothing
}

/* ---------- 5. CSRF token ---------- */
$token = (string) ($_POST['csrf'] ?? '');
if (empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $token)) {
    respond(false, 'Session expired. Please reload the page and try again.', 403);
}

/* ---------- 6. Time trap ---------- */
$elapsed = time() - (int) ($_SESSION['form_time'] ?? 0);
if ($elapsed < $MIN_SECONDS) {
    respond(false, 'Please wait a moment and submit again.', 429);
}
if ($elapsed > $MAX_SECONDS) {
    respond(false, 'Session expired. Please reload the page and try again.', 400);
}

/* ---------- 7. Rate limit per IP ---------- */
$ip       = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? 'unknown';  // CF header only if you use Cloudflare
$rateFile = sys_get_temp_dir() . '/cf_rate_' . hash('sha256', $ip) . '.json';
$stamps   = [];
if (is_file($rateFile)) {
    $stamps = json_decode((string) file_get_contents($rateFile), true) ?: [];
}
$now    = time();
$stamps = array_values(array_filter($stamps, fn($t) => ($now - (int) $t) < $RATE_WINDOW));
if (count($stamps) >= $RATE_MAX) {
    respond(false, 'Too many submissions. Please try again later.', 429);
}

/* ---------- 8. Read + validate fields ---------- */
$name    = clean_line((string) ($_POST['name']    ?? ''), 100);
$company = clean_line((string) ($_POST['company'] ?? ''), 150);
$country = clean_line((string) ($_POST['country'] ?? ''), 100);
$state   = clean_line((string) ($_POST['state']   ?? ''), 100);
$city    = clean_line((string) ($_POST['city']    ?? ''), 100);
$phone   = clean_line((string) ($_POST['phone']   ?? ''), 25);
$email   = clean_line((string) ($_POST['email']   ?? ''), 150);
$project = clean_line((string) ($_POST['project'] ?? ''), 100);
$message = clean_text((string) ($_POST['message'] ?? ''), 3000);

if (mb_strlen($name) < 2)                          respond(false, 'Please enter your name.', 422);
if ($company === '')                               respond(false, 'Please enter your company name.', 422);
if ($country === '')                               respond(false, 'Please select your country.', 422);
if (!preg_match('/^\+?[0-9\s\-()]{7,20}$/', $phone)) respond(false, 'Please enter a valid phone number.', 422);
if (!filter_var($email, FILTER_VALIDATE_EMAIL))    respond(false, 'Please enter a valid email address.', 422);
if (!in_array($project, $INQUIRY_TYPES, true))     respond(false, 'Please choose a nature of inquiry.', 422);
if (mb_strlen($message) < 10)                      respond(false, 'Please write a message of at least 10 characters.', 422);

/* ---------- 9. Spam content checks ---------- */
if (preg_match_all('~https?://|www\.~i', $message) > 2 ||
    preg_match('~https?://|www\.~i', $name . ' ' . $company)) {
    respond(false, 'Links are not allowed in this form.', 422);
}

/* ---------- 10. Send the email ---------- */
$subject = $SITE_NAME . ' - New enquiry from ' . $name;
$body  = "New website enquiry\n";
$body .= "-------------------------------------\n";
$body .= "Name:      $name\n";
$body .= "Company:   $company\n";
$body .= "Country:   $country\n";
$body .= "State:     " . ($state ?: '-') . "\n";
$body .= "City:      " . ($city  ?: '-') . "\n";
$body .= "Phone:     $phone\n";
$body .= "Email:     $email\n";
$body .= "Inquiry:   $project\n";
$body .= "-------------------------------------\n";
$body .= "Message:\n$message\n\n";
$body .= "Sent from IP: $ip on " . date('d M Y, H:i:s') . "\n";

$headers = [
    'From: ' . $SITE_NAME . ' <' . $FROM . '>',
    'Reply-To: ' . $email,                       // already validated, no line breaks possible
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'X-Mailer: PHP/' . phpversion(),
];

$sent = mail(
    $TO,
    mb_encode_mimeheader($subject, 'UTF-8'),
    $body,
    implode("\r\n", $headers),
    '-f' . $FROM
);

if (!$sent) {
    respond(false, 'Sorry, we could not send your enquiry right now. Please try again later.', 500);
}

/* ---------- 11. Success: use the token once, record rate-limit hit ---------- */
unset($_SESSION['csrf'], $_SESSION['form_time']);
$stamps[] = $now;
@file_put_contents($rateFile, json_encode($stamps), LOCK_EX);

respond(true, 'Thank you! Your enquiry has been sent. Our team will get back to you shortly.');
