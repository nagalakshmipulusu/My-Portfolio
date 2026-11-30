<?php
header('Content-Type: application/json; charset=utf-8');
function reply($code, $msg) { http_response_code($code); echo json_encode(['ok' => $code === 200, 'message' => $msg]); exit; }

if ($_SERVER['REQUEST_METHOD'] !== 'POST') reply(405, 'Method not allowed.');
$field = fn($k) => is_string($_POST[$k] ?? null) ? trim($_POST[$k]) : '';
if ($field('website') !== '') reply(200, 'Thank you. Your message has been sent.'); // honeypot for bots

$name = $field('name'); $email = $field('email'); $subject = $field('subject'); $message = $field('message');
if ($name === '' || $subject === '' || $message === '') reply(422, 'Please fill in all fields.');
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) reply(422, 'Please enter a valid email address.');
if (strlen($name) > 100 || strlen($subject) > 150 || strlen($message) > 5000) reply(422, 'Your text is too long.');
if (preg_match('/[\r\n]/', $name . $email . $subject)) reply(422, 'Invalid characters in the form.');

// One message per minute from each IP address
$stamp = sys_get_temp_dir() . '/pf_' . md5(__DIR__ . ($_SERVER['REMOTE_ADDR'] ?? ''));
if (is_file($stamp) && time() - filemtime($stamp) < 60) reply(429, 'Please wait a minute before sending again.');

$file = __DIR__ . '/config.php';
if (!is_file($file)) reply(500, 'The form is not set up yet. Please email me directly.');
$c = require $file;

function smtp($s, $cmd, $expect) {
    if ($cmd !== null) fwrite($s, $cmd . "\r\n");
    $res = '';
    while (($line = fgets($s, 515)) !== false) { $res .= $line; if (substr($line, 3, 1) === ' ') break; }
    if ((int) substr($res, 0, 3) !== $expect) throw new Exception("SMTP expected $expect, got: " . trim($res));
}
$enc = fn($t) => '=?UTF-8?B?' . base64_encode($t) . '?=';

try {
    $s = @stream_socket_client($c['host'] . ':' . $c['port'], $errno, $errstr, 15);
    if (!$s) throw new Exception("Connection failed: $errstr");
    stream_set_timeout($s, 15);
    smtp($s, null, 220);
    smtp($s, 'EHLO localhost', 250);
    smtp($s, 'AUTH LOGIN', 334);
    smtp($s, base64_encode($c['username']), 334);
    smtp($s, base64_encode($c['password']), 235);
    smtp($s, "MAIL FROM:<{$c['username']}>", 250);
    smtp($s, "RCPT TO:<{$c['to']}>", 250);
    smtp($s, 'DATA', 354);
    $headers = [
        'Date: ' . date('r'),
        'From: ' . $enc('Portfolio Website') . " <{$c['username']}>",
        "To: <{$c['to']}>",
        "Reply-To: <$email>",
        'Subject: ' . $enc("Portfolio: $subject"),
        'Message-ID: <' . bin2hex(random_bytes(16)) . '@' . substr(strrchr($c['username'], '@'), 1) . '>',
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        'Content-Transfer-Encoding: base64',
    ];
    // Base64 body also prevents SMTP command injection through the message text
    $body = chunk_split(base64_encode("Name: $name\nEmail: $email\n\n$message"));
    smtp($s, implode("\r\n", $headers) . "\r\n\r\n" . $body . '.', 250);
    fwrite($s, "QUIT\r\n"); fclose($s);
} catch (Exception $e) {
    error_log('Portfolio contact form: ' . $e->getMessage());
    reply(500, 'Sorry, the message was not sent. Please email me directly.');
}
touch($stamp);
reply(200, 'Thank you. Your message has been sent.');
