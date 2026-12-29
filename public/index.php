<?php
// Gravit Verifier hosted API v1. Routes: POST /api/v1/verify, GET /api/v1/decisions[/{decision_id}],
// GET /api/v1/export, GET /api/v1/usage, GET /api/v1/service-key, GET /api/v1/status, GET /api/v1/openapi.json,
// POST /api/v1/gate (Capability Gate 0.4.1).
declare(strict_types=1);
// The private directory sits in the account's home: two levels up on the current host, three on the former one.
$gvPrivate = getenv('GV_PRIVATE') ?: (is_dir(dirname(__DIR__, 2) . '/verifier-service') ? dirname(__DIR__, 2) : dirname(__DIR__, 3)) . '/verifier-service';
require $gvPrivate . '/lib.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Gravit-API-Version: 1');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Authorization, Content-Type');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }

function out(int $code, $data): void { http_response_code($code); echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT); exit; }
function err(int $code, string $msg): void { out($code, ['error' => $msg]); }

$path = '/' . trim(preg_replace('#^.*/api#', '', parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)), '/');
$method = $_SERVER['REQUEST_METHOD'];

if ($path === '/v1/service-key' && $method === 'GET') { out(200, gv_public_key_doc()); }
if ($path === '/v1/openapi.json' && $method === 'GET') { readfile(__DIR__ . '/openapi.json'); exit; }
if ($path === '/v1/status' && $method === 'GET') {
    try { [$meta] = gv_run_worker('{"status":true}'); } catch (Throwable $e) { out(503, ['status' => 'degraded', 'error' => 'verifier unavailable']); }
    out(200, ['status' => 'ok', 'api' => 'v1', 'time' => gv_now(), 'service_key_id' => gv_public_key_doc()['key_id'] ?? null,
              'verifier_version' => $meta['verifier_version'] ?? null, 'graviteron' => $meta['graviteron'] ?? null,
              'capability_gate' => $meta['capability_gate'] ?? null]);
}
if ($path === '/v1/billing/webhook' && $method === 'POST') {
    require_once gv_dir() . '/billing.php';
    $raw = (string)file_get_contents('php://input', false, null, 0, 65536);
    try { out(200, ['status' => gv_webhook($raw, $_SERVER['HTTP_BTCPAY_SIG'] ?? '')]); }
    catch (Throwable $e) { error_log('gravit webhook: ' . $e->getMessage()); err(400, 'webhook rejected'); }
}
if ($path === '/v1/plans' && $method === 'GET') {
    require_once gv_dir() . '/stablecoin.php';
    $sc = gv_sc_config();
    require_once gv_dir() . '/ton.php';
    out(200, ['currency' => GV_CURRENCY, 'vat' => 'not charged: the Foundation, a Swiss association, is not VAT registered', 'period_days' => 30,
              'plans' => ['free' => ['price' => 0, 'calls_per_month' => GV_PLANS['free']],
                          'pro' => ['price' => GV_PRICES['pro'], 'price_year' => GV_PRICES_YEAR['pro'], 'calls_per_month' => GV_PLANS['pro']],
                          'enterprise' => ['price' => GV_PRICES['enterprise'], 'price_year' => GV_PRICES_YEAR['enterprise'], 'calls_per_month' => GV_PLANS['enterprise']],
                          'custom' => ['price' => 'by agreement', 'contact' => 'https://gravitverifier.space/contact/']],
              'year' => 'months = 12 buys one year (365 days) at price_year, the launch price for the first year',
              'money_back' => 'full refund within 30 days of payment, in the currency paid, no questions asked',
              'payment' => ['stablecoin' => ['open' => $sc !== null, 'options' => $sc ? gv_sc_options($sc) : [],
                                             'pricing' => 'CHF price converted to USD at the ECB reference rate, rounded up to the cent'],
                            'ton' => ['open' => gv_ton_config() !== null,
                                      'pricing' => 'CHF price converted at the current TON/CHF rate, fixed for ' . GV_TON_ORDER_HOURS . ' hours'],
                            'bitcoin' => ['open' => gv_btcpay() !== null, 'via' => 'BTCPay Server']]]);
}
if ($path === '/v1' || $path === '/') { out(200, ['service' => GV_SERVICE, 'api' => 'v1', 'docs' => 'https://gravitverifier.space/docs/']); }

$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
$acct = gv_account_for_key(preg_match('/^Bearer\s+(\S+)$/', $auth, $m) ? $m[1] : null);
if (!$acct) { err(401, 'missing or invalid API key (Authorization: Bearer gv_...)'); }

if ($path === '/v1/verify' && $method === 'POST') {
    $body = file_get_contents('php://input', false, null, 0, GV_MAX_BODY + 1);
    if ($body === false || strlen($body) > GV_MAX_BODY) { err(413, 'request body larger than 1 MiB'); }
    $job = json_decode($body, true);
    if (!is_array($job)) { err(400, 'request body must be a JSON object: {"artifact": {...}}'); }
    $u = gv_usage($acct);
    if ($u['used'] >= $u['limit']) { err(429, "monthly limit of {$u['limit']} verifications reached for plan {$u['plan']}"); }
    // Own registry (verifier v0.12.0): the trust root is pinned to the account, and check, decision and stored
    // serial run under one lock, so that two parallel requests cannot both accept against the same state.
    $state = null; $accept = null; $lock = null;
    if (!empty($job['registry']) && is_array($job['registry'])) {
        $r = $job['registry'];
        if (!is_string($r['registry'] ?? null) || !is_string($r['signatures'] ?? null) || !is_string($r['trust_root'] ?? null)) {
            err(422, 'registry must have the strings registry, signatures and trust_root');
        }
        $trDigest = hash('sha256', $r['trust_root']);
        $lock = fopen(gv_dir() . '/data/registry.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX)) { err(500, 'the verifier could not run; please try again'); }
        $ra = gv_registry_account((int)$acct['id']);
        if ($ra && !hash_equals($ra['trust_root_digest'], $trDigest)) {
            gv_registry_refusal((int)$acct['id'], $trDigest, null, $ra['serial'] === null ? null : (int)$ra['serial'],
                                'trust root not allowed for this account');
            err(422, 'registry refused: this trust root is not the one allowed for your account; a new trust root is allowed by the operator on request');
        }
        $state = ['server_time' => gv_now(), 'max_skew_seconds' => gv_eval_max_skew(),
                  'accepted_serial' => ($ra && $ra['serial'] !== null) ? (int)$ra['serial'] : null,
                  'accepted_digest' => $ra['digest'] ?? null,
                  'previous' => ($ra && $ra['registry'] !== null)
                      ? ['registry' => $ra['registry'], 'signatures' => $ra['signatures'], 'trust_root' => $ra['trust_root']] : null];
        $accept = ['trust_root_digest' => $trDigest, 'registry' => $r['registry'], 'signatures' => $r['signatures'], 'trust_root' => $r['trust_root']];
    }
    try { [$meta, $result] = gv_run_worker($body, $state); } catch (Throwable $e) { err(500, 'the verifier could not run; please try again'); }
    if (empty($meta['ok'])) {
        if (!empty($meta['registry_refused']) && $accept) {
            $x = $meta['registry_refused'];
            gv_registry_refusal((int)$acct['id'], $accept['trust_root_digest'], $x['offered_serial'] ?? null, $x['accepted_serial'] ?? null, (string)($x['reason'] ?? ''));
        }
        err(422, $meta['error'] ?? 'artifact rejected');
    }
    $store = null;
    if ($accept && !empty($meta['registry_accept'])) {
        $store = $accept + ['serial' => $meta['registry_accept']['serial'] ?? null, 'digest' => (string)$meta['registry_accept']['digest']];
    }
    [$receipt, $sig, $hash, $sig2] = gv_record($acct, $meta, $result, [], $store);
    if ($lock) { flock($lock, LOCK_UN); fclose($lock); }
    http_response_code(200);
    // The result is embedded byte for byte as the verifier produced it; result_sha256 in the receipt covers exactly these bytes.
    echo '{"result":' . $result . ',"receipt":' . gv_canon($receipt) . ',"signature":' . json_encode($sig) .
         ',"signature_mldsa":' . json_encode($sig2) . ',"entry_hash":' . json_encode($hash) . '}';
    exit;
}

if ($path === '/v1/gate' && $method === 'POST') {
    $body = file_get_contents('php://input', false, null, 0, GV_MAX_BODY + 1);
    if ($body === false || strlen($body) > GV_MAX_BODY) { err(413, 'request body larger than 1 MiB'); }
    $g = json_decode($body, true);
    if (!is_array($g)) { err(400, 'request body must be a JSON object: {"capability", "action", "policy"}'); }
    $u = gv_usage($acct);
    if ($u['used'] >= $u['limit']) { err(429, "monthly limit of {$u['limit']} calls reached for plan {$u['plan']}"); }
    $decision = null;
    if (isset($g['decision_id'])) {
        $st = gv_db()->prepare('SELECT decision_id, artifact_id, state, status FROM entries WHERE account_id = ? AND decision_id = ?
                                ORDER BY seq DESC LIMIT 1');
        $st->execute([$acct['id'], (string)$g['decision_id']]);
        $decision = $st->fetch() ?: null;
        if (!$decision) { err(404, 'no decision with this decision_id in your account'); }
    }
    unset($g['decision_id']);
    // Decisions and grants of this request that this account has already used. Actions already run are read by
    // the worker from gate_used (Capability Gate 0.4.1); the insert in gv_record decides a race.
    $cand = [];
    if ($decision) { $cand[] = ['decision', (string)$decision['decision_id']]; }
    foreach ((is_array($g['grants'] ?? null) ? $g['grants'] : []) as $gr) {
        if (is_array($gr) && isset($gr['grant_id']) && is_scalar($gr['grant_id'])) { $cand[] = ['grant', (string)$gr['grant_id']]; }
    }
    $used = [];
    $q = gv_db()->prepare('SELECT 1 FROM gate_used WHERE account_id = ? AND kind = ? AND id = ?');
    foreach ($cand as $c) { $q->execute([$acct['id'], $c[0], $c[1]]); if ($q->fetchColumn()) { $used[] = $c; } }
    try { [$meta, $result] = gv_run_worker(json_encode(['gate' => $g, 'decision' => $decision, 'used' => $used, 'account' => (int)$acct['id']], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)); }
    catch (Throwable $e) { err(500, 'the gate could not run; please try again'); }
    if (empty($meta['ok'])) { err(422, $meta['error'] ?? 'request rejected'); }
    $consume = is_array($meta['consume'] ?? null) ? $meta['consume'] : [];
    unset($meta['consume']);
    try { [$receipt, $sig, $hash, $sig2] = gv_record($acct, $meta, $result, $consume); }
    catch (RuntimeException $e) {
        if ($e->getMessage() === 'GV_ALREADY_USED') { err(409, 'this action, decision or grant has already been used; a repeat needs another action'); }
        throw $e;
    }
    http_response_code(200);
    echo '{"result":' . $result . ',"receipt":' . gv_canon($receipt) . ',"signature":' . json_encode($sig) .
         ',"signature_mldsa":' . json_encode($sig2) . ',"entry_hash":' . json_encode($hash) . '}';
    exit;
}

if (preg_match('#^/v1/log/proof/([0-9a-f]{64})$#', $path, $m) && $method === 'GET') {
    $own = gv_db()->prepare('SELECT 1 FROM entries WHERE account_id = ? AND entry_hash = ?');
    $own->execute([$acct['id'], $m[1]]);
    if (!$own->fetchColumn()) { err(404, 'no receipt with this entry_hash in your account'); }
    $latest = json_decode((string)@file_get_contents(__DIR__ . '/../log/latest.json'), true);
    if (!isset($latest['head']['tree_size'])) { err(503, 'no tree head published yet'); }
    try { [$meta] = gv_run_worker(json_encode(['log_proof' => ['entry_hash' => $m[1], 'tree_size' => $latest['head']['tree_size']]])); }
    catch (Throwable $e) { err(500, 'proof could not be computed'); }
    if (empty($meta['ok'])) { err(409, $meta['error'] ?? 'not yet published'); }
    unset($meta['ok']);
    out(200, ['proof' => $meta, 'head' => $latest['head'], 'head_signature' => $latest['signature'],
              'root_slhdsa' => $latest['slhdsa'] ?? null,
              'time' => $latest['time'], 'head_url' => 'https://gravitverifier.space/log/heads/' . $latest['head']['tree_size'] . '.json']);
}

if ($path === '/v1/billing/checkout' && $method === 'POST') {
    require_once gv_dir() . '/stablecoin.php';
    $b = json_decode((string)file_get_contents('php://input', false, null, 0, 4096), true) ?: [];
    try {
        if (($b['method'] ?? 'bitcoin') === 'ton') {
            require_once gv_dir() . '/ton.php';
            out(200, gv_ton_checkout($acct, (string)($b['plan'] ?? 'pro'), (int)($b['months'] ?? 1)));
        }
        if (($b['method'] ?? 'bitcoin') === 'stablecoin') {
            out(200, gv_sc_checkout($acct, (string)($b['plan'] ?? 'pro'), (int)($b['months'] ?? 1),
                                    (string)($b['network'] ?? 'base'), (string)($b['token'] ?? 'USDC')));
        }
        out(200, gv_checkout($acct, (string)($b['plan'] ?? 'pro'), (int)($b['months'] ?? 1)));
    }
    catch (DomainException $e) { err(503, $e->getMessage()); }
    catch (InvalidArgumentException $e) { err(400, $e->getMessage()); }
    catch (Throwable $e) { error_log('gravit checkout: ' . $e->getMessage()); err(502, 'the payment service did not answer; please try again'); }
}

if (preg_match('#^/v1/billing/orders/(sc_[0-9a-f]{24})$#', $path, $m) && $method === 'GET') {
    require_once gv_dir() . '/stablecoin.php';
    $o = gv_sc_order_doc($m[1], (int)$acct['id']);
    if (!$o) { err(404, 'no order with this id in your account'); }
    out(200, $o);
}

if (preg_match('#^/v1/billing/orders/(ton_[0-9a-f]{24})$#', $path, $m) && $method === 'GET') {
    require_once gv_dir() . '/ton.php';
    $o = gv_ton_order_doc($m[1], (int)$acct['id']);
    if (!$o) { err(404, 'no order with this id in your account'); }
    out(200, $o);
}

if ($path === '/v1/usage' && $method === 'GET') { out(200, gv_usage($acct)); }

if ($path === '/v1/decisions' && $method === 'GET') {
    $limit = max(1, min(200, (int)($_GET['limit'] ?? 50)));
    $before = (int)($_GET['before_seq'] ?? PHP_INT_MAX);
    $st = gv_db()->prepare('SELECT seq, created, decision_id, artifact_id, state, status FROM entries
                            WHERE account_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?');
    $st->execute([$acct['id'], $before, $limit]);
    out(200, ['decisions' => $st->fetchAll()]);
}

if (preg_match('#^/v1/decisions/([0-9a-f]{16})$#', $path, $m) && $method === 'GET') {
    $st = gv_db()->prepare('SELECT receipt, signature, signature_mldsa, entry_hash, result FROM entries WHERE account_id = ? AND decision_id = ?
                            ORDER BY seq DESC LIMIT 1');
    $st->execute([$acct['id'], $m[1]]);
    $r = $st->fetch();
    if (!$r) { err(404, 'no decision with this id in your account'); }
    echo '{"result":' . $r['result'] . ',"receipt":' . $r['receipt'] . ',"signature":' . json_encode($r['signature']) .
         ',"signature_mldsa":' . json_encode($r['signature_mldsa']) . ',"entry_hash":' . json_encode($r['entry_hash']) . '}';
    exit;
}

if ($path === '/v1/export' && $method === 'GET') {
    $from = max(1, (int)($_GET['from_seq'] ?? 1));
    $st = gv_db()->prepare('SELECT receipt, signature, signature_mldsa FROM entries WHERE account_id = ? AND seq >= ? ORDER BY seq LIMIT 10000');
    $st->execute([$acct['id'], $from]);
    $entries = array_map(fn($r) => '{"receipt":' . $r['receipt'] . ',"signature":' . json_encode($r['signature']) .
                                   ',"signature_mldsa":' . json_encode($r['signature_mldsa']) . '}', $st->fetchAll());
    echo '{"format":"gravit-verifier-export-1","service_key":' . gv_canon(gv_public_key_doc()) . ',"account":' .
         json_encode($acct['public_id']) . ',"entries":[' . implode(',', $entries) . ']}';
    exit;
}

err(404, 'unknown endpoint');
