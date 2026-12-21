<?php
// Shop front configuration. Secrets live in .env (not in git).
$env = parse_ini_file(__DIR__ . '/.env');

define('DB_HOST', $env['DB_HOST']);
define('DB_PORT', (int) $env['DB_PORT']);
define('DB_NAME', $env['DB_DATABASE']);
define('DB_USER', $env['DB_USERNAME']);
define('DB_PASS', $env['DB_PASSWORD']);
define('API_KEY', $env['API_KEY']);

define('APP_ENV', $env['APP_ENV']);
define('APP_DEBUG', filter_var($env['APP_DEBUG'], FILTER_VALIDATE_BOOLEAN));
define('SESSION_LIFETIME', (int) $env['SESSION_LIFETIME']);
