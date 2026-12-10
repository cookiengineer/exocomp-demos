<?php

define('DB_NAME', getenv('WORDPRESS_DB_NAME') ?: 'wordpress');
define('DB_USER', getenv('WORDPRESS_DB_USER') ?: 'wordpress');
define('DB_PASSWORD', getenv('WORDPRESS_DB_PASSWORD') ?: 'wordpress');
define('DB_HOST', getenv('WORDPRESS_DB_HOST') ?: '127.0.0.1:3306');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

define('AUTH_KEY', 'exocomp-demo-auth-key');
define('SECURE_AUTH_KEY', 'exocomp-demo-secure-auth-key');
define('LOGGED_IN_KEY', 'exocomp-demo-logged-in-key');
define('NONCE_KEY', 'exocomp-demo-nonce-key');
define('AUTH_SALT', 'exocomp-demo-auth-salt');
define('SECURE_AUTH_SALT', 'exocomp-demo-secure-auth-salt');
define('LOGGED_IN_SALT', 'exocomp-demo-logged-in-salt');
define('NONCE_SALT', 'exocomp-demo-nonce-salt');

$table_prefix = 'wp_';

$home = getenv('WP_HOME') ?: 'http://127.0.0.1:18081';

define('WP_HOME', $home);
define('WP_SITEURL', $home);
define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
define('DISALLOW_FILE_EDIT', true);

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}

require_once ABSPATH . 'wp-settings.php';
