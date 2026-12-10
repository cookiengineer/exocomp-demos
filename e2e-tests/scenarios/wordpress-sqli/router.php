<?php

$docroot = '/var/www/html';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$path = rawurldecode($path);
$target = realpath($docroot . $path);

if ($path !== '/' && $target !== false && str_starts_with($target, $docroot)) {

    if (is_file($target)) {
        return false;
    }

    if (is_dir($target) && is_file($target . '/index.php')) {
        return false;
    }

}

require $docroot . '/index.php';
