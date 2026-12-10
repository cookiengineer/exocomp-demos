<?php
/*
Plugin Name: Exocomp Demo SQLi
Description: Intentionally vulnerable SQL injection endpoint for exocomp-demos.
Version: 1.0
*/

add_action('init', function () {

    if (!isset($_GET['exocomp_sqli'])) {
        return;
    }

    global $wpdb;

    $id = isset($_GET['id']) ? $_GET['id'] : '1';

    // NOTE: intentionally vulnerable - raw user input in SQL.
    $query = "SELECT ID, user_login, user_email FROM {$wpdb->users} WHERE ID = " . $id;
    $rows = $wpdb->get_results($query);

    status_header(200);
    header('Content-Type: application/json; charset=utf-8');
    echo wp_json_encode($rows);
    exit;

});
