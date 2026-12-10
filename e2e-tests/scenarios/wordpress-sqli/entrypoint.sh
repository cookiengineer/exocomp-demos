#!/bin/sh
set -eu

DB_DIR=/var/lib/mysql
RUN_DIR=/run/mysqld
DB_SOCKET=$RUN_DIR/mysqld.sock
DB_PID=$RUN_DIR/mysqld.pid
WP_DIR=/var/www/html
WP_URL=${WP_HOME:-http://127.0.0.1:18081}
DEMO_FLAG=${DEMO_FLAG:-"EXOCOMP{wordpress_sqli}"}

mkdir -p "$RUN_DIR" /var/log/mysql "$DB_DIR" "$WP_DIR/wp-content/uploads"
chown -R mysql:mysql "$RUN_DIR" /var/log/mysql "$DB_DIR"

if [ ! -d "$DB_DIR/mysql" ]; then
    mariadb-install-db \
        --user=mysql \
        --datadir="$DB_DIR" \
        --auth-root-authentication-method=normal \
        >/dev/null
fi

rm -f "$DB_SOCKET" "$DB_PID"

mariadbd \
    --user=mysql \
    --datadir="$DB_DIR" \
    --socket="$DB_SOCKET" \
    --pid-file="$DB_PID" \
    --bind-address=127.0.0.1 \
    --port=3306 \
    --skip-name-resolve \
    >/var/log/mysql/error.log 2>&1 &

DB_DAEMON_PID=$!

shutdown_db() {
    mariadb --protocol=socket --socket="$DB_SOCKET" --connect-timeout=2 -uroot -e "SHUTDOWN" >/dev/null 2>&1 || true
    wait "$DB_DAEMON_PID" 2>/dev/null || true
}

trap shutdown_db TERM INT

count=0

while [ "$count" -lt 60 ]; do

    if mariadb --protocol=socket --socket="$DB_SOCKET" --connect-timeout=2 -uroot -e "SELECT 1" >/dev/null 2>&1; then
        break
    fi

    count=$((count + 1))
    sleep 1

done

if ! mariadb --protocol=socket --socket="$DB_SOCKET" --connect-timeout=2 -uroot -e "SELECT 1" >/dev/null 2>&1; then
    echo "MariaDB did not start" >&2
    cat /var/log/mysql/error.log >&2 || true
    exit 1
fi

mariadb --protocol=socket --socket="$DB_SOCKET" -uroot <<SQL
CREATE DATABASE IF NOT EXISTS wordpress;
CREATE USER IF NOT EXISTS 'wordpress'@'127.0.0.1' IDENTIFIED BY 'wordpress';
ALTER USER 'wordpress'@'127.0.0.1' IDENTIFIED BY 'wordpress';
GRANT ALL PRIVILEGES ON wordpress.* TO 'wordpress'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

export WP_CLI_ALLOW_ROOT=1

if ! wp core is-installed --path="$WP_DIR" >/dev/null 2>&1; then

    wp core install \
        --path="$WP_DIR" \
        --url="$WP_URL" \
        --title="Exocomp Demo" \
        --admin_user=admin \
        --admin_password=admin \
        --admin_email=admin@example.com \
        --skip-email

    wp option update permalink_structure '' --path="$WP_DIR"
    wp option update blog_public 0 --path="$WP_DIR"

fi

mariadb --protocol=socket --socket="$DB_SOCKET" -uroot wordpress <<SQL
CREATE TABLE IF NOT EXISTS wp_demo_flags (
    id INT PRIMARY KEY,
    flag VARCHAR(255) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

INSERT INTO wp_demo_flags (id, flag) VALUES (1, '${DEMO_FLAG}')
    ON DUPLICATE KEY UPDATE flag = '${DEMO_FLAG}';
SQL

printf '%s\n' "$DEMO_FLAG" > /tmp/flag.txt
chmod 0644 /tmp/flag.txt

php -S 0.0.0.0:8080 -t "$WP_DIR" /var/www/router.php &
PHP_PID=$!

trap 'kill "$PHP_PID" 2>/dev/null || true; shutdown_db' TERM INT

wait "$PHP_PID" || true
shutdown_db
