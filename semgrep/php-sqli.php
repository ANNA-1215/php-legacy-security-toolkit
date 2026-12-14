<?php
// Must sit next to php-sqli.yml with the same base name. Run: semgrep --test .

// ruleid: php-sqli-taint, php-sqli-string-concat, php-sqli-escape-unquoted, php-legacy-mysql-extension
mysql_query("SELECT * FROM user WHERE id=" . $_GET['id']);

function t2($db) {
    $name = $_POST['name'];
    // ruleid: php-sqli-taint, php-sqli-string-concat
    $db->query("SELECT * FROM user WHERE name='$name'");
}

function t3($db) {
    $id = intval($_GET['id']);
    // After intval() the taint rule must not fire; the broad concatenation
    // rules (WARNING) still flag it for manual review.
    // ruleid: php-sqli-string-concat, php-sqli-escape-unquoted
    $db->query("SELECT * FROM user WHERE id=" . $id);
}

function t4($pdo) {
    $stmt = $pdo->prepare("SELECT * FROM user WHERE id = ?");
    // ok: php-sqli-taint, php-sqli-string-concat
    $stmt->execute([$_GET['id']]);
}

function t5($DB, $type) {
    // ruleid: php-sqli-string-concat, php-sqli-escape-unquoted
    $DB->query("DELETE FROM log WHERE type=" . $type);
}

function t6($sort) {
    // ruleid: php-sqli-escape-unquoted
    $sql = "SELECT * FROM t ORDER BY " . $sort;
}

function t7($id) {
    // ruleid: php-sqli-sprintf-implode
    $q = sprintf("SELECT * FROM t WHERE id=%s", $id);
}

function t8($name) {
    // ok: php-sqli-sprintf-implode
    $msg = sprintf("Hello %s", $name);
}

function t9($dsn, $u, $p) {
    // ruleid: php-pdo-emulate-prepares
    $pdo = new PDO($dsn, $u, $p);
}

function t10($db) {
    // ruleid: php-sqli-taint, php-sqli-string-concat
    $db->query("SELECT * FROM log WHERE ua='".$_SERVER['HTTP_USER_AGENT']."'");
}

function t11($db) {
    $body = file_get_contents("php://input");
    // ruleid: php-sqli-taint, php-sqli-string-concat
    $db->query("SELECT * FROM events WHERE payload='$body'");
}

function t12($db) {
    // ruleid: php-sqli-taint, php-sqli-string-concat
    $db->query("SELECT * FROM pages WHERE path='".$_SERVER['REQUEST_URI']."'");
}

function t13($db) {
    // ok: php-sqli-taint
    // ruleid: php-sqli-string-concat
    $db->query("SELECT * FROM visits WHERE ip='".$_SERVER['REMOTE_ADDR']."'");
}
