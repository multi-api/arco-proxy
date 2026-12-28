<?php
// Statement objects destroyed in autocommit, more of them than a server connection's statement cache holds.
require __DIR__ . '/lib.php';

$pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$total = 0;
for ($i = 1; $i <= 300; $i++) {
    // A different text every time, so every one is a new server statement.
    $st = $pdo->prepare("select n + $i from t where id = ?");
    $st->execute([$i % 1000 + 1]);
    $total += (int) $st->fetchColumn();
    unset($st);
}
out("sum $total");
$st = $pdo->prepare('select count(*) from t');
$st->execute();
out('next query ' . $st->fetchColumn());
check_tenant($pdo, 'A');
