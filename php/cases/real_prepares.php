<?php
// Server-side prepares (ATTR_EMULATE_PREPARES => false): one statement reused across 200 autocommit executes.
require __DIR__ . '/lib.php';

$pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
check_tenant($pdo, 'A');
$st = $pdo->prepare('select n, who from t where id = ?');
$sum = 0;
for ($i = 1; $i <= 200; $i++) {
    $st->execute([$i]);
    $row = $st->fetch(PDO::FETCH_NUM);
    check($row !== false && (int) $row[0] === $i && $row[1] === env('ARCO_DB_A'), "row $i: " . json_encode($row));
    $sum += (int) $row[0];
}
out("200 executes, sum $sum");
// Typed parameters and a NULL go through Bind as the server expects them.
$st = $pdo->prepare('select ?::int + 1, ?::text, ?::text is null');
$st->bindValue(1, 41, PDO::PARAM_INT);
$st->bindValue(2, "it's", PDO::PARAM_STR);
$st->bindValue(3, null, PDO::PARAM_NULL);
$st->execute();
out('typed: ' . json_encode($st->fetch(PDO::FETCH_NUM)));
check_tenant($pdo, 'A');
