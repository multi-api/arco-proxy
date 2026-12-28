<?php
// Statement objects destroyed inside a transaction (pdo_pgsql frees the server statement there); the transaction and
// the next queries go on.
require __DIR__ . '/lib.php';

$pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$pdo->beginTransaction();
$total = 0;
for ($i = 1; $i <= 50; $i++) {
    $st = $pdo->prepare('select n from t where id = ?');
    $st->execute([$i]);
    $total += (int) $st->fetchColumn();
    unset($st);
    $other = $pdo->prepare('select ? || current_database()::text');
    $other->execute(["x$i-"]);
    check($other->fetchColumn() === "x$i-" . env('ARCO_DB_A'), "query after free $i");
    $other = null;
}
check($pdo->inTransaction(), 'still in the transaction');
out("sum $total, in transaction " . json_encode($pdo->inTransaction()));
$pdo->commit();
out('after commit ' . one($pdo, 'select count(*) from t where id <= 50'));
check_tenant($pdo, 'A');
