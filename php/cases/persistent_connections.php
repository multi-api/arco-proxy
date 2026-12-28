<?php
// ATTR_PERSISTENT => true: the same connection is handed to each new PDO object of the process. A PDO object dropped
// inside a transaction leaves it to PDO to roll back; its prepared statements were freed with it.
require __DIR__ . '/lib.php';

$options = [PDO::ATTR_PERSISTENT => true, PDO::ATTR_EMULATE_PREPARES => false];
$pdo = connect('A', $options);
$pdo->exec('drop table if exists persistent_case');
$pdo->exec('create table persistent_case (id int)');
$st = $pdo->prepare('select n from t where id = ?');
$st->execute([7]);
out('first object: ' . $st->fetchColumn());

$pdo->beginTransaction();
$pdo->prepare('insert into persistent_case values (?)')->execute([1]);
unset($st);
$pdo = null;

for ($round = 1; $round <= 3; $round++) {
    $pdo = connect('A', $options);
    out("round $round: in transaction " . json_encode($pdo->inTransaction())
        . ', rows ' . one($pdo, 'select count(*) from persistent_case'));
    $st = $pdo->prepare('select n from t where id = ?');
    $st->execute([$round]);
    check((int) $st->fetchColumn() === $round, "statement on persistent object $round");
    check_tenant($pdo, 'A');
    unset($st);
    $pdo = null;
}
$pdo = connect('A', $options);
$pdo->exec('drop table persistent_case');
