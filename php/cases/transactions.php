<?php
// Commit, rollback and nested savepoints (the way Laravel nests transactions).
require __DIR__ . '/lib.php';

$pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$pdo->exec('drop table if exists tx_case');
$pdo->exec('create table tx_case (id int primary key, note text)');
$ins = $pdo->prepare('insert into tx_case values (?, ?)');

$pdo->beginTransaction();
$ins->execute([1, 'committed']);
check($pdo->inTransaction(), 'in a transaction');
$pdo->commit();

$pdo->beginTransaction();
$ins->execute([2, 'rolled back']);
$pdo->rollBack();
check(!$pdo->inTransaction(), 'not in a transaction after rollBack');

$pdo->beginTransaction();
$ins->execute([3, 'outer']);
$pdo->exec('SAVEPOINT trans2');
$ins->execute([4, 'inner, released']);
$pdo->exec('SAVEPOINT trans3');
$ins->execute([5, 'innermost, rolled back']);
$pdo->exec('ROLLBACK TO SAVEPOINT trans3');
$pdo->exec('RELEASE SAVEPOINT trans2');
$pdo->exec('SAVEPOINT trans2');
$ins->execute([6, 'inner, rolled back']);
$pdo->exec('ROLLBACK TO SAVEPOINT trans2');
$pdo->commit();

foreach ($pdo->query('select id, note from tx_case order by id') as $row) {
    out($row['id'] . ' ' . $row['note']);
}
check(one($pdo, 'select count(*) from tx_case') === 3, 'three rows');
$pdo->exec('drop table tx_case');
