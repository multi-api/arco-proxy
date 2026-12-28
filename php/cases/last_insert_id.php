<?php
// The id of an inserted row. lastval() and currval(), which PDO's lastInsertId() uses, are state of one server
// connection, and behind a transaction pooler two transactions of a client need not share one. So only the two safe
// forms are asserted: INSERT ... RETURNING, and lastInsertId() in the transaction that inserted. Outside a transaction
// lastInsertId() is not guaranteed, and nothing is asserted of it. Ids differ between runs and are not printed.
declare(strict_types=1);

require __DIR__ . '/lib.php';

$pdo = connect('A');
$pdo->exec('drop table if exists inserted_ids');
$pdo->exec('create table inserted_ids (id serial primary key, n int)');

foreach ([1, 2, 3] as $n) {
    $id = one($pdo, 'insert into inserted_ids (n) values (?) returning id', [$n]);
    check((int) one($pdo, 'select n from inserted_ids where id = ?', [$id]) === $n, "returning, row $n");
}
out('returning: the id of the inserted row');

foreach ([4, 5, 6] as $n) {
    $pdo->beginTransaction();
    $pdo->prepare('insert into inserted_ids (n) values (?)')->execute([$n]);
    $last = $pdo->lastInsertId();
    $named = $pdo->lastInsertId('inserted_ids_id_seq');
    check($last === $named, "lastval and currval, row $n: $last and $named");
    check((int) one($pdo, 'select n from inserted_ids where id = ?', [$last]) === $n, "lastInsertId, row $n");
    $pdo->commit();
}
out('lastInsertId in the inserting transaction: the id of the inserted row');

$pdo->exec('drop table inserted_ids');
