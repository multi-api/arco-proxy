<?php
// An error inside a transaction, then rollBack(), then work continues, with server-side and emulated prepares.
require __DIR__ . '/lib.php';

foreach ([false, true] as $emulate) {
    $mode = $emulate ? 'emulated' : 'server';
    $pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => $emulate]);
    $pdo->exec('drop table if exists failed_case');
    $pdo->exec('create table failed_case (id int primary key)');
    $ins = $pdo->prepare('insert into failed_case values (?)');

    $pdo->beginTransaction();
    $ins->execute([1]);
    out("$mode, error: " . sqlstate(fn () => $ins->execute([1])));
    out("$mode, next statement: " . sqlstate(fn () => $ins->execute([2])));
    out("$mode, a query: " . sqlstate(fn () => $pdo->query('select 1')));
    check($pdo->inTransaction(), 'PDO still in the transaction');
    $pdo->rollBack();

    $ins->execute([3]);
    out("$mode, after rollBack: " . one($pdo, 'select string_agg(id::text, \',\') from failed_case'));

    // A failing statement in autocommit needs no rollback.
    out("$mode, division by zero: " . sqlstate(fn () => $pdo->query('select 1/0')));
    $pdo->beginTransaction();
    $ins->execute([4]);
    $pdo->commit();
    out("$mode, final: " . one($pdo, 'select string_agg(id::text, \',\' order by id) from failed_case'));
    $pdo->exec('drop table failed_case');
    check_tenant($pdo, 'A');
}
