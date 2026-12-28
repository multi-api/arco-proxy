<?php
// A migration adds a column while a statement prepared before it is still held: executing that statement fails
// with 0A000 (cached plan must not change result type), and a statement prepared after the change sees the new
// column.
require __DIR__ . '/lib.php';

$setup = connect('A');
$setup->exec('drop table if exists schema_change_t');
$setup->exec('create table schema_change_t (id int, a text)');
$setup->exec("insert into schema_change_t values (1, 'one')");

$app = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$sql = 'select * from schema_change_t where id = ?';
$old = $app->prepare($sql);
$old->execute([1]);
out('before: ' . json_encode($old->fetch(PDO::FETCH_NUM)));
$old->closeCursor();

$setup->exec('alter table schema_change_t add column b int default 7');

out('stale statement: ' . sqlstate(function () use ($old) {
    $old->execute([1]);
    $old->fetchAll();
}));
$new = $app->prepare($sql);
$new->execute([1]);
$row = $new->fetch(PDO::FETCH_NUM);
$new->closeCursor();
check($row === [1, 'one', 7], 'new statement sees ' . json_encode($row));
out('fresh statement: ' . json_encode($row));
$old = null;
$new = null;
$setup->exec('drop table schema_change_t');
