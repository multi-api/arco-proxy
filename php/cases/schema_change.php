<?php
// A migration adds a column while a statement prepared before it is still held: PostgreSQL refuses that
// statement with 0A000 (cached plan must not change result type), while the proxy, outside a transaction, prepares it
// again and the application sees no error. A statement prepared after the change sees the new column either way.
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

// The proxy hides the change; PostgreSQL itself refuses the stale statement.
$want = in_array(env('ARCO_HOST'), ['arco-test-pg', 'arco-test-pg-tls'], true) ? '0A000' : 'no error';
$got = sqlstate(function () use ($old) {
    $old->execute([1]);
    check(count($old->fetchAll()) === 1, 'the stale statement returns its row');
});
check($got === $want, "stale statement: $got instead of $want");
out('stale statement: as expected');
$new = $app->prepare($sql);
$new->execute([1]);
$row = $new->fetch(PDO::FETCH_NUM);
$new->closeCursor();
check($row === [1, 'one', 7], 'new statement sees ' . json_encode($row));
out('fresh statement: ' . json_encode($row));
$old = null;
$new = null;
$setup->exec('drop table schema_change_t');
