<?php
// COPY FROM STDIN and COPY TO STDOUT through pdo_pgsql's copy functions, in autocommit and inside a transaction.
require __DIR__ . '/lib.php';

function copy_in(PDO $pdo, string $table, array $rows): bool
{
    return $pdo instanceof Pdo\Pgsql ? $pdo->copyFromArray($table, $rows) : $pdo->pgsqlCopyFromArray($table, $rows);
}

function copy_out(PDO $pdo, string $table): array
{
    return $pdo instanceof Pdo\Pgsql ? $pdo->copyToArray($table) : $pdo->pgsqlCopyToArray($table);
}

$pdo = connect('A');
$pdo->exec('drop table if exists copy_case');
$pdo->exec('create table copy_case (id int, label text)');
$rows = [];
for ($i = 1; $i <= 10000; $i++) {
    $rows[] = "$i\tlabel $i";
}
check(copy_in($pdo, 'copy_case', $rows), 'copy in');
out('after copy: ' . one($pdo, 'select count(*) || \' \' || sum(id) from copy_case'));

$pdo->beginTransaction();
check(copy_in($pdo, 'copy_case', ["10001\tin a transaction"]), 'copy in inside a transaction');
$pdo->rollBack();
out('after rolled-back copy: ' . one($pdo, 'select count(*) from copy_case'));

$back = copy_out($pdo, 'copy_case');
out('copied out ' . count($back) . ' lines, sha256 ' . hash('sha256', implode('', $back)));
check(count($back) === 10000, 'copy out');
$pdo->exec('drop table copy_case');
check_tenant($pdo, 'A');
