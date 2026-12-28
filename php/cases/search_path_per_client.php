<?php
// Several clients of the same tenant, each with its own search_path (set as plain SQL or as a prepared statement),
// interleaved: each one always resolves unqualified names through its own.
require __DIR__ . '/lib.php';

$setup = connect('A');
foreach (['sp_one', 'sp_two'] as $schema) {
    $setup->exec("create schema if not exists $schema");
    $setup->exec("drop table if exists $schema.marker");
    $setup->exec("create table $schema.marker as select '$schema'::text as v");
}
$setup->exec('drop table if exists public.marker');
$setup->exec("create table public.marker as select 'public'::text as v");

$one = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$one->exec('set search_path to sp_one');
$two = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$two->prepare('set search_path = sp_two, public')->execute();
$default = connect('A', [PDO::ATTR_EMULATE_PREPARES => true]);

$clients = ['sp_one' => $one, 'sp_two' => $two, 'public' => $default];
for ($i = 1; $i <= 30; $i++) {
    foreach ($clients as $expected => $pdo) {
        $tx = $i % 3 === 0;
        if ($tx) {
            $pdo->beginTransaction();
        }
        $v = one($pdo, 'select v from marker');
        check($v === $expected, "iteration $i: expected $expected, got $v");
        if ($tx) {
            $pdo->commit();
        }
    }
}
foreach ($clients as $expected => $pdo) {
    out("$expected: " . one($pdo, 'show search_path'));
}
// The client that changes its mind keeps the new value.
$one->exec('reset search_path');
out('after reset: ' . one($one, 'select v from marker') . ', others ' . one($two, 'select v from marker'));
foreach (['sp_one', 'sp_two'] as $schema) {
    $setup->exec("drop schema $schema cascade");
}
$setup->exec('drop table public.marker');
