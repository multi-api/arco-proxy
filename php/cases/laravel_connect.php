<?php
// The statements Laravel's PostgresConnector sends after connecting (client_encoding in the DSN, then each setting as
// a server-side prepared `set` with ATTR_EMULATE_PREPARES => false); later transactions must still see them, also
// after other clients of the same pool, with other settings, used the server connections in between.
require __DIR__ . '/lib.php';

$options = [
    PDO::ATTR_CASE => PDO::CASE_NATURAL,
    PDO::ATTR_ORACLE_NULLS => PDO::NULL_NATURAL,
    PDO::ATTR_STRINGIFY_FETCHES => false,
    PDO::ATTR_EMULATE_PREPARES => false,
];
$setup = connect('A');
$setup->exec('create schema if not exists app');
$setup->exec('drop table if exists app.items');
$setup->exec("create table app.items as select 'from app'::text as name");
$setup = null;

$laravel = connect('A', $options, ";client_encoding='utf8'");
$laravel->prepare('set session characteristics as transaction isolation level repeatable read')->execute();
$laravel->prepare("set time zone 'America/Santiago'")->execute();
$laravel->prepare('set search_path to "app", "public"')->execute();
$laravel->prepare("set synchronous_commit to 'off'")->execute();

// Another client of the same pool with the defaults, used in between.
$plain = connect('A');
for ($round = 1; $round <= 3; $round++) {
    check(one($plain, 'show search_path') === '"$user", public', 'the other client keeps the default search_path');
    check(one($plain, 'show synchronous_commit') === 'on', 'the other client keeps synchronous_commit');

    $laravel->beginTransaction();
    $row = $laravel->query(
        "select current_setting('transaction_isolation'), current_setting('TimeZone'), current_setting('search_path'),
                current_setting('synchronous_commit'), current_setting('client_encoding'), (select name from items),
                to_char(timestamptz '2026-07-01 12:00:00+00', 'HH24:MI')"
    )->fetch(PDO::FETCH_NUM);
    $laravel->commit();
    out("round $round: " . json_encode($row));
    check($row === ['repeatable read', 'America/Santiago', 'app, public', 'off', 'UTF8', 'from app', '08:00'],
        'settings lost: ' . json_encode($row));
}
