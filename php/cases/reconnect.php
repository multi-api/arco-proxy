<?php
// A new PDO every 10 iterations, with server-side prepares; the old connection is simply dropped.
require __DIR__ . '/lib.php';

$pdo = null;
$sum = 0;
for ($i = 0; $i < 100; $i++) {
    if ($i % 10 === 0) {
        $pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
        check_tenant($pdo, 'A');
        $st = $pdo->prepare('select n from t where id = ?');
    }
    $st->execute([$i + 1]);
    $sum += (int) $st->fetchColumn();
}
out("100 iterations on 10 connections, sum $sum");
