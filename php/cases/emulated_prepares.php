<?php
// Client-side (emulated) prepares: PDO quotes the values itself, so it must know standard_conforming_strings.
require __DIR__ . '/lib.php';

$pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => true]);
check_tenant($pdo, 'A');
$st = $pdo->prepare('select :a::text, :b::text, :c::int, :d::text is null');
foreach (["O'Reilly", 'back\\slash', "two''quotes", "tab\tnewline\n", 'ñandú'] as $i => $value) {
    $st->execute([':a' => $value, ':b' => $value . '?', ':c' => $i, ':d' => null]);
    $row = $st->fetch(PDO::FETCH_NUM);
    check($row[0] === $value && $row[1] === $value . '?', 'round trip of ' . json_encode($value));
    out(json_encode($row));
}
$st = $pdo->prepare('select count(*) from t where who = ? and n between ? and ?');
$st->execute([env('ARCO_DB_A'), 10, 19]);
out('count ' . $st->fetchColumn());
out('standard_conforming_strings ' . one($pdo, 'show standard_conforming_strings'));
