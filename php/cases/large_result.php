<?php
// 100,000 rows in one result, with server-side and with emulated prepares.
require __DIR__ . '/lib.php';

foreach ([false, true] as $emulate) {
    $pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => $emulate]);
    $st = $pdo->prepare("select g, md5(g::text) || repeat('x', 100) from generate_series(1, ?::int) g");
    $st->execute([100000]);
    $rows = 0;
    $hash = hash_init('sha256');
    while ($row = $st->fetch(PDO::FETCH_NUM)) {
        $rows++;
        hash_update($hash, $row[0] . ':' . $row[1] . "\n");
    }
    check($rows === 100000, "rows $rows");
    out(($emulate ? 'emulated' : 'server') . ": $rows rows, sha256 " . hash_final($hash));
    check_tenant($pdo, 'A');
}
