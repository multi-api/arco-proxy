<?php
// PDO objects of two tenants in one process, interleaved, with the same statement texts on both.
require __DIR__ . '/lib.php';

$a = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);
$b = connect('B', [PDO::ATTR_EMULATE_PREPARES => false]);
$sa = $a->prepare('select who, current_user::text, current_database()::text from t where id = ?');
$sb = $b->prepare('select who, current_user::text, current_database()::text from t where id = ?');
for ($i = 1; $i <= 100; $i++) {
    foreach ([['A', $a, $sa], ['B', $b, $sb]] as [$tenant, $pdo, $st]) {
        $name = env("ARCO_DB_$tenant");
        if ($i % 7 === 0) {
            $pdo->beginTransaction();
        }
        $st->execute([$i]);
        $row = $st->fetch(PDO::FETCH_NUM);
        check($row === [$name, $name, $name], "tenant $tenant, iteration $i: " . json_encode($row));
        if ($pdo->inTransaction()) {
            check_tenant($pdo, $tenant);
            $pdo->commit();
        }
    }
}
check_tenant($a, 'A');
check_tenant($b, 'B');
out('100 interleaved iterations, each tenant saw only its own rows');
