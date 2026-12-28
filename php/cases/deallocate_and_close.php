<?php
// Both ways a statement is freed: the way this pdo_pgsql build frees a statement object (a plain `DEALLOCATE` or a
// protocol Close, depending on the PHP version and its libpq; see run.sh's report), and plain `DEALLOCATE name` /
// `DEALLOCATE ALL` sent as SQL by the application for PDO's own statement names. pdo_pgsql names its statements
// pdo_stmt_%08x, counting from 1 on each connection.
require __DIR__ . '/lib.php';

$pdo = connect('A', [PDO::ATTR_EMULATE_PREPARES => false]);

// 1. Freed by PDO: the same text prepared again works.
$st = $pdo->prepare('select n from t where id = ?');      // pdo_stmt_00000001
$st->execute([1]);
out('1: ' . $st->fetchColumn());
$st = null;
$st = $pdo->prepare('select n from t where id = ?');      // pdo_stmt_00000002
$st->execute([2]);
out('1, again: ' . $st->fetchColumn());

// 2. DEALLOCATE name by the application: the statement object no longer works; PDO's own free afterwards is harmless.
$pdo->exec('DEALLOCATE pdo_stmt_00000002');
out('2, execute after DEALLOCATE: ' . sqlstate(fn () => $st->execute([3])));
out('2, DEALLOCATE again: ' . sqlstate(fn () => $pdo->exec('DEALLOCATE pdo_stmt_00000002')));
$st = null;
out('2, next query: ' . one($pdo, 'select 2'));

// 3. DEALLOCATE ALL: every statement object of the connection is gone.
$x = $pdo->prepare('select ?::int * 10');                // pdo_stmt_00000004 (3 was used by one())
$y = $pdo->prepare('select ?::text || current_database()::text');
$x->execute([1]);
out('3, before: ' . $x->fetchColumn());
$pdo->exec('DEALLOCATE ALL');
out('3, x after DEALLOCATE ALL: ' . sqlstate(fn () => $x->execute([2])));
out('3, y after DEALLOCATE ALL: ' . sqlstate(fn () => $y->execute(['y'])));
$x = $y = null;
$z = $pdo->prepare('select ?::int * 10');
$z->execute([3]);
out('3, prepared again: ' . $z->fetchColumn());

// 4. Inside a transaction: freeing works there too, and an unknown name fails the transaction as in PostgreSQL.
$pdo->beginTransaction();
$st = $pdo->prepare('select n from t where id = ?');
$st->execute([4]);
out('4: ' . $st->fetchColumn());
$st = null;
out('4, after free: ' . one($pdo, 'select 4'));
out('4, DEALLOCATE unknown: ' . sqlstate(fn () => $pdo->exec('DEALLOCATE no_such_statement')));
out('4, next in failed transaction: ' . sqlstate(fn () => $pdo->query('select 1')));
$pdo->rollBack();
out('4, after rollBack: ' . one($pdo, 'select 5'));
check_tenant($pdo, 'A');
