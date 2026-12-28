<?php
// Shared helpers of the PDO cases. Each case prints deterministic output and exits non-zero on a wrong result;
// run.sh runs it through the proxy and directly against PostgreSQL and compares the two outputs.
declare(strict_types=1);

error_reporting(E_ALL);
set_error_handler(function (int $no, string $msg, string $file, int $line): bool {
    fwrite(STDERR, "PHP warning or notice: $msg at " . basename($file) . ":$line\n");
    exit(3);
});

function env(string $name): string
{
    $v = getenv($name);
    if ($v === false || $v === '') {
        fwrite(STDERR, "missing environment variable $name\n");
        exit(2);
    }
    return $v;
}

/** The DSN of tenant 'A' or 'B'; `$extra` is appended (e.g. ";client_encoding='utf8'"). */
function dsn(string $tenant, string $extra = ''): string
{
    return sprintf('pgsql:host=%s;port=%s;dbname=%s%s', env('ARCO_HOST'), env('ARCO_PORT'), env("ARCO_DB_$tenant"), $extra);
}

/** A connection of tenant 'A' or 'B' that throws on errors. Pdo\Pgsql where PHP has it (8.4+). */
function connect(string $tenant = 'A', array $options = [], string $extra = ''): PDO
{
    $options += [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION];
    $args = [dsn($tenant, $extra), env("ARCO_DB_$tenant"), env("ARCO_PW_$tenant"), $options];
    return method_exists(PDO::class, 'connect') ? PDO::connect(...$args) : new PDO(...$args);
}

function out(string $line): void
{
    echo $line, "\n";
}

/** Fails the case with `$what` unless `$ok`. */
function check(bool $ok, string $what): void
{
    if (!$ok) {
        fwrite(STDERR, "wrong result: $what\n");
        exit(1);
    }
}

/** The first column of the first row of `$sql`. */
function one(PDO $pdo, string $sql, array $params = []): mixed
{
    $st = $pdo->prepare($sql);
    $st->execute($params);
    $v = $st->fetchColumn();
    $st->closeCursor();
    return $v;
}

/** Runs `$f` and returns the SQLSTATE of the PDOException it throws, or 'no error'. */
function sqlstate(callable $f): string
{
    try {
        $f();
        return 'no error';
    } catch (PDOException $e) {
        return (string) ($e->errorInfo[0] ?? $e->getCode());
    }
}

/** Checks that `$pdo` is tenant `$tenant`'s own session: user, database and `who` of its rows. */
function check_tenant(PDO $pdo, string $tenant): void
{
    $name = env("ARCO_DB_$tenant");
    $row = $pdo->query("select current_user::text, current_database()::text, (select min(who) || max(who) from t)")
        ->fetch(PDO::FETCH_NUM);
    check($row === [$name, $name, $name . $name], "tenant $tenant sees " . json_encode($row));
}
