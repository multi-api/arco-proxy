# PHP CLI with pdo_pgsql, for the PDO compatibility suite (php/run.sh), linked against Debian's libpq. How pdo_pgsql
# frees a statement depends on the PHP version as well as on libpq (PHP 8.3 sends DEALLOCATE even with libpq 17);
# run.sh reports which way each build does it.
ARG PHP_VERSION=8.4
FROM php:${PHP_VERSION}-cli
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-dev \
 && docker-php-ext-install pdo_pgsql \
 && rm -rf /var/lib/apt/lists/*
