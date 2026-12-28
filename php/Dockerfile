# PHP CLI with pdo_pgsql, for the PDO compatibility suite (php/run.sh). The libpq it links against is Debian's, which
# decides how pdo_pgsql frees a statement; run.sh reports which way each build does it.
ARG PHP_VERSION=8.4
FROM php:${PHP_VERSION}-cli
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-dev \
 && docker-php-ext-install pdo_pgsql \
 && rm -rf /var/lib/apt/lists/*
