-- Run by the postgres image once, on an empty data directory: a role and a database for each pool.
\getenv shop_password SHOP_DB_PASSWORD
\getenv blog_password BLOG_DB_PASSWORD
CREATE ROLE shop LOGIN PASSWORD :'shop_password';
CREATE DATABASE shop OWNER shop;
CREATE ROLE blog LOGIN PASSWORD :'blog_password';
CREATE DATABASE blog OWNER blog;
