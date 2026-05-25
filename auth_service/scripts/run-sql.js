'use strict';

// =============================================================================
// run-sql.js  —  Apply a .sql file against the configured MySQL.
// -----------------------------------------------------------------------------
// Usage:
//     node scripts/run-sql.js sql/001_init.sql
//   or via the package script:
//     npm run db:migrate
//
// This is intentionally minimal — a real project would use a migration tool
// (Flyway, dbmate, Knex migrations) that tracks applied versions in a
// `schema_migrations` table. For now we just run the file fresh; the DDL
// uses IF NOT EXISTS / IF EXISTS so re-running is idempotent.
//
// Why a separate connection (not the pool)?
//   * The pool requires a database to be selected, but our DDL starts with
//     CREATE DATABASE — at that moment the DB doesn't exist yet.
//   * multipleStatements:true is needed because the file contains many ;
//     statements. We deliberately keep this OFF in the application pool to
//     reduce SQL-injection blast radius.
// =============================================================================

const fs = require('node:fs');
const path = require('node:path');
const mysql = require('mysql2/promise');
const config = require('../src/config/env');

async function main() {
  const file = process.argv[2];
  if (!file) {
    // CLI tooling — `console.error` is the right channel here.
    // eslint-disable-next-line no-console
    console.error('Usage: node scripts/run-sql.js <path-to-sql-file>');
    process.exit(2);
  }
  const sqlPath = path.resolve(process.cwd(), file);
  const sql = fs.readFileSync(sqlPath, 'utf8');

  const conn = await mysql.createConnection({
    host: config.db.host,
    port: config.db.port,
    user: config.db.user,
    password: config.db.password,
    // Note: NO `database` selected — the SQL itself runs CREATE DATABASE + USE.
    multipleStatements: true,
  });
  try {
    // eslint-disable-next-line no-console
    console.log(`Running ${sqlPath} ...`);
    await conn.query(sql);
    // eslint-disable-next-line no-console
    console.log('Done.');
  } finally {
    await conn.end();
  }
}

main().catch((err) => {
  // eslint-disable-next-line no-console
  console.error('SQL run failed:', err.message);
  process.exit(1);
});
