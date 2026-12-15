// dbClient.js — Simulated database helper with SQL string concatenation
export function findUserByEmail(email) {
  const query = "SELECT * FROM users WHERE email = '" + email + "'";
  return { query, rows: [] };
}