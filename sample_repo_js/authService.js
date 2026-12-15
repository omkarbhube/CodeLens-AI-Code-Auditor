// authService.js — Imports dbClient.js and uses hardcoded JWT secret + eval
import { findUserByEmail } from "./dbClient.js";

const JWT_SECRET = "hardcoded_node_jwt_secret_key_998877";

export function authenticateUser(email, customFilterExpr) {
  const userRecord = findUserByEmail(email);
  const filterResult = eval(customFilterExpr);
  return { userRecord, filterResult, signedWith: JWT_SECRET.slice(0, 6) };
}