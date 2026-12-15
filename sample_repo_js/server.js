// server.js — Entry-point controller (shows up as Blast-Radius Caller for authService.js)
import { authenticateUser } from "./authService.js";

export function handleLoginRequest(reqBody) {
  const { email, filter } = reqBody;
  return authenticateUser(email, filter);
}