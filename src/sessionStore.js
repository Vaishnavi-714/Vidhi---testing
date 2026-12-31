'use strict';
const crypto = require('crypto');

const DEFAULT_TTL_MS = 60 * 60 * 1000;

// In-memory session store (swap for a shared store in production).
class SessionStore {
  constructor({ ttlMs = DEFAULT_TTL_MS, now = Date.now } = {}) {
    this.ttlMs = ttlMs;
    this.now = now;
    this.sessions = new Map(); // token -> { email, expiresAt }
  }

  create(email) {
    // Drop expired sessions so abandoned ones do not accumulate.
    for (const [token, s] of this.sessions) {
      if (s.expiresAt <= this.now()) this.sessions.delete(token);
    }
    const token = crypto.randomBytes(32).toString('hex');
    this.sessions.set(token, { email, expiresAt: this.now() + this.ttlMs });
    return token;
  }

  get(token) {
    const session = this.sessions.get(token);
    if (!session) return undefined;
    if (session.expiresAt <= this.now()) {
      this.sessions.delete(token);
      return undefined;
    }
    return session;
  }

  destroy(token) {
    this.sessions.delete(token);
  }

  destroyAllFor(email) {
    for (const [token, s] of this.sessions) {
      if (s.email === email) this.sessions.delete(token);
    }
  }
}

module.exports = { SessionStore };
