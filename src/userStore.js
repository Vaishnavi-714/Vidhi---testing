'use strict';
const crypto = require('crypto');

class DuplicateEmailError extends Error {}

// In-memory user store (swap for a database in production).
class UserStore {
  constructor() {
    this.users = new Map(); // email -> user
  }

  async create({ firstName, lastName, email, password }) {
    const key = email.toLowerCase();
    if (this.users.has(key)) throw new DuplicateEmailError('Email already registered');
    const salt = crypto.randomBytes(16);
    const hash = await new Promise((res, rej) =>
      crypto.scrypt(password, salt, 64, (e, k) => (e ? rej(e) : res(k))));
    // Re-check after async hashing to avoid a race between concurrent requests.
    if (this.users.has(key)) throw new DuplicateEmailError('Email already registered');
    const user = {
      id: crypto.randomUUID(),
      firstName, lastName, email: key,
      passwordHash: `${salt.toString('hex')}:${hash.toString('hex')}`,
      createdAt: new Date().toISOString(),
    };
    this.users.set(key, user);
    return { id: user.id, firstName, lastName, email: key };
  }

  findByEmail(email) {
    return this.users.get(email.toLowerCase());
  }
}

module.exports = { UserStore, DuplicateEmailError };
