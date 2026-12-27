'use strict';
const crypto = require('crypto');

class DuplicateEmailError extends Error {}

const scrypt = (password, salt) => new Promise((res, rej) =>
  crypto.scrypt(password, salt, 64, (e, k) => (e ? rej(e) : res(k))));

const publicUser = ({ id, firstName, lastName, email }) => ({ id, firstName, lastName, email });

// Compared against when the email is unknown, so both failures take similar time.
const DUMMY_HASH = `${'0'.repeat(32)}:${'0'.repeat(128)}`;

// In-memory user store (swap for a database in production).
class UserStore {
  constructor() {
    this.users = new Map(); // email -> user
  }

  async create({ firstName, lastName, email, password }) {
    const key = email.toLowerCase();
    if (this.users.has(key)) throw new DuplicateEmailError('Email already registered');
    const salt = crypto.randomBytes(16);
    const hash = await scrypt(password, salt);
    // Re-check after async hashing to avoid a race between concurrent requests.
    if (this.users.has(key)) throw new DuplicateEmailError('Email already registered');
    const user = {
      id: crypto.randomUUID(),
      firstName, lastName, email: key,
      passwordHash: `${salt.toString('hex')}:${hash.toString('hex')}`,
      createdAt: new Date().toISOString(),
    };
    this.users.set(key, user);
    return publicUser(user);
  }

  // Returns the public user when the credentials match, otherwise null.
  async verifyCredentials(email, password) {
    const user = this.findByEmail(email);
    const [salt, hash] = (user ? user.passwordHash : DUMMY_HASH).split(':');
    const actual = await scrypt(password, Buffer.from(salt, 'hex'));
    const matches = crypto.timingSafeEqual(actual, Buffer.from(hash, 'hex'));
    return user && matches ? publicUser(user) : null;
  }

  getPublicByEmail(email) {
    const user = this.findByEmail(email);
    return user ? publicUser(user) : null;
  }

  findByEmail(email) {
    return this.users.get(email.toLowerCase());
  }
}

module.exports = { UserStore, DuplicateEmailError };
