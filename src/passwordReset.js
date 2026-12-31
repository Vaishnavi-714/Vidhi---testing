'use strict';
const crypto = require('crypto');

const DEFAULT_TTL_MS = 15 * 60 * 1000;
const DEFAULT_COOLDOWN_MS = 60 * 1000;
// Dead tokens are remembered this long so users are told why their link failed.
const RETENTION_MS = 24 * 60 * 60 * 1000;

const TOKEN_ERRORS = {
  invalid: 'This password reset link is invalid. Please request a new one.',
  expired: 'This password reset link has expired. Please request a new one.',
  used: 'This password reset link has already been used. Please request a new one.',
};

class ResetTokenError extends Error {
  constructor(reason) {
    super(TOKEN_ERRORS[reason]);
    this.reason = reason;
  }
}

// Only token hashes are stored, so a leaked store cannot be used to reset passwords.
const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

// No email provider is configured. Outside production the message is printed
// so the flow can be tried locally; in production nothing secret is logged.
const consoleMailer = {
  async send({ to, subject, text }) {
    if (process.env.NODE_ENV === 'production') throw new Error('No email provider is configured.');
    console.log(`\n--- Email to ${to} ---\n${subject}\n\n${text}\n---\n`);
  },
};

class PasswordResetService {
  constructor({
    users,
    sessions,
    mailer = consoleMailer,
    // Never build this from the request's Host header: an attacker could point the link elsewhere.
    baseUrl = process.env.APP_BASE_URL || `http://localhost:${process.env.PORT || 3000}`,
    ttlMs = DEFAULT_TTL_MS,
    cooldownMs = DEFAULT_COOLDOWN_MS,
    now = Date.now,
  }) {
    Object.assign(this, { users, sessions, mailer, ttlMs, cooldownMs, now });
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.tokens = new Map(); // token hash -> { email, createdAt, expiresAt, used }
  }

  // Emails a reset link if the account exists. Resolves the same way either way,
  // without waiting for delivery, so callers cannot probe for registered emails.
  requestReset(email) {
    this.prune();
    const user = this.users.findByEmail(email);
    if (!user) return;
    for (const record of this.tokens.values()) {
      if (record.email === user.email && !record.used && this.now() - record.createdAt < this.cooldownMs) return;
    }
    this.revoke(user.email);

    const token = crypto.randomBytes(32).toString('hex');
    const key = hashToken(token);
    const createdAt = this.now();
    this.tokens.set(key, { email: user.email, createdAt, expiresAt: createdAt + this.ttlMs, used: false });

    // The token goes in the URL fragment, which is not sent to servers or in Referer headers.
    this.deliver({
      to: user.email,
      subject: 'Reset your password',
      text: `Use this link to reset your password:\n${this.baseUrl}/reset-password#token=${token}\n\n`
        + `It expires in ${Math.round(this.ttlMs / 60000)} minutes and can be used once.\n`
        + 'If you did not ask for this, you can ignore this email.',
    }, () => this.tokens.delete(key)); // Lets the user retry immediately.
  }

  // Throws ResetTokenError unless the token can still be used.
  verifyToken(token) {
    const record = typeof token === 'string' ? this.tokens.get(hashToken(token)) : undefined;
    if (!record) throw new ResetTokenError('invalid');
    if (record.used) throw new ResetTokenError('used');
    if (record.expiresAt <= this.now()) throw new ResetTokenError('expired');
    return record;
  }

  // The caller must validate newPassword against the password policy first.
  async resetPassword(token, newPassword) {
    const record = this.verifyToken(token);
    record.used = true; // Claimed before any await, so concurrent requests cannot reuse it.
    try {
      await this.users.updatePassword(record.email, newPassword);
    } catch (e) {
      record.used = false;
      throw e;
    }
    this.revoke(record.email);
    this.sessions.destroyAllFor(record.email);
    this.deliver({
      to: record.email,
      subject: 'Your password was changed',
      text: 'Your password has been reset. If you did not do this, reset it again now and contact support.',
    });
  }

  // Removes unused tokens for an account. Used ones stay so reuse is reported as such.
  revoke(email) {
    for (const [key, record] of this.tokens) {
      if (record.email === email && !record.used) this.tokens.delete(key);
    }
  }

  prune() {
    for (const [key, record] of this.tokens) {
      if (record.expiresAt + RETENTION_MS <= this.now()) this.tokens.delete(key);
    }
  }

  deliver(message, onFailure = () => {}) {
    Promise.resolve()
      .then(() => this.mailer.send(message))
      .catch((e) => {
        onFailure();
        console.error(`Failed to send "${message.subject}" email: ${e.message}`);
      });
  }
}

module.exports = { PasswordResetService, ResetTokenError };
