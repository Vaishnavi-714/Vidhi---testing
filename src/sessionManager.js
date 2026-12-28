'use strict';
const { SessionStore } = require('./sessionStore');

const SESSION_COOKIE = 'sid';

// Ties session records (SessionStore) to the browser's session cookie.
class SessionManager {
  constructor(sessions = new SessionStore()) {
    this.sessions = sessions;
  }

  getToken(req) {
    for (const part of (req.headers.cookie || '').split(';')) {
      const [name, value] = part.trim().split('=');
      if (name === SESSION_COOKIE) return value;
    }
    return undefined;
  }

  // Returns the live session for the request, or undefined if missing, unknown or expired.
  getSession(req) {
    return this.sessions.get(this.getToken(req));
  }

  // Replaces any existing session with a new one; returns the response headers to send.
  login(req, email) {
    this.sessions.destroy(this.getToken(req));
    const token = this.sessions.create(email);
    return { 'Set-Cookie': this.cookie(req, token, Math.floor(this.sessions.ttlMs / 1000)) };
  }

  // Invalidates the session on the server, so a copied token stops working too.
  // Returns the response headers to send. The cookie is only cleared when the request
  // carried one: SameSite=Strict withholds it from cross-site posts, which therefore
  // cannot log the user out.
  logout(req) {
    const token = this.getToken(req);
    if (token === undefined) return {};
    this.sessions.destroy(token);
    return { 'Set-Cookie': this.cookie(req, '', 0) };
  }

  cookie(req, token, maxAgeSeconds) {
    const secure = req.socket.encrypted || process.env.NODE_ENV === 'production' ? '; Secure' : '';
    return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}${secure}`;
  }
}

module.exports = { SessionManager };
