'use strict';

const LOGIN_PATH = '/login';

// Returns a handler for the routes that require a valid session. It returns true
// when it has answered the request. Add new protected routes to the table below.
function createProtectedRoutes({ sessionManager, store, send, sendPage }) {
  const redirectToLogin = (res) => {
    res.writeHead(302, { Location: LOGIN_PATH, 'Cache-Control': 'no-store' });
    res.end();
  };
  // API clients get a 401, which the dashboard script turns into a redirect to the login page.
  const unauthorized = (res) => send(res, 401, { message: 'Please log in to continue.' });

  const routes = new Map([
    ['GET /dashboard', { reject: redirectToLogin, handle: (res) => sendPage(res, 'dashboard.html') }],
    ['GET /api/me', { reject: unauthorized, handle: (res, user) => send(res, 200, { user }) }],
  ]);

  return (req, res) => {
    const route = routes.get(`${req.method} ${req.url}`);
    if (!route) return false;
    const session = sessionManager.getSession(req);
    const user = session && store.getPublicByEmail(session.email);
    if (user) route.handle(res, user);
    else route.reject(res);
    return true;
  };
}

module.exports = { createProtectedRoutes };
