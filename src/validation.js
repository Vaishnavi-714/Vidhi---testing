'use strict';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validatePassword(password) {
  const errors = [];
  if (typeof password !== 'string' || password.length < 8) errors.push('Password must be at least 8 characters long.');
  if (typeof password === 'string') {
    if (!/[A-Z]/.test(password)) errors.push('Password must contain an uppercase letter.');
    if (!/[a-z]/.test(password)) errors.push('Password must contain a lowercase letter.');
    if (!/[0-9]/.test(password)) errors.push('Password must contain a digit.');
    if (!/[^A-Za-z0-9]/.test(password)) errors.push('Password must contain a special character.');
  }
  return errors;
}

// Returns { errors: {field: message}, values } for registration input.
function validateRegistration(input) {
  const body = input && typeof input === 'object' ? input : {};
  const str = (v) => (typeof v === 'string' ? v.trim() : '');
  const values = {
    firstName: str(body.firstName),
    lastName: str(body.lastName),
    email: str(body.email).toLowerCase(),
    password: typeof body.password === 'string' ? body.password : '',
    confirmPassword: typeof body.confirmPassword === 'string' ? body.confirmPassword : '',
  };
  const errors = {};
  if (!values.firstName) errors.firstName = 'First name is required.';
  if (!values.lastName) errors.lastName = 'Last name is required.';
  if (!values.email) errors.email = 'Email is required.';
  else if (!EMAIL_RE.test(values.email)) errors.email = 'Email address is invalid.';
  if (!values.password) errors.password = 'Password is required.';
  else {
    const pe = validatePassword(values.password);
    if (pe.length) errors.password = pe.join(' ');
  }
  if (!values.confirmPassword) errors.confirmPassword = 'Please confirm your password.';
  else if (values.password && values.password !== values.confirmPassword) errors.confirmPassword = 'Passwords do not match.';
  return { errors, values };
}

// Login checks presence and format only; password strength rules apply at registration.
function validateLogin(input) {
  const body = input && typeof input === 'object' ? input : {};
  const values = {
    email: typeof body.email === 'string' ? body.email.trim().toLowerCase() : '',
    password: typeof body.password === 'string' ? body.password : '',
  };
  const errors = {};
  if (!values.email) errors.email = 'Email is required.';
  else if (!EMAIL_RE.test(values.email)) errors.email = 'Email address is invalid.';
  if (!values.password) errors.password = 'Password is required.';
  return { errors, values };
}

function validateResetRequest(input) {
  const body = input && typeof input === 'object' ? input : {};
  const values = { email: typeof body.email === 'string' ? body.email.trim().toLowerCase() : '' };
  const errors = {};
  if (!values.email) errors.email = 'Email is required.';
  else if (!EMAIL_RE.test(values.email)) errors.email = 'Email address is invalid.';
  return { errors, values };
}

function validateNewPassword(input) {
  const body = input && typeof input === 'object' ? input : {};
  const values = {
    password: typeof body.password === 'string' ? body.password : '',
    confirmPassword: typeof body.confirmPassword === 'string' ? body.confirmPassword : '',
  };
  const errors = {};
  if (!values.password) errors.password = 'Password is required.';
  else {
    const pe = validatePassword(values.password);
    if (pe.length) errors.password = pe.join(' ');
  }
  if (!values.confirmPassword) errors.confirmPassword = 'Please confirm your password.';
  else if (values.password && values.password !== values.confirmPassword) errors.confirmPassword = 'Passwords do not match.';
  return { errors, values };
}

module.exports = { validateRegistration, validateLogin, validatePassword, validateResetRequest, validateNewPassword };
