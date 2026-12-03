const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { HttpError } = require('../utils/validateUrl');

const AUTH_COOKIE_NAME = 'token';

/**
 * Parses a raw Cookie header string into a key-value object.
 * @param {string | undefined} cookieHeader
 * @returns {Record<string, string>}
 */
function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) {
    return cookies;
  }

  for (const part of cookieHeader.split(';')) {
    const separatorIndex = part.indexOf('=');
    if (separatorIndex === -1) {
      continue;
    }

    const key = part.slice(0, separatorIndex).trim();
    const value = part.slice(separatorIndex + 1).trim();

    if (key) {
      try {
        cookies[key] = decodeURIComponent(value);
      } catch {
        cookies[key] = value;
      }
    }
  }

  return cookies;
}

/**
 * Protects routes by verifying the JWT stored in the HttpOnly cookie
 * and attaching the authenticated user to req.user.
 */
async function protect(req, res, next) {
  try {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[AUTH_COOKIE_NAME];

    if (!token) {
      throw new HttpError(401, 'Authentication required. Please log in.');
    }

    const jwtSecret = process.env.JWT_SECRET;
    if (!jwtSecret) {
      throw new HttpError(500, 'Authentication configuration error.');
    }

    let decoded;
    try {
      decoded = jwt.verify(token, jwtSecret);
    } catch {
      throw new HttpError(401, 'Invalid or expired authentication token.');
    }

    const user = await User.findById(decoded.id);
    if (!user) {
      throw new HttpError(401, 'User associated with this token no longer exists.');
    }

    req.user = user;
    return next();
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  AUTH_COOKIE_NAME,
  protect,
};
