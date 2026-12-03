const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { AUTH_COOKIE_NAME } = require('../middleware/auth.middleware');
const { HttpError } = require('../utils/validateUrl');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Generates a signed JWT for the given user ID.
 * @param {string} userId
 * @returns {string}
 */
function signToken(userId) {
  const jwtSecret = process.env.JWT_SECRET;
  if (!jwtSecret) {
    throw new HttpError(500, 'Authentication configuration error.');
  }

  return jwt.sign({ id: userId }, jwtSecret, {
    expiresIn: process.env.JWT_EXPIRES_IN || '7d',
  });
}

/**
 * Returns cookie options configured for development and production.
 */
function getCookieOptions() {
  const isProduction = process.env.NODE_ENV === 'production';

  return {
    httpOnly: true,
    secure: isProduction,
    sameSite: isProduction ? 'none' : 'lax',
    maxAge: SEVEN_DAYS_MS,
    path: '/',
  };
}

/**
 * Formats user document consistently for API responses.
 * @param {import('../models/User')} user
 */
function formatUserResponse(user) {
  return {
    id: user._id,
    name: user.name,
    email: user.email,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
}

/**
 * POST /api/auth/register
 */
async function register(req, res, next) {
  try {
    const { name, email, password } = req.body || {};

    if (typeof name !== 'string' || name.trim().length < 2) {
      throw new HttpError(400, 'Name must be at least 2 characters long.');
    }

    if (typeof email !== 'string' || !EMAIL_REGEX.test(email.trim())) {
      throw new HttpError(400, 'Please provide a valid email address.');
    }

    if (typeof password !== 'string' || password.length < 8) {
      throw new HttpError(400, 'Password must be at least 8 characters long.');
    }

    const normalizedEmail = email.trim().toLowerCase();

    const existingUser = await User.findOne({ email: normalizedEmail });
    if (existingUser) {
      throw new HttpError(409, 'An account with this email already exists.');
    }

    const user = await User.create({
      name: name.trim(),
      email: normalizedEmail,
      password,
    });

    const token = signToken(user._id.toString());
    res.cookie(AUTH_COOKIE_NAME, token, getCookieOptions());

    return res.status(201).json({
      authenticated: true,
      message: 'User registered successfully.',
      user: formatUserResponse(user),
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * POST /api/auth/login
 */
async function login(req, res, next) {
  try {
    const { email, password } = req.body || {};

    if (
      typeof email !== 'string' ||
      !EMAIL_REGEX.test(email.trim()) ||
      typeof password !== 'string' ||
      password.length === 0
    ) {
      throw new HttpError(400, 'Please provide a valid email and password.');
    }

    const normalizedEmail = email.trim().toLowerCase();

    // Explicitly select password since User schema sets select: false
    const user = await User.findOne({ email: normalizedEmail }).select('+password');
    if (!user || !(await user.comparePassword(password))) {
      throw new HttpError(401, 'Invalid email or password.');
    }

    const token = signToken(user._id.toString());
    res.cookie(AUTH_COOKIE_NAME, token, getCookieOptions());

    return res.status(200).json({
      authenticated: true,
      message: 'Logged in successfully.',
      user: formatUserResponse(user),
    });
  } catch (err) {
    return next(err);
  }
}

/**
 * GET /api/auth/me
 */
async function getCurrentUser(req, res) {
  return res.status(200).json({
    authenticated: true,
    user: formatUserResponse(req.user),
  });
}

/**
 * POST /api/auth/logout
 */
async function logout(req, res) {
  const { maxAge, ...clearOptions } = getCookieOptions();
  res.clearCookie(AUTH_COOKIE_NAME, clearOptions);

  return res.status(200).json({
    authenticated: false,
    message: 'Logged out successfully.',
  });
}

module.exports = {
  register,
  login,
  getCurrentUser,
  logout,
};
