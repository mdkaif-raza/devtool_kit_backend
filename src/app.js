const express = require('express');
const cors = require('cors');
const requestRoutes = require('./routes/request.routes');
const authRoutes = require('./routes/auth.routes');
const { HttpError } = require('./utils/validateUrl');
const {
  errorMiddleware,
  notFoundMiddleware,
} = require('./middleware/error.middleware');

const app = express();

// Trust first proxy only when explicitly enabled (e.g. behind Render, Railway, Nginx)
if (process.env.TRUST_PROXY === 'true') {
  app.set('trust proxy', 1);
}

// Configure CORS from environment variable (supports comma-separated origins)
const allowedOrigins = (process.env.CORS_ORIGIN || 'https://devtoolkit-nu.vercel.app')
  .split(',')
  .map((origin) => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      // Allow requests with no Origin header (e.g. Postman, Thunder Client, curl)
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new HttpError(403, 'Origin not allowed by CORS.'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'OPTIONS'],
  })
);

// Limit incoming JSON request payload size
app.use(express.json({ limit: '100kb' }));

/**
 * Simple in-memory rate limiter for /api/request.
 * Limits each client IP to RATE_LIMIT_MAX requests per RATE_LIMIT_WINDOW_MS.
 */
const rateLimitStore = new Map();
const RATE_LIMIT_WINDOW_MS = Number(process.env.RATE_LIMIT_WINDOW_MS) || 60000;
const RATE_LIMIT_MAX = Number(process.env.RATE_LIMIT_MAX) || 60;

// Periodically prune expired entries to prevent memory growth
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of rateLimitStore.entries()) {
    if (now > entry.resetAt) {
      rateLimitStore.delete(ip);
    }
  }
}, RATE_LIMIT_WINDOW_MS).unref();

function rateLimiter(req, res, next) {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  let entry = rateLimitStore.get(clientIp);

  if (!entry || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
    rateLimitStore.set(clientIp, entry);
  }

  entry.count += 1;

  if (entry.count > RATE_LIMIT_MAX) {
    const retryAfterSeconds = Math.ceil((entry.resetAt - now) / 1000);
    res.set('Retry-After', String(Math.max(retryAfterSeconds, 1)));
    return res.status(429).json({
      success: false,
      error: 'Too many requests. Please try again later.',
    });
  }

  return next();
}

// Health check endpoint
app.get('/health', (req, res) => {
  res.status(200).json({
    success: true,
    status: 'ok',
    uptime: Math.floor(process.uptime()),
  });
});

// API routes
app.use('/api/auth', authRoutes);
app.use('/api', rateLimiter, requestRoutes);

// 404 & centralized error handling
app.use(notFoundMiddleware);
app.use(errorMiddleware);

module.exports = app;
