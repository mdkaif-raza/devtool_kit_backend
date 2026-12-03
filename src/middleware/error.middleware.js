/**
 * Centralized error-handling middleware.
 * Ensures internal stack traces and sensitive details are never leaked.
 */
function errorMiddleware(err, req, res, next) {
  // Handle malformed JSON payloads from express.json()
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({
      error: 'Invalid JSON in request body.',
    });
  }

  // Handle oversized request payloads from express.json()
  if (err.type === 'entity.too.large' || err.status === 413) {
    return res.status(413).json({
      error: 'Request payload is too large.',
    });
  }

  // Handle Mongoose duplicate key error (e.g., unique email race condition)
  if (err.code === 11000) {
    return res.status(409).json({
      error: 'An account with this email already exists.',
    });
  }

  // Handle Mongoose schema validation errors
  if (err.name === 'ValidationError') {
    const firstMessage = Object.values(err.errors || {})[0]?.message || 'Validation failed.';
    return res.status(400).json({
      error: firstMessage,
    });
  }

  const statusCode = err.statusCode || err.status || 500;
  const isServerError = statusCode >= 500;

  if (isServerError && process.env.NODE_ENV !== 'production') {
    console.error('[Error]', err.message);
  }

  const message =
    statusCode === 500
      ? 'An unexpected internal server error occurred.'
      : err.message || 'Request failed.';

  return res.status(statusCode).json({
    error: message,
  });
}

/**
 * 404 handler for unknown routes.
 */
function notFoundMiddleware(req, res) {
  return res.status(404).json({
    error: `Route ${req.method} ${req.originalUrl} not found.`,
  });
}

module.exports = {
  errorMiddleware,
  notFoundMiddleware,
};
