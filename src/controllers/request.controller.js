const { executeExternalRequest } = require('../services/request.service');
const { HttpError } = require('../utils/validateUrl');

/**
 * Handles POST /api/request
 * Validates the incoming payload and delegates execution to request.service.js.
 */
async function proxyRequest(req, res, next) {
  try {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      throw new HttpError(400, 'Request body must be a JSON object.');
    }

    const { url, method, headers, params, body } = req.body;

    const result = await executeExternalRequest({
      url,
      method,
      headers,
      params,
      body,
    });

    return res.status(200).json(result);
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  proxyRequest,
};
