const express = require('express');
const { proxyRequest } = require('../controllers/request.controller');

const router = express.Router();

router.post('/request', proxyRequest);

module.exports = router;
