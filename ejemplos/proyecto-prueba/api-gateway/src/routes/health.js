const express = require('express');

const router = express.Router();
const startedAt = new Date();

router.get('/', (req, res) => {
  res.json({ status: 'UP', since: startedAt.toISOString() });
});

module.exports = router;
