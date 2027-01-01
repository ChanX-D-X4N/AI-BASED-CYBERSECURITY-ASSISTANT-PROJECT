const app = require('../backend/server');

module.exports = (req, res) => {
  const route = req.query.path;
  if (typeof route !== 'string' || route.split('/').includes('..')) {
    return res.status(404).json({ error: 'API route not found.' });
  }
  req.url = `/api/${route}`;
  return app(req, res);
};
