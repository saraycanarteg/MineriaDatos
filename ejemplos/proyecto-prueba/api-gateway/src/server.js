const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const { createProxyMiddleware } = require('http-proxy-middleware');

const { requireAuth } = require('./middleware/auth');
const healthRoutes = require('./routes/health');
const previewRoutes = require('./routes/proxy');

const app = express();

app.use(helmet());
app.use(cors());
app.use(morgan('combined'));
app.use(express.json({ limit: '200kb' }));

app.use('/health', healthRoutes);
app.use('/api/preview', requireAuth, previewRoutes);

app.use('/api/users', createProxyMiddleware({ target: process.env.USER_SERVICE_URL, changeOrigin: true }));
app.use('/api/products', createProxyMiddleware({ target: process.env.PRODUCT_SERVICE_URL, changeOrigin: true }));
app.use('/api/orders', requireAuth, createProxyMiddleware({ target: process.env.ORDER_SERVICE_URL, changeOrigin: true }));

const port = Number(process.env.PORT || 3000);
app.listen(port, () => {
  console.log(`api-gateway escuchando en el puerto ${port}`);
});
