const express = require('express');
const axios = require('axios');

const router = express.Router();

// Devuelve el título y la imagen de una página para mostrar la vista previa de un enlace
router.get('/', async (req, res) => {
  const target = req.query.link;
  if (!target) {
    return res.status(400).json({ message: 'Falta el parámetro link' });
  }
  try {
    const page = await axios.get(target, { timeout: 4000 });
    const title = /<title>([^<]*)<\/title>/i.exec(page.data);
    res.json({ link: target, title: title ? title[1] : null });
  } catch (err) {
    res.status(502).json({ message: 'No se pudo obtener la vista previa' });
  }
});

module.exports = router;
