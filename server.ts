import 'dotenv/config';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { createApp } from './server/app.ts';

const PORT = Number(process.env.PORT) || 3000;
// The API includes active outbound TLS probes and mutable in-memory inventory.
// Bind to loopback by default; network exposure must be an explicit deployment decision
// behind an authenticated gateway and network egress controls.
const HOST = process.env.HOST?.trim() || '127.0.0.1';
const isProd = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = createApp({ rootDir: process.cwd() });

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use('/api/*', (_req, res) => {
      res.status(404).json({ error: 'API endpoint not found.' });
    });
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`QuantumShield Suite listening on http://${HOST}:${PORT} (${isProd ? 'production' : 'development'})`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start QuantumShield server:', err);
  process.exit(1);
});
