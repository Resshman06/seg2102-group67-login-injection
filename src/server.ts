import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import type { Db } from 'mongodb';
import { connect, isMain } from '../db/nosql/config.js';
import { attemptLogin, isLoginMode, LOGIN_MODES } from './auth/nosql/loginHandlers.js';

export function createApp(db: Db): Express {
  const app = express();
  app.use(express.json({ limit: '10kb' })); // JSON bodies keep nested objects -> operator injection surface

  app.get('/health', (_req, res) => res.json({ ok: true, modes: LOGIN_MODES }));

  app.post('/api/nosql/login/:mode', async (req: Request, res: Response) => {
    const mode = String(req.params.mode);
    if (!isLoginMode(mode)) {
      return res.status(404).json({ success: false, code: 'UNKNOWN_MODE', message: `mode must be one of ${LOGIN_MODES.join(', ')}` });
    }
    const result = await attemptLogin(db, mode, req.body);
    return res.status(result.status).json(result.body);
  });

  // malformed JSON etc.
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status = (err as { status?: number })?.status ?? 400;
    res.status(status >= 400 && status < 500 ? status : 400).json({ success: false, code: 'INVALID_INPUT', message: 'Malformed request' });
  });
  return app;
}

if (isMain(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  const { db } = await connect();
  createApp(db).listen(port, () => {
    console.log(`[server] listening on http://localhost:${port}`);
    console.log(`[server] try: curl -X POST localhost:${port}/api/nosql/login/vulnerable -H "Content-Type: application/json" -d "{\\"username\\":\\"admin\\",\\"password\\":{\\"$ne\\":null}}"`);
  });
}
