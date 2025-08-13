import express from 'express';
import http from 'http';
import mongoose from 'mongoose';
import { config as dotenv } from 'dotenv';
import cors from 'cors';

import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import compression from 'compression';
import hpp from 'hpp';

import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

import userRouter from './routes/user.js';
import fileRouter from './routes/file.js';
import commentRouter from './routes/comment.js';

dotenv();

const app = express();
const server = http.createServer(app);
const PORT = process.env.PORT || 3000;

/* Strict CSP for backend responses (no 'unsafe-inline') */
const CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'"
].join('; ');

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/* ---------------- Security baseline ---------------- */
app.disable('x-powered-by');
app.use(helmet());
app.use(helmet.frameguard({ action: 'deny' })); // X-Frame-Options: DENY
app.use(
  helmet.contentSecurityPolicy({
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      "base-uri": ["'self'"],
      "form-action": ["'self'"],
      "script-src": ["'self'"],
      "style-src": ["'self'"],
      "img-src": ["'self'", "data:"],
      "font-src": ["'self'", "data:"],
      "connect-src": ["'self'"],
      "object-src": ["'none'"],
      "frame-ancestors": ["'none'"]
    }
  })
);

// Hard 404 for scanner-probed VCS dirs (must be BEFORE routes/static/SPA)
app.all(/^\/_darcs(\/.*)?$/i, (req, res) => res.status(404).end());
app.all(/^\/BitKeeper(\/.*)?$/i, (req, res) => res.status(404).end());
app.all(/^\/(RCS|SCCS)(\/.*)?$/i, (req, res) => res.status(404).end());

// Enforce headers on every response (covers static, 404, errors)
app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});

/* ---------------- Body parsers ---------------- */
app.use(compression());
app.use(express.json({ limit: '200kb' }));
app.use(express.urlencoded({ extended: true, limit: '200kb' }));

/* Mongo-style key sanitizer (Express v5 safe):
   Recursively rename keys starting with "$" or containing ".". */
function sanitizeObject(obj) {
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) { obj.forEach(sanitizeObject); return; }
  for (const key of Object.keys(obj)) {
    const val = obj[key];
    const bad = key.startsWith('$') || key.includes('.');
    if (bad) {
      const cleanKey = key.replace(/^\$+/g, '').replace(/\./g, '_') || 'key';
      if (obj[cleanKey] === undefined) obj[cleanKey] = val;
      delete obj[key];
    }
    sanitizeObject(val);
  }
}
app.use((req, _res, next) => {
  try { sanitizeObject(req.body); } catch {}
  try { sanitizeObject(req.params); } catch {}
  try { sanitizeObject(req.query); } catch {}
  next();
});

/* Parameter pollution guard */
app.use(hpp());

/* ---- Global blocker for hidden/repo/backup paths (MUST run before routes/static) ---- */
app.use((req, res, next) => {
  // Normalize to pathname only (avoid querystring affecting regex)
  let pathname = req.originalUrl || req.url || '';
  try { pathname = new URL(pathname, 'http://localhost').pathname; } catch {}

  // VCS & hidden folders
  if (/^\/(_darcs|BitKeeper|RCS|SCCS)(\/|$)/i.test(pathname)) return res.status(404).end();
  if (/\/\.(git|svn|hg)(\/|$)/i.test(pathname)) return res.status(404).end();
  if (/\/(CVS|\.bzr|\.hg)(\/|$)/i.test(pathname)) return res.status(404).end();

  // macOS / dotfiles / backups / temp / archives
  if (/\/\.DS_Store$/i.test(pathname)) return res.status(404).end();
  if (/(~$)|\.(env|log|bak|old|backup|swp|tmp|zip|tar|gz|7z)$/i.test(pathname)) return res.status(404).end();

  // common probe paths
  if (/^\/(server-status|phpinfo|backup|config)(\/|$)/i.test(pathname)) return res.status(404).end();
  if (/\/_vti_bin(\/|$)/i.test(pathname)) return res.status(404).end();

  next();
});

/* ---------------- CORS (allow dev frontend) ---------------- */
const corsOptions = {
  origin: process.env.FRONTEND_ORIGIN || 'http://localhost:5173',
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: false,
  optionsSuccessStatus: 204
};
app.use(cors(corsOptions));

/* ---------------- Rate limit ---------------- */
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false
});
app.use(['/user', '/file', '/comment'], apiLimiter);

/* ---------------- API routes ---------------- */
app.use('/user', userRouter);
app.use('/file', fileRouter);
app.use('/comment', commentRouter);

/* ---------------- Serve React build (optional) ---------------- */
const distPath = path.resolve(__dirname, '../UploadBox/dist');
if (fs.existsSync(distPath)) {
  // Static files with security headers, deny dotfiles
  app.use(express.static(distPath, {
    dotfiles: 'deny',
    setHeaders: (res) => {
      res.setHeader('Content-Security-Policy', CSP);
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('X-Content-Type-Options', 'nosniff');
    }
  }));

  // Extra denies (defense in depth; global blocker already handles these)
  const deny = (_req, res) => res.status(404).end();
  app.get(/\/\.(git|svn|hg)(\/|$)/i, deny);
  app.get(/\.(env|log|bak|old|backup|swp|tmp|zip|tar|gz|7z)$/i, deny);
  app.get(/\/\.DS_Store$/i, deny);
  app.get(/^\/(server-status|phpinfo|backup|config)(\/|$)/i, deny);
  app.get(/\/_vti_bin(\/|$)/i, deny);
  app.get(/\/(CVS|\.bzr|\.hg)(\/|$)/i, deny);
  app.get(/^\/(robots\.txt|sitemap(\.xml)?)(\/|$)/i, deny);
  app.get(/^\/_darcs(\/|$)/i, deny);
  app.get(/^\/BitKeeper(\/|$)/i, deny);

  // SPA fallback (Express v5: use regex, not '*')
  app.get(/.*/, (req, res) => res.sendFile(path.join(distPath, 'index.html')));
}

/* ---------------- Error handler ---------------- */
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: 'Internal Server Error' });
});

/* ---------------- DB & server ---------------- */
console.log('Connecting to MongoDB...');
mongoose
  .connect(`${process.env.DB_URL}/${process.env.DATABASE_NAME}`)
  .then(() => {
    server.listen(PORT, () => {
      console.log(`server started at port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Mongo connection error:', err.message);
    process.exit(1);
  });
