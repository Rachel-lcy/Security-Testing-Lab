import { Router } from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';

import File from '../models/File.js';
import validateJWT from '../middleware/validateToken.js';
import canAccessFile from '../middleware/authorization.js';

const router = Router();

// Require JWT on all file routes
router.use(validateJWT);

// Allowed MIME types (NO SVG)
const ALLOWED_MIME = new Set([
  'image/jpeg',
  'image/png',
  'application/pdf'
]);

// Sanitize filename (avoid weird characters)
function sanitizeFileName(name) {
  return name.replace(/[^a-zA-Z0-9._-]/g, '_');
}

// Multer storage with random filenames and size limit
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(process.cwd(), 'uploads');
    fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const base = crypto.randomBytes(8).toString('hex');
    cb(null, `${Date.now()}-${base}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
  fileFilter: (req, file, cb) => {
    if (!ALLOWED_MIME.has(file.mimetype)) return cb(new Error('Invalid file type'));
    cb(null, true);
  }
});

// POST /file  (upload)
router.post('/', upload.single('file'), async (req, res) => {
  console.log('*** FILE UPLOAD - START ***');

  try {
    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });

    const safeOriginal = sanitizeFileName(req.file.originalname);

    const file = new File({
      filename: safeOriginal,
      path: req.file.path,           // absolute/relative path under ./uploads
      uploadedBy: req.user.username,
      department: req.user.department
    });

    await file.save();

    res.status(201).json({
      message: 'File uploaded',
      file: {
        id: file._id,
        filename: file.filename,
        uploadedBy: file.uploadedBy,
        department: file.department
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** FILE UPLOAD - END ***');
  }
});

// GET /file/:id (download securely)
router.get('/:id', async (req, res) => {
  console.log('*** FIND FILE - START ***');
  try {
    const file = await File.findById(req.params.id);
    if (!file) return res.status(404).json({ message: 'Not found' });

    if (!canAccessFile(req.user, file)) {
      console.log('File access denied');
      return res.status(403).json({ message: 'Access denied' });
    }

    // Resolve absolute path and ensure it stays under ./uploads
    const uploadsRoot = path.resolve(process.cwd(), 'uploads') + path.sep;
    const absolute = path.resolve(file.path);
    if (!absolute.startsWith(uploadsRoot)) {
      return res.status(400).json({ message: 'Invalid file path' });
    }

    // Force download to prevent inline execution, add nosniff
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.download(absolute, file.filename); // sets Content-Disposition: attachment
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** FIND FILE - END ***');
  }
});

// GET /file  (list)
router.get('/', async (req, res) => {
  console.log('*** FIND ALL FILES - START ***');
  try {
    let files = [];
    if (req.user.role === 'admin') {
      files = await File.find({});
    } else {
      files = await File.find({ department: req.user.department });
    }

    res.status(200).json({ files_data: files });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** FIND ALL FILES - END ***');
  }
});

export default router;
