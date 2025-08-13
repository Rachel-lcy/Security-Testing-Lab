import { Router } from 'express';
import validateJWT from '../middleware/validateToken.js';
import Comment from '../models/Comment.js';

const router = Router();

router.use(validateJWT);

// Simple sanitization to reduce risk if UI forgets to escape
const sanitize = (s) => String(s ?? '').replace(/[<>]/g, '');

router.post('/', async (req, res) => {
  console.log('*** POST COMMENT - START ***');
  try {
    const user = req.user;
    const { username, commenttxt } = req.body;

    if (!username || !commenttxt) {
      return res.status(400).json({ message: 'username and commenttxt are required' });
    }
    if (user.username !== username) {
      console.log('Token mismatch');
      return res.status(401).json({ message: 'Token mismatch' });
    }

    const text = sanitize(commenttxt).slice(0, 2000); // length cap

    const newComment = new Comment({ user: username, text });
    await newComment.save();

    res.status(201).json({
      message: 'Comment saved',
      comment: { user: username, text }
    });
  } catch (e) {
    console.error('Error while saving comment', e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** POST COMMENT - END ***');
  }
});

router.get('/', async (req, res) => {
  console.log('*** FIND ALL COMMENTS - START ***');
  try {
    const comments = await Comment.find({});
    res.status(200).json({ comment_list: comments });
  } catch (e) {
    console.error('Error while getting comments', e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** FIND ALL COMMENTS - END ***');
  }
});

export default router;
