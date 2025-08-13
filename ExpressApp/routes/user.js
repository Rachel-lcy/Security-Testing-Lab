import { Router } from 'express';
import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import User from '../models/User.js';

const router = Router();

// Helper: basic field validation
function requireFields(obj, fields) {
  for (const f of fields) {
    if (!obj?.[f]) return `Missing field: ${f}`;
  }
  return null;
}

// POST /user/register
router.post('/register', async (req, res) => {
  console.log('*** REGISTER NEW USER - START ***');
  const { name, username, password, role, department } = req.body;

  const err = requireFields(req.body, ['name', 'username', 'password']);
  if (err) return res.status(400).json({ message: err });
  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ message: 'Password must be at least 8 characters' });
  }

  try {
    // Ensure username is unique
    const exists = await User.findOne({ username });
    if (exists) return res.status(409).json({ message: 'Username already exists' });

    // Hash password
    const hashPassword = await argon2.hash(password);

    // Generate simple userId (could be replaced by DB id)
    const userId = `${Date.now().toString().slice(7)}${Math.floor(Math.random() * 1000)}`;

    const newUser = new User({ name, username, userId, hashPassword, role, department });
    const result = await newUser.save();

    console.log(`Save successful: ${result._id}`);
    res.status(201).json({
      message: 'User created',
      user: {
        name: result.name,
        username: result.username,
        userId: result.userId,
        role: result.role,
        department: result.department
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** REGISTER NEW USER - END ***');
  }
});

// POST /user/login
router.post('/login', async (req, res) => {
  console.log('*** LOGIN USER - START ***');
  try {
    const { username, password } = req.body;
    const missing = requireFields(req.body, ['username', 'password']);
    if (missing) return res.status(400).json({ message: missing });

    const user = await User.findOne({ username });
    if (!user) {
      console.log('No user found');
      return res.status(401).json({ message: 'Invalid username or password' });
    }

    // FIX: must await argon2.verify
    const isPasswordValid = await argon2.verify(user.hashPassword, password);
    if (!isPasswordValid) {
      console.log('Invalid password');
      return res.status(401).json({ message: 'Invalid username or password' });
    }

    const jwtToken = jwt.sign(
      {
        userId: user.userId,
        username: user.username,
        department: user.department,
        role: user.role
      },
      process.env.JWT_SECRET,
      { expiresIn: '1h' }
    );

    res.status(200).json({
      message: 'Login successful',
      authToken: jwtToken,
      username: user.username,
      name: user.name,
      role: user.role,
      department: user.department,
      id: user.userId
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Internal server error' });
  } finally {
    console.log('*** LOGIN USER - END ***');
  }
});

export default router;
