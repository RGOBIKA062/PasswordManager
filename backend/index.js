const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();

// Middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:5173',
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP, please try again later.'
});
app.use('/api/', limiter);

// Strict rate limiting for auth endpoints
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // limit each IP to 5 requests per windowMs
  message: 'Too many authentication attempts, please try again later.',
  skipSuccessfulRequests: true
});

// MongoDB Connection
const connectDB = async () => {
  try {
    const mongoURI = process.env.MONGODB_URI || 'mongodb://localhost:27017/password_manager';
    await mongoose.connect(mongoURI);
    console.log('MongoDB connected successfully');
  } catch (error) {
    console.error('MongoDB connection error:', error);
    process.exit(1);
  }
};

// User Schema
const userSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    match: [/^\w+([.-]?\w+)*@\w+([.-]?\w+)*(\.\w{2,3})+$/, 'Please enter a valid email']
  },
  password: {
    type: String,
    required: true,
    minlength: 8
  },
  masterPassword: {
    type: String,
    required: true,
    minlength: 8
  },
  isVerified: {
    type: Boolean,
    default: false
  },
  loginAttempts: {
    type: Number,
    default: 0
  },
  lockUntil: Date,
  createdAt: {
    type: Date,
    default: Date.now
  }
});

// Virtual for checking if account is locked
userSchema.virtual('isLocked').get(function() {
  return !!(this.lockUntil && this.lockUntil > Date.now());
});

// Pre-save middleware to hash passwords
userSchema.pre('save', async function(next) {
  if (!this.isModified('password') && !this.isModified('masterPassword')) return next();
  
  try {
    if (this.isModified('password')) {
      const salt = await bcrypt.genSalt(12);
      this.password = await bcrypt.hash(this.password, salt);
    }
    
    if (this.isModified('masterPassword')) {
      const salt = await bcrypt.genSalt(12);
      this.masterPassword = await bcrypt.hash(this.masterPassword, salt);
    }
    
    next();
  } catch (error) {
    next(error);
  }
});

// Method to compare password
userSchema.methods.comparePassword = async function(candidatePassword) {
  if (this.isLocked) {
    throw new Error('Account is locked due to too many failed login attempts');
  }
  
  const isMatch = await bcrypt.compare(candidatePassword, this.password);
  
  if (!isMatch) {
    this.loginAttempts += 1;
    
    // Lock account after 5 failed attempts for 2 hours
    if (this.loginAttempts >= 5) {
      this.lockUntil = Date.now() + 2 * 60 * 60 * 1000; // 2 hours
    }
    
    await this.save();
    throw new Error('Invalid password');
  }
  
  // Reset login attempts on successful login
  if (this.loginAttempts > 0) {
    this.loginAttempts = 0;
    this.lockUntil = undefined;
    await this.save();
  }
  
  return true;
};

// Method to compare master password
userSchema.methods.compareMasterPassword = async function(candidateMasterPassword) {
  return await bcrypt.compare(candidateMasterPassword, this.masterPassword);
};

// Method to generate JWT
userSchema.methods.generateAuthToken = function() {
  const payload = {
    userId: this._id,
    email: this.email
  };
  
  return jwt.sign(payload, process.env.JWT_SECRET || 'fallback_secret_key', {
    expiresIn: process.env.JWT_EXPIRES_IN || '24h'
  });
};

const User = mongoose.model('User', userSchema);

// Password Entry Schema
const passwordSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  website: {
    type: String,
    required: true,
    trim: true
  },
  username: {
    type: String,
    trim: true
  },
  email: {
    type: String,
    trim: true,
    lowercase: true
  },
  encryptedPassword: {
    type: String,
    required: true
  },
  iv: {
    type: String,
    required: true
  },
  notes: {
    type: String,
    maxlength: 1000
  },
  category: {
    type: String,
    enum: ['general', 'social', 'work', 'financial', 'entertainment', 'shopping', 'other'],
    default: 'general'
  },
  isFavorite: {
    type: Boolean,
    default: false
  },
  lastAccessed: {
    type: Date,
    default: Date.now
  },
  createdAt: {
    type: Date,
    default: Date.now
  },
  updatedAt: {
    type: Date,
    default: Date.now
  }
});

// Update the updatedAt field before saving
passwordSchema.pre('save', function(next) {
  this.updatedAt = Date.now();
  next();
});

// Index for better query performance
passwordSchema.index({ userId: 1, website: 1 });
passwordSchema.index({ userId: 1, category: 1 });

const Password = mongoose.model('Password', passwordSchema);

// Encryption utility functions
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || crypto.randomBytes(32);
const ALGORITHM = 'aes-256-gcm';

const encrypt = (text) => {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipher(ALGORITHM, ENCRYPTION_KEY);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return {
    encryptedData: encrypted,
    iv: iv.toString('hex')
  };
};

const decrypt = (encryptedData, iv) => {
  const decipher = crypto.createDecipher(ALGORITHM, ENCRYPTION_KEY);
  let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
};

// Auth Middleware
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ 
      success: false, 
      message: 'Access token required' 
    });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'fallback_secret_key');
    const user = await User.findById(decoded.userId);
    
    if (!user) {
      return res.status(401).json({ 
        success: false, 
        message: 'Invalid token' 
      });
    }
    
    req.user = user;
    next();
  } catch (error) {
    return res.status(403).json({ 
      success: false, 
      message: 'Invalid or expired token' 
    });
  }
};

// Master Password Middleware
const verifyMasterPassword = async (req, res, next) => {
  const { masterPassword } = req.body;
  
  if (!masterPassword) {
    return res.status(400).json({
      success: false,
      message: 'Master password is required'
    });
  }
  
  try {
    const isValidMasterPassword = await req.user.compareMasterPassword(masterPassword);
    
    if (!isValidMasterPassword) {
      return res.status(401).json({
        success: false,
        message: 'Invalid master password'
      });
    }
    
    next();
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error verifying master password'
    });
  }
};

// Routes

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    success: true, 
    message: 'Password Manager API is running',
    timestamp: new Date().toISOString()
  });
});

// User Registration
app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const { email, password, masterPassword } = req.body;

    // Validation
    if (!email || !password || !masterPassword) {
      return res.status(400).json({
        success: false,
        message: 'Email, password, and master password are required'
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: 'Password must be at least 8 characters long'
      });
    }

    if (masterPassword.length < 8) {
      return res.status(400).json({
        success: false,
        message: 'Master password must be at least 8 characters long'
      });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: 'User with this email already exists'
      });
    }

    // Create new user
    const user = new User({
      email,
      password,
      masterPassword,
      isVerified: true // For simplicity, auto-verify
    });

    await user.save();

    // Generate token
    const token = user.generateAuthToken();

    res.status(201).json({
      success: true,
      message: 'User registered successfully',
      data: {
        user: {
          id: user._id,
          email: user.email,
          createdAt: user.createdAt
        },
        token
      }
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({
      success: false,
      message: 'Error creating user account'
    });
  }
});

// User Login
app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { email, password, masterPassword } = req.body;

    // Validation
    if (!email || !password || !masterPassword) {
      return res.status(400).json({
        success: false,
        message: 'Email, password, and master password are required'
      });
    }

    // Find user
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Invalid credentials'
      });
    }

    // Check if account is locked
    if (user.isLocked) {
      return res.status(423).json({
        success: false,
        message: 'Account is locked due to too many failed login attempts. Please try again later.'
      });
    }

    // Verify password
    await user.comparePassword(password);

    // Verify master password
    const isValidMasterPassword = await user.compareMasterPassword(masterPassword);
    if (!isValidMasterPassword) {
      return res.status(401).json({
        success: false,
        message: 'Invalid master password'
      });
    }

    // Generate token
    const token = user.generateAuthToken();

    res.json({
      success: true,
      message: 'Login successful',
      data: {
        user: {
          id: user._id,
          email: user.email,
          createdAt: user.createdAt
        },
        token
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    
    if (error.message === 'Invalid password' || error.message.includes('locked')) {
      return res.status(401).json({
        success: false,
        message: error.message
      });
    }
    
    res.status(500).json({
      success: false,
      message: 'Error during login'
    });
  }
});

// Verify Token
app.get('/api/auth/verify', authenticateToken, (req, res) => {
  res.json({
    success: true,
    data: {
      user: {
        id: req.user._id,
        email: req.user.email,
        createdAt: req.user.createdAt
      }
    }
  });
});

// Verify Master Password
app.post('/api/auth/verify-master', authenticateToken, async (req, res) => {
  try {
    const { masterPassword } = req.body;
    
    if (!masterPassword) {
      return res.status(400).json({
        success: false,
        message: 'Master password is required'
      });
    }
    
    const isValid = await req.user.compareMasterPassword(masterPassword);
    
    if (!isValid) {
      return res.status(401).json({
        success: false,
        message: 'Invalid master password'
      });
    }
    
    res.json({
      success: true,
      message: 'Master password verified'
    });
    
  } catch (error) {
    console.error('Master password verification error:', error);
    res.status(500).json({
      success: false,
      message: 'Error verifying master password'
    });
  }
});

// Get all passwords for a user
app.get('/api/passwords', authenticateToken, async (req, res) => {
  try {
    const { category, search, favorite } = req.query;
    
    let query = { userId: req.user._id };
    
    // Add filters
    if (category && category !== 'all') {
      query.category = category;
    }
    
    if (favorite === 'true') {
      query.isFavorite = true;
    }
    
    let passwords = await Password.find(query).sort({ lastAccessed: -1 });
    
    // Search filter
    if (search) {
      const searchRegex = new RegExp(search, 'i');
      passwords = passwords.filter(p => 
        searchRegex.test(p.website) || 
        searchRegex.test(p.username) || 
        searchRegex.test(p.email) ||
        searchRegex.test(p.notes)
      );
    }
    
    // Decrypt passwords for response
    const decryptedPasswords = passwords.map(p => ({
      id: p._id,
      website: p.website,
      username: p.username,
      email: p.email,
      password: decrypt(p.encryptedPassword, p.iv),
      notes: p.notes,
      category: p.category,
      isFavorite: p.isFavorite,
      lastAccessed: p.lastAccessed,
      createdAt: p.createdAt,
      updatedAt: p.updatedAt
    }));
    
    res.json({
      success: true,
      data: {
        passwords: decryptedPasswords,
        count: decryptedPasswords.length
      }
    });
    
  } catch (error) {
    console.error('Get passwords error:', error);
    res.status(500).json({
      success: false,
      message: 'Error retrieving passwords'
    });
  }
});

// Add new password
app.post('/api/passwords', authenticateToken, verifyMasterPassword, async (req, res) => {
  try {
    const { website, username, email, password, notes, category } = req.body;
    
    // Validation
    if (!website || !password) {
      return res.status(400).json({
        success: false,
        message: 'Website and password are required'
      });
    }
    
    // Encrypt password
    const { encryptedData, iv } = encrypt(password);
    
    // Create new password entry
    const newPassword = new Password({
      userId: req.user._id,
      website,
      username: username || '',
      email: email || '',
      encryptedPassword: encryptedData,
      iv,
      notes: notes || '',
      category: category || 'general'
    });
    
    await newPassword.save();
    
    res.status(201).json({
      success: true,
      message: 'Password saved successfully',
      data: {
        password: {
          id: newPassword._id,
          website: newPassword.website,
          username: newPassword.username,
          email: newPassword.email,
          password,
          notes: newPassword.notes,
          category: newPassword.category,
          isFavorite: newPassword.isFavorite,
          createdAt: newPassword.createdAt
        }
      }
    });
    
  } catch (error) {
    console.error('Add password error:', error);
    res.status(500).json({
      success: false,
      message: 'Error saving password'
    });
  }
});

// Update password
app.put('/api/passwords/:id', authenticateToken, verifyMasterPassword, async (req, res) => {
  try {
    const { id } = req.params;
    const { website, username, email, password, notes, category, isFavorite } = req.body;
    
    // Find password entry
    const passwordEntry = await Password.findOne({ _id: id, userId: req.user._id });
    
    if (!passwordEntry) {
      return res.status(404).json({
        success: false,
        message: 'Password entry not found'
      });
    }
    
    // Update fields
    if (website) passwordEntry.website = website;
    if (username !== undefined) passwordEntry.username = username;
    if (email !== undefined) passwordEntry.email = email;
    if (notes !== undefined) passwordEntry.notes = notes;
    if (category) passwordEntry.category = category;
    if (isFavorite !== undefined) passwordEntry.isFavorite = isFavorite;
    
    // Update password if provided
    if (password) {
      const { encryptedData, iv } = encrypt(password);
      passwordEntry.encryptedPassword = encryptedData;
      passwordEntry.iv = iv;
    }
    
    await passwordEntry.save();
    
    res.json({
      success: true,
      message: 'Password updated successfully',
      data: {
        password: {
          id: passwordEntry._id,
          website: passwordEntry.website,
          username: passwordEntry.username,
          email: passwordEntry.email,
          password: password || decrypt(passwordEntry.encryptedPassword, passwordEntry.iv),
          notes: passwordEntry.notes,
          category: passwordEntry.category,
          isFavorite: passwordEntry.isFavorite,
          updatedAt: passwordEntry.updatedAt
        }
      }
    });
    
  } catch (error) {
    console.error('Update password error:', error);
    res.status(500).json({
      success: false,
      message: 'Error updating password'
    });
  }
});

// Delete password
app.delete('/api/passwords/:id', authenticateToken, verifyMasterPassword, async (req, res) => {
  try {
    const { id } = req.params;
    
    const passwordEntry = await Password.findOneAndDelete({ _id: id, userId: req.user._id });
    
    if (!passwordEntry) {
      return res.status(404).json({
        success: false,
        message: 'Password entry not found'
      });
    }
    
    res.json({
      success: true,
      message: 'Password deleted successfully'
    });
    
  } catch (error) {
    console.error('Delete password error:', error);
    res.status(500).json({
      success: false,
      message: 'Error deleting password'
    });
  }
});

// Generate secure password
app.post('/api/generate-password', (req, res) => {
  try {
    const { 
      length = 16, 
      includeUppercase = true, 
      includeLowercase = true, 
      includeNumbers = true, 
      includeSymbols = true,
      excludeSimilar = false
    } = req.body;
    
    let charset = '';
    
    if (includeLowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
    if (includeUppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (includeNumbers) charset += '0123456789';
    if (includeSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';
    
    if (excludeSimilar) {
      charset = charset.replace(/[il1Lo0O]/g, '');
    }
    
    if (!charset) {
      return res.status(400).json({
        success: false,
        message: 'At least one character type must be selected'
      });
    }
    
    let password = '';
    for (let i = 0; i < length; i++) {
      password += charset.charAt(Math.floor(Math.random() * charset.length));
    }
    
    res.json({
      success: true,
      data: {
        password,
        strength: calculatePasswordStrength(password)
      }
    });
    
  } catch (error) {
    console.error('Generate password error:', error);
    res.status(500).json({
      success: false,
      message: 'Error generating password'
    });
  }
});

// Calculate password strength
function calculatePasswordStrength(password) {
  let score = 0;
  
  // Length
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  
  // Character types
  if (/[a-z]/.test(password)) score += 1;
  if (/[A-Z]/.test(password)) score += 1;
  if (/[0-9]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;
  
  // Complexity
  if (password.length >= 10 && /(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9])/.test(password)) {
    score += 2;
  }
  
  if (score <= 3) return 'weak';
  if (score <= 6) return 'medium';
  if (score <= 8) return 'strong';
  return 'very-strong';
}

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({
    success: false,
    message: 'Internal server error'
  });
});

// Handle 404
app.use('*', (req, res) => {
  res.status(404).json({
    success: false,
    message: 'API endpoint not found'
  });
});

// Start server
const PORT = process.env.PORT || 5000;

connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 Password Manager API server running on port ${PORT}`);
    console.log(`📱 Frontend URL: ${process.env.FRONTEND_URL || 'http://localhost:5173'}`);
    console.log(`🗄️  Database: ${process.env.MONGODB_URI || 'mongodb://localhost:27017/password_manager'}`);
  });
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('SIGTERM received. Shutting down gracefully...');
  mongoose.connection.close(() => {
    console.log('MongoDB connection closed.');
    process.exit(0);
  });
});
