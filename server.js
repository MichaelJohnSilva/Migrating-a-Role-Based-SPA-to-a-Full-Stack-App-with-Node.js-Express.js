const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path'); 

const app = express();
const PORT = 3000;
const SECRET_KEY = 'your-very-secure-secret';

// ✅ CORS
app.use(cors({
  origin: ['http://127.0.0.1:5500', 'http://localhost:5500'],
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json());

// ✅ FIXED STATIC (ONLY ONE, CORRECT PATH)
app.use(express.static(path.join(__dirname, 'public')));

// ✅ DEFAULT ROUTE
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// =====================
// DATA
// =====================
let users = [
  { id: 1, username: 'admin', password: bcrypt.hashSync('admin123', 10), role: 'admin' },
  { id: 2, username: 'alice', password: bcrypt.hashSync('user123', 10), role: 'user' }
];

let accounts = [];
let employees = [];
let departments = [
  { id: 1, name: 'HR', description: 'Human Resources Department' },
  { id: 2, name: 'IT', description: 'Information Technology Department' }];
let requests = [];

// =====================
// MIDDLEWARE
// =====================
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

function authorizeRole(role) {
  return (req, res, next) => {
    if (req.user.role !== role) {
      return res.status(403).json({ error: 'Access denied' });
    }
    next();
  };
}

// =====================
// AUTH
// =====================
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  if (users.find(u => u.username === username)) {
    return res.status(409).json({ error: 'User already exists' });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  users.push({
    id: users.length + 1,
    username,
    password: hashedPassword,
    role: 'user'
  });

  res.status(201).json({ message: 'User registered' });
});

app.post('/api/login', async (req, res) => {
  const { username, email, password } = req.body;

  const identifier = username || email;

  const user = users.find(u => 
    u.username === identifier || u.email === identifier
  );

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    SECRET_KEY,
    { expiresIn: '1h' }
  );

  res.json({
    token,
    user: { username: user.username, role: user.role }
  });
});

// =====================
// PROFILE
// =====================
app.get('/api/profile', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  res.json({ username: user.username, role: user.role });
});

// USER: update own profile
app.put('/api/profile', authenticateToken, async (req, res) => {
  const user = users.find(u => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const { username, password } = req.body;
  if (username) user.username = username;
  if (password) user.password = await bcrypt.hash(password, 10);

  res.json({ message: 'Profile updated', username: user.username, role: user.role });
});

// =====================
// ACCOUNTS (ADMIN)
// =====================
app.get('/api/accounts', authenticateToken, authorizeRole('admin'), (req, res) => {
  const safeAccounts = accounts.map(acc => {
    const { password, ...rest } = acc;
    return rest;
  });
  res.json(safeAccounts);
});

app.get('/api/accounts/:id', authenticateToken, authorizeRole('admin'), (req, res) => {
  const id = parseInt(req.params.id);
  const account = accounts.find(a => a.id === id);

  if (!account) return res.status(404).json({ error: 'Account not found' });

  const { password, ...safeAcc } = account;
  res.json(safeAcc);
});

app.post('/api/accounts', authenticateToken, authorizeRole('admin'), async (req, res) => {
const { firstName, lastName, email, username, password, role, verified } = req.body;

if (!firstName || !lastName || !email || !password) {
  return res.status(400).json({ error: 'Missing required fields' });
}

// optional username (if admin provides)
const finalUsername = username || email;

const hashedPassword = await bcrypt.hash(password, 10);

const newAccount = {
  id: accounts.length + 1,
  firstName,
  lastName,
  email,
  username: finalUsername,
  password: hashedPassword,
  role: (role || 'user').toLowerCase(),
  verified: !!verified
};

accounts.push(newAccount);

// ✅ ALSO ADD TO USERS (for login)
users.push({
  id: users.length + 1,
  username: finalUsername,
  email: email,
  password: hashedPassword,
  role: (role || 'user').toLowerCase()

});

const { password: _, ...safeAcc } = newAccount;
res.status(201).json(safeAcc);
});

app.put('/api/accounts/:id', authenticateToken, authorizeRole('admin'), async (req, res) => {
  const id = parseInt(req.params.id);
  const account = accounts.find(a => a.id === id);

  if (!account) return res.status(404).json({ error: 'Account not found' });

  const { firstName, lastName, email, password, role, verified } = req.body;
    const user = users.find(u => u.username === account.username);

    account.firstName = firstName || account.firstName;
    account.lastName = lastName || account.lastName;
    account.email = email || account.email;
    if (password) account.password = await bcrypt.hash(password, 10);
    account.role = (role || account.role).toLowerCase();
    account.verified = verified !== undefined ? verified : account.verified;

    // ✅ FIX: sync with users
    if (user) {
      user.username = email || user.username;
      user.email = email || user.email;
      user.role = (role || user.role).toLowerCase();

      if (password) {
        user.password = await bcrypt.hash(password, 10);
      }
    }

    const { password: _, ...safeAcc } = account;
    res.json(safeAcc);
});

app.delete('/api/accounts/:id', authenticateToken, authorizeRole('admin'), (req, res) => {
  const id = parseInt(req.params.id);
  const index = accounts.findIndex(a => a.id === id);

  if (index === -1) return res.status(404).json({ error: 'Account not found' });

  const deletedAccount = accounts[index];
  accounts.splice(index, 1);

  // remove from users too
  users = users.filter(u => u.username !== deletedAccount.username);
    res.json({ message: 'Account deleted' });
  });

// =====================
// EMPLOYEES (ADMIN)
// =====================
app.get('/api/employees', authenticateToken, authorizeRole('admin'), (req, res) => {
  res.json(employees);
});

app.post('/api/employees', authenticateToken, authorizeRole('admin'), (req, res) => {
  const { email, position, department, hireDate } = req.body;

  if (!email || !position || !department || !hireDate) {
    return res.status(400).json({ error: 'All fields required' });
  }

  const newEmp = {
    id: employees.length + 1,
    email,
    position,
    department,
    hireDate
  };

  employees.push(newEmp);

  res.status(201).json(newEmp);
});

// =====================
// DEPARTMENTS
// =====================

// Public: anyone can GET departments
app.get('/api/departments', (req, res) => {
  res.json(departments);
});

// Only admin can create new departments
app.post('/api/departments', authenticateToken, authorizeRole('admin'), (req, res) => {
  const { name, description } = req.body;

  if (!name || !description) {
    return res.status(400).json({ error: 'Required fields missing' });
  }

  const newDept = {
    id: departments.length + 1,
    name,
    description
  };

  departments.push(newDept);
  res.status(201).json(newDept);
});

// Only admin can update departments
app.put('/api/departments/:id', authenticateToken, authorizeRole('admin'), (req, res) => {
  const { id } = req.params;
  const { name, description } = req.body;

  const department = departments.find(d => d.id === parseInt(id));

  if (!department) {
    return res.status(404).json({ error: 'Department not found' });
  }

  department.name = name || department.name;
  department.description = description || department.description;

  res.status(200).json(department);
});

app.delete('/api/departments/:id', authenticateToken, authorizeRole('admin'), (req, res) => {
  const id = parseInt(req.params.id);
  const index = departments.findIndex(d => d.id === id);

  if (index === -1) {
    return res.status(404).json({ error: 'Department not found' });
  }

  departments.splice(index, 1);
  res.json({ message: 'Department deleted' });
});

// =====================
// REQUESTS
// =====================

// USER: Submit request
app.post('/api/requests', authenticateToken, (req, res) => {
  const { type, items } = req.body;

  if (!type || !items || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Invalid request data' });
  }

  const newRequest = {
    id: requests.length + 1,
    userId: req.user.id,
    username: req.user.username,
    type,
    items,
    status: 'pending',
    createdAt: new Date().toISOString()  
};

  requests.push(newRequest);
  res.status(201).json(newRequest);
});

// ✅ NEW: USER sees ONLY their requests
app.get('/api/my-requests', authenticateToken, (req, res) => {
  const userRequests = requests.filter(r => r.userId === req.user.id);
  res.json(userRequests);
});

// ADMIN: Get ALL requests
app.get('/api/requests', authenticateToken, authorizeRole('admin'), (req, res) => {
  res.json(requests);
});

// ADMIN: Approve/Reject
app.put('/api/requests/:id', authenticateToken, authorizeRole('admin'), (req, res) => {
  const requestId = parseInt(req.params.id);
  const { status } = req.body;

  const allowedStatuses = ['pending', 'approved', 'rejected'];

  if (!allowedStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }

  const reqIndex = requests.findIndex(r => r.id === requestId);

  if (reqIndex === -1) {
    return res.status(404).json({ error: 'Request not found' });
  }

  requests[reqIndex].status = status;
  res.json(requests[reqIndex]);
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error' });
});

// Start server
app.listen(PORT, () => {
  console.log(`Backend running on http://localhost:${PORT}`);
  console.log(`Try logging in with:`);
  console.log(`- Admin: username=admin, password=admin123`);
  console.log(`- User:  username=alice, password=user123`);
});
