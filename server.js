const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

let users = [];

const SECRET_KEY = "mysecretkey";

// ✅ Register
app.post("/register", async (req, res) => {
  const { email, password } = req.body;

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: Date.now(),
    email,
    password: hashedPassword
  };

  users.push(newUser);

  res.json({ message: "User registered" });
});

// ✅ Login
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = users.find(u => u.email === email);
  if (!user) return res.status(404).json({ message: "User not found" });

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) return res.status(401).json({ message: "Wrong password" });

  const token = jwt.sign({ id: user.id }, SECRET_KEY);

  res.json({ token });
});

// 🔒 Protected Route
app.get("/profile", (req, res) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) return res.status(403).json({ message: "No token" });

  const token = authHeader.split(" ")[1];

  try {
    const verified = jwt.verify(token, SECRET_KEY);
    res.json({ message: "Welcome!", user: verified });
  } catch {
    res.status(401).json({ message: "Invalid token" });
  }
});

app.listen(3000, () => console.log("Server running"));


