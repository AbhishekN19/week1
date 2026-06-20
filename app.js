require("dotenv").config();
const mongoose = require("mongoose");
const User = require("./user");
const express = require("express");
const jwt = require("jsonwebtoken");
const app = express();
const bcrypt = require("bcrypt");

const MONGODB_SECRET_URL = process.env.MONGODB_SECRET_URL;
const SECRET = process.env.SECRET;
const port = process.env.PORT_MAIN;

mongoose
  .connect(MONGODB_SECRET_URL)
  .then(() => console.log("MongoDB connected"))
  .catch((err) => console.log("mongoDB connection error", err));

// Helpers
const authMiddleware = (req, res, next) => {
  const token = req.headers["authorization"];

  if (!token) {
    return res.status(400).json({
      error: "No Auth Token was found",
    });
  }

  try {
    const decode = jwt.verify(token, SECRET);
    req.user = decode;
    next();
  } catch (err) {
    return res.status(401).json({
      error: "User token is not valid - Invalid or Expired",
    });
  }
};

const requireAdmin = (req, res, next) => {
  const role = req.user.role;
  if (role !== "admin") {
    return res.status(403).json({
      message: "You don't have access to this route",
    });
  }
  next();
};

//json setup
app.use(express.json());
//Main calls
app.get("/health", (req, res) => {
  res.status(200).send("OK");
});

app.post("/register", async (req, res) => {
  try {
    const { username, password, role } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        error: "Both Username and Password is required",
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        error: "Password needs to be at least 6 characters",
      });
    }

    const allowedRoles = ["admin", "viewer", "guest"];
    if (role && !allowedRoles.includes(role)) {
      return res.status(400).json({
        error: "Invalid Role",
      });
    }
    const existingUser = await User.findOne({ username });

    if (existingUser) {
      return res.status(400).json({ error: "Username already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ username, password: hashedPassword, role });
    await newUser.save();

    res.status(201).json({ message: "User registered", userID: newUser._id });
  } catch (err) {
    res.status(500).json({ error: "something went wrong" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await User.findOne({ username });

    if (!user) {
      return res.status(401).json({
        error: "Invalid Credentials",
      });
    }
    const isMatch = bcrypt.compare(password, user.password);
    if (!isMatch) {
      res.status(401).json({ error: "Invalid Credentials" });
    }

    const token = jwt.sign(
      { userId: user._id, username: user.username, role: user.role },
      SECRET,
      {
        expiresIn: "1h",
      },
    );
    res.status(200).json({
      message: "Login successful",
      token: token,
    });
  } catch (err) {
    return res.status(500).json({
      error: "Login Failed",
    });
  }
});

app.get("/hello", (req, res) => {
  return res.status(200).send("hello User");
});

app.get("/hello/:user", (req, res) => {
  const user = req.params.user;
  return res.status(200).json({
    message: ` Hello ${user} welcome! `,
  });
});

app.post("/echo", authMiddleware, (req, res) => {
  const message = req.body.message;
  if (!message) {
    return res.status(400).json({
      error: "No message found",
    });
  }

  return res.status(200).json({
    message: message,
  });
});

app.listen(port);
