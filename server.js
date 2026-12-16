/* ============================================================================
 * The Psychology Stem — Secure Express + SQLite Backend Server
 * Serves the existing static website from project root + protected REST APIs.
 * ============================================================================ */

require("dotenv").config();
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const sqlite3 = require("sqlite3");
const { open } = require("sqlite");

const PORT = parseInt(process.env.PORT || "3000", 10);
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const DB_PATH = process.env.SQLITE_PATH || path.join(__dirname, "psychology_stem.db");

const app = express();

// Security Middleware
app.use(
  helmet({
    contentSecurityPolicy: false // Allows inline SVG icons & Google Fonts configured in HTML
  })
);
app.use(express.json({ limit: "200kb" }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many authentication attempts. Please try again later." }
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300
});
app.use("/api/", apiLimiter);

// Helpers: Password Hashing (scrypt + constant-time verify), Cookies, Sanitization
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash).split(":");
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const cookies = {};
  header.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[k] = v;
    }
  });
  return cookies;
}

function cleanText(val, maxLen = 500) {
  return String(val || "")
    .replace(/[<>]/g, "")
    .trim()
    .slice(0, maxLen);
}

let db;

async function initDatabase() {
  db = await open({
    filename: DB_PATH,
    driver: sqlite3.Database
  });
  await db.exec("PRAGMA foreign_keys = ON;");
  const schemaSql = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
  await db.exec(schemaSql);
}

// Auth & RBAC Middleware
function requireAuth(req, res, next) {
  const cookies = parseCookies(req);
  const bearer = req.headers.authorization?.startsWith("Bearer ")
    ? req.headers.authorization.slice(7)
    : null;
  const token = cookies.tps_token || bearer;
  if (!token) {
    return res.status(401).json({ error: "Authentication required." });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired session." });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Access denied for your account role." });
    }
    next();
  };
}

// -------------------- Auth Routes --------------------
app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const role = cleanText(req.body.role, 20).toLowerCase();
    if (!["student", "client", "psychologist"].includes(role)) {
      return res.status(400).json({ error: "Invalid registration role." });
    }

    const fullName = cleanText(req.body.fullName, 120);
    const email = cleanText(req.body.email, 160).toLowerCase();
    const phone = cleanText(req.body.phone, 40);
    const password = String(req.body.password || "");

    if (!fullName || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
      return res.status(400).json({ error: "Valid name, email, and password (8+ chars) are required." });
    }

    const existing = await db.get("SELECT id FROM users WHERE email = ?", [email]);
    if (existing) {
      return res.status(409).json({ error: "An account with this email already exists." });
    }

    const passwordHash = hashPassword(password);
    const userResult = await db.run(
      "INSERT INTO users (full_name, email, phone, password_hash, role) VALUES (?, ?, ?, ?, ?)",
      [fullName, email, phone, passwordHash, role]
    );
    const userId = userResult.lastID;

    if (role === "student") {
      await db.run(
        "INSERT INTO students (user_id, institution, degree_programme, current_semester) VALUES (?, ?, ?, ?)",
        [
          userId,
          cleanText(req.body.institution, 160),
          cleanText(req.body.program, 120),
          cleanText(req.body.semester, 60)
        ]
      );
    } else if (role === "client") {
      await db.run("INSERT INTO clients (user_id, country) VALUES (?, ?)", [
        userId,
        cleanText(req.body.country, 80)
      ]);
    } else if (role === "psychologist") {
      await db.run(
        `INSERT INTO psychologists
         (user_id, professional_title, qualifications_summary, specialization_summary, experience_years, registration_details, consultation_location, is_verified)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
        [
          userId,
          cleanText(req.body.professionalTitle, 120),
          cleanText(req.body.qualification, 200),
          cleanText(req.body.specialisation, 200),
          Math.max(0, parseInt(req.body.experienceYears || "0", 10) || 0),
          cleanText(req.body.licenceDetails, 200),
          cleanText(req.body.consultationLocation, 140)
        ]
      );
    }

    const message =
      role === "psychologist"
        ? "Psychologist account created. Administrator verification is required before your profile is publicly visible or can accept bookings."
        : "Account registered successfully. You may now sign in.";

    return res.status(201).json({ message });
  } catch (err) {
    return res.status(500).json({ error: "Registration failed." });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const identifier = cleanText(req.body.identifier || req.body.email, 160).toLowerCase();
    const password = String(req.body.password || "");
    const expectedRole = cleanText(req.body.role, 20).toLowerCase();

    if (!identifier || !password) {
      return res.status(400).json({ error: "Credentials are required." });
    }

    const user = await db.get(
      "SELECT id, full_name, email, password_hash, role, is_suspended FROM users WHERE lower(email) = ? OR phone = ?",
      [identifier, identifier]
    );

    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: "Invalid credentials." });
    }
    if (user.is_suspended) {
      return res.status(403).json({ error: "Account is suspended. Contact administrator." });
    }
    if (expectedRole && user.role !== expectedRole && user.role !== "admin") {
      return res.status(403).json({ error: `Please use the ${user.role} login portal.` });
    }

    const token = jwt.sign(
      { id: user.id, role: user.role, fullName: user.full_name, email: user.email },
      JWT_SECRET,
      { expiresIn: req.body.rememberMe ? "7d" : "1d" }
    );

    res.cookie("tps_token", token, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: (req.body.rememberMe ? 7 : 1) * 24 * 60 * 60 * 1000
    });

    return res.json({
      message: "Signed in successfully.",
      user: { id: user.id, fullName: user.full_name, email: user.email, role: user.role }
    });
  } catch {
    return res.status(500).json({ error: "Login failed." });
  }
});

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("tps_token");
  res.json({ message: "Signed out." });
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// -------------------- Verified Psychologist Directory --------------------
app.get("/api/psychologists", async (req, res) => {
  try {
    const rows = await db.all(
      `SELECT u.id, u.full_name, p.professional_title, p.qualifications_summary, p.specialization_summary,
              p.experience_years, p.consultation_location, p.consultation_types, p.languages, p.fee_pkr, p.bio, p.is_verified
       FROM psychologists p
       JOIN users u ON u.id = p.user_id
       WHERE p.is_verified = 1 AND u.is_suspended = 0`
    );
    const psychologists = rows.map((r) => ({
      id: String(r.id),
      name: r.full_name,
      initials: r.full_name.split(" ").map((w) => w[0]).join("").slice(0, 2).toUpperCase(),
      title: r.professional_title,
      qualifications: r.qualifications_summary,
      experienceYears: r.experience_years,
      specializations: r.specialization_summary.split(",").map((s) => s.trim()),
      languages: r.languages.split(",").map((s) => s.trim()),
      location: r.consultation_location,
      consultationTypes: r.consultation_types.split(",").map((s) => s.trim()),
      fee: `PKR ${r.fee_pkr}`,
      availability: "Available",
      verified: Boolean(r.is_verified),
      bio: r.bio || ""
    }));
    res.json({ psychologists });
  } catch {
    res.status(500).json({ error: "Unable to load directory." });
  }
});

// -------------------- Appointments & Anti-Double-Booking --------------------
app.post("/api/appointments", requireAuth, requireRole("client"), async (req, res) => {
  try {
    const psychologistId = parseInt(req.body.psychologistId, 10);
    const consultationType = cleanText(req.body.consultationType, 20);
    const appointmentDate = cleanText(req.body.appointmentDate, 20);
    const appointmentTime = cleanText(req.body.appointmentTime, 20);
    const reason = cleanText(req.body.reason, 500);
    const paymentMethod = cleanText(req.body.paymentMethod, 40);

    const psych = await db.get("SELECT user_id, fee_pkr, is_verified FROM psychologists WHERE user_id = ?", [psychologistId]);
    if (!psych || !psych.is_verified) {
      return res.status(400).json({ error: "Bookings are only accepted for administrator-verified psychologists." });
    }

    const conflict = await db.get(
      "SELECT id FROM appointments WHERE psychologist_id = ? AND appointment_date = ? AND appointment_time = ? AND status IN ('Pending','Confirmed')",
      [psychologistId, appointmentDate, appointmentTime]
    );
    if (conflict) {
      return res.status(409).json({ error: "That time slot is already reserved. Please select another slot." });
    }

    const apptRes = await db.run(
      `INSERT INTO appointments (client_id, psychologist_id, consultation_type, appointment_date, appointment_time, reason, status)
       VALUES (?, ?, ?, ?, ?, ?, 'Pending')`,
      [req.user.id, psychologistId, consultationType, appointmentDate, appointmentTime, reason]
    );

    const receiptNumber = `TPS-${Date.now()}-${apptRes.lastID}`;
    await db.run(
      `INSERT INTO payments (appointment_id, client_id, amount, currency, gateway, status, receipt_number)
       VALUES (?, ?, ?, 'PKR', ?, 'Pending', ?)`,
      [apptRes.lastID, req.user.id, psych.fee_pkr, paymentMethod, receiptNumber]
    );

    res.status(201).json({
      appointmentId: apptRes.lastID,
      receiptNumber,
      message: `Appointment reserved as Pending (${paymentMethod}). Confirmation occurs once the payment gateway callback verifies payment.`
    });
  } catch {
    res.status(500).json({ error: "Unable to create appointment." });
  }
});

// -------------------- Favourites --------------------
app.post("/api/favourites", requireAuth, requireRole("client"), async (req, res) => {
  try {
    const psychologistId = parseInt(req.body.psychologistId, 10);
    const existing = await db.get(
      "SELECT 1 FROM favourite_psychologists WHERE client_id = ? AND psychologist_id = ?",
      [req.user.id, psychologistId]
    );
    if (existing) {
      await db.run("DELETE FROM favourite_psychologists WHERE client_id = ? AND psychologist_id = ?", [
        req.user.id,
        psychologistId
      ]);
      return res.json({ saved: false });
    }
    await db.run("INSERT INTO favourite_psychologists (client_id, psychologist_id) VALUES (?, ?)", [
      req.user.id,
      psychologistId
    ]);
    return res.json({ saved: true });
  } catch {
    res.status(400).json({ error: "Unable to update favourites." });
  }
});

// -------------------- Private Consultation Messaging (Strict Isolation) --------------------
app.get("/api/messages/:appointmentId", requireAuth, async (req, res) => {
  const appointmentId = parseInt(req.params.appointmentId, 10);
  const appt = await db.get("SELECT client_id, psychologist_id FROM appointments WHERE id = ?", [appointmentId]);
  if (!appt || (appt.client_id !== req.user.id && appt.psychologist_id !== req.user.id)) {
    return res.status(403).json({ error: "Not authorized to view this consultation conversation." });
  }
  const messages = await db.all("SELECT sender_id, body, created_at FROM messages WHERE appointment_id = ? ORDER BY id ASC", [
    appointmentId
  ]);
  res.json({ messages });
});

app.post("/api/messages/:appointmentId", requireAuth, async (req, res) => {
  const appointmentId = parseInt(req.params.appointmentId, 10);
  const appt = await db.get("SELECT client_id, psychologist_id, status FROM appointments WHERE id = ?", [appointmentId]);
  if (!appt || (appt.client_id !== req.user.id && appt.psychologist_id !== req.user.id)) {
    return res.status(403).json({ error: "Not authorized to message on this consultation." });
  }
  if (appt.status !== "Confirmed" && appt.status !== "Completed") {
    return res.status(400).json({ error: "Messaging unlocks once the appointment is confirmed." });
  }
  const body = cleanText(req.body.body, 2000);
  if (!body) return res.status(400).json({ error: "Message cannot be empty." });
  await db.run("INSERT INTO messages (appointment_id, sender_id, body) VALUES (?, ?, ?)", [
    appointmentId,
    req.user.id,
    body
  ]);
  res.status(201).json({ message: "Sent." });
});

// -------------------- Verified Completed Reviews --------------------
app.post("/api/reviews", requireAuth, requireRole("client"), async (req, res) => {
  const psychologistId = parseInt(req.body.psychologistId, 10);
  const rating = Math.min(5, Math.max(1, parseInt(req.body.rating || "5", 10)));
  const feedback = cleanText(req.body.text, 1000);

  const completed = await db.get(
    "SELECT id FROM appointments WHERE client_id = ? AND psychologist_id = ? AND status = 'Completed' LIMIT 1",
    [req.user.id, psychologistId]
  );
  if (!completed) {
    return res.status(403).json({ error: "Only verified clients with completed appointments can submit reviews." });
  }

  await db.run(
    "INSERT OR REPLACE INTO reviews (appointment_id, client_id, psychologist_id, rating, feedback) VALUES (?, ?, ?, ?, ?)",
    [completed.id, req.user.id, psychologistId, rating, feedback]
  );
  res.status(201).json({ message: "Thank you. Your verified review has been recorded." });
});

// -------------------- Contact Messages & Research Submissions --------------------
app.post("/api/contact", async (req, res) => {
  if (req.body.website) return res.status(200).json({ message: "Received." });
  const fullName = cleanText(req.body.fullName, 120);
  const email = cleanText(req.body.email, 160);
  const topic = cleanText(req.body.topic, 100);
  const subject = cleanText(req.body.subject, 160);
  const message = cleanText(req.body.message, 2500);
  if (!fullName || !email || !subject || !message) {
    return res.status(400).json({ error: "All required fields must be filled." });
  }
  await db.run(
    "INSERT INTO contact_messages (full_name, email, topic, subject, message) VALUES (?, ?, ?, ?, ?)",
    [fullName, email, topic, subject, message]
  );
  res.status(201).json({ message: "Thank you for contacting The Psychology Stem. Your message has been saved." });
});

app.post("/api/research", requireAuth, async (req, res) => {
  const title = cleanText(req.body.title, 200);
  const category = cleanText(req.body.category, 80);
  const summary = cleanText(req.body.summary, 2500);
  if (!title || !summary) return res.status(400).json({ error: "Title and summary are required." });
  await db.run(
    "INSERT INTO research_work (submitted_by, title, category, summary) VALUES (?, ?, ?, ?)",
    [req.user.id, title, category, summary]
  );
  res.status(201).json({ message: "Research submission received for editorial review." });
});

app.post("/api/enrolments", requireAuth, requireRole("student"), async (req, res) => {
  const slug = cleanText(req.body.courseId, 80);
  const title = cleanText(req.body.courseTitle, 160);
  await db.run(
    "INSERT OR IGNORE INTO courses (slug, title, category, description, instructor, duration, level) VALUES (?, ?, 'Psychology', ?, 'Faculty', 'Self-Paced', 'All Levels')",
    [slug, title, title]
  );
  const course = await db.get("SELECT id FROM courses WHERE slug = ?", [slug]);
  await db.run("INSERT OR IGNORE INTO enrolments (student_id, course_id) VALUES (?, ?)", [req.user.id, course.id]);
  res.status(201).json({ message: `Enrolled in ${title}. View it in your Student Dashboard.` });
});

// -------------------- Admin Verification & Audit Logs --------------------
app.post("/api/admin/verify-psychologist/:id", requireAuth, requireRole("admin"), async (req, res) => {
  const targetId = parseInt(req.params.id, 10);
  const approve = Boolean(req.body.approve);
  await db.run("UPDATE psychologists SET is_verified = ?, verified_at = CURRENT_TIMESTAMP WHERE user_id = ?", [
    approve ? 1 : 0,
    targetId
  ]);
  await db.run("INSERT INTO audit_logs (admin_id, action, target_type, target_id, details) VALUES (?, ?, 'psychologist', ?, ?)", [
    req.user.id,
    approve ? "APPROVE_VERIFICATION" : "REVOKE_VERIFICATION",
    String(targetId),
    cleanText(req.body.notes || "", 300)
  ]);
  res.json({ message: approve ? "Psychologist verified." : "Verification revoked." });
});

// Static Website Root (serves existing HTML/CSS/JS/assets directly from project root)
app.use(express.static(__dirname));

initDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`The Psychology Stem server running at http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
