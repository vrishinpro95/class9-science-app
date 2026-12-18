
require("dotenv").config();

const express = require("express");
const path = require("path");
const {
  initializeApp,
  getApps,
  cert
} = require("firebase-admin/app");

const { getAuth } = require("firebase-admin/auth");

const {
  getFirestore,
  FieldValue
} = require("firebase-admin/firestore");
const { rateLimit } = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);

// Render runs behind a trusted reverse proxy. Keep this at 1 hop.
app.set("trust proxy", 1);

app.disable("x-powered-by");
// Allow requests from the NOVA Android app.
const allowedOrigins = new Set([
  "https://localhost",
  "http://localhost",
  "capacitor://localhost"
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin && allowedOrigins.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader(
      "Access-Control-Allow-Methods",
      "GET, POST, PUT, DELETE, OPTIONS"
    );
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization"
    );
  }

  if (req.method === "OPTIONS") {
    return res.sendStatus(origin && !allowedOrigins.has(origin) ? 403 : 204);
  }

  next();
});

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(self), geolocation=()");
  next();
});

app.use(express.json({ limit: "10mb" }));

// Initialize Firebase Admin using the private Render environment variable.
let firebaseAdminReady = false;
let firebaseApp = null;
let db = null;

try {
  if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT is missing.");
  }

  const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);

  if (
    !serviceAccount.project_id ||
    !serviceAccount.client_email ||
    !serviceAccount.private_key
  ) {
    throw new Error("Firebase service account is missing a required field.");
  }

  firebaseApp = getApps().length
    ? getApps()[0]
    : initializeApp({
        credential: cert({
          projectId: serviceAccount.project_id,
          clientEmail: serviceAccount.client_email,
          privateKey: serviceAccount.private_key.replace(/\\n/g, "\n")
        })
      });

  db = getFirestore(firebaseApp);
  firebaseAdminReady = true;
  console.log("Firebase Admin initialized successfully.");
} catch (error) {
  console.error("Firebase Admin initialization failed:", error);
}

// Firebase Firestore stores each user's access request.
// Only this server uses the Admin SDK; client Firestore rules remain deny-all.
const ACCESS_COLLECTION = "accessRequests";
const MAX_APPROVED_USERS = 20;

function getAdminEmail() {
  return String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
}

async function requireSignedInUser(req, res, next) {
  if (!firebaseAdminReady) {
    return res.status(503).json({ error: "Firebase is not configured on the server." });
  }

  const authorization = req.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return res.status(401).json({ error: "Please sign in with Google first." });
  }

  try {
    const decoded = await getAuth(firebaseApp).verifyIdToken(match[1]);
    const email = String(decoded.email || "").trim().toLowerCase();
    if (!email || decoded.email_verified !== true) {
      return res.status(403).json({ error: "Please use a Google account with a verified email." });
    }
    req.novaUser = {
      uid: decoded.uid,
      email,
      displayName: String(decoded.name || "").slice(0, 120),
      isAdmin: Boolean(getAdminEmail() && email === getAdminEmail())
    };
    next();
  } catch (error) {
    return res.status(401).json({ error: "Your sign-in session is invalid or expired. Please sign in again." });
  }
}

async function requireApprovedUser(req, res, next) {
  if (!req.novaUser) {
    return res.status(401).json({ error: "Please sign in with Google first." });
  }

  if (!firebaseAdminReady || !db) {
    return res.status(503).json({ error: "Firebase is not configured on the server." });
  }

  if (req.novaUser.isAdmin) {
    return next();
  }

  try {
    const snapshot = await db.collection(ACCESS_COLLECTION).doc(req.novaUser.uid).get();
    if (!snapshot.exists || snapshot.data().status !== "approved") {
      return res.status(403).json({ error: "Your Nova access has not been approved yet." });
    }
    req.novaUser.accessRecord = snapshot.data();
    return next();
  } catch (error) {
    console.error("Firestore access check failed:", error.message);
    return res.status(503).json({ error: "Nova could not verify your access. Please try again." });
  }
}

// Current user's access state. Admin is recognized by the private Render ADMIN_EMAIL setting.
app.get("/api/me", requireSignedInUser, async (req, res) => {
  try {
    if (req.novaUser.isAdmin) {
      return res.json({ authenticated: true, approved: true, isAdmin: true, email: req.novaUser.email, status: "approved" });
    }
    const ref = db.collection(ACCESS_COLLECTION).doc(req.novaUser.uid);
    const snapshot = await ref.get();
    const data = snapshot.exists ? snapshot.data() : null;
    return res.json({
      authenticated: true,
      approved: Boolean(data && data.status === "approved"),
      isAdmin: false,
      email: req.novaUser.email,
      uid: req.novaUser.uid,
      status: data?.status || "not_requested"
    });
  } catch (error) {
    console.error("Firestore user status failed:", error.message);
    return res.status(503).json({ error: "Could not check your access request." });
  }
});

// A signed-in user can submit their own request. Rejected users may request again.
app.post("/api/request-access", requireSignedInUser, async (req, res) => {
  try {
    if (req.novaUser.isAdmin) {
      return res.json({ ok: true, status: "approved", message: "Administrator access is active." });
    }
    const ref = db.collection(ACCESS_COLLECTION).doc(req.novaUser.uid);
    const snapshot = await ref.get();
    const oldData = snapshot.exists ? snapshot.data() : {};
    if (oldData.status === "approved") {
      return res.json({ ok: true, status: "approved", message: "Your access is already approved." });
    }
    if (oldData.status === "pending") {
      return res.json({ ok: true, status: "pending", message: "Your request is already waiting for review." });
    }
    await ref.set({
      uid: req.novaUser.uid,
      email: req.novaUser.email,
      displayName: req.novaUser.displayName,
      status: "pending",
      requestedAt: FieldValue.serverTimestamp(),
      reviewedAt: null,
      reviewedBy: null
    }, { merge: true });
    return res.json({ ok: true, status: "pending", message: "Your access request has been sent to the administrator." });
  } catch (error) {
    console.error("Firestore request creation failed:", error.message);
    return res.status(503).json({ error: "Could not submit your access request. Please try again." });
  }
});

async function requireAdmin(req, res, next) {
  if (!req.novaUser?.isAdmin) {
    return res.status(403).json({ error: "Administrator access required." });
  }
  next();
}

app.get("/api/admin/requests", requireSignedInUser, requireAdmin, async (req, res) => {
  try {
    const snapshot = await db.collection(ACCESS_COLLECTION).get();
    const users = snapshot.docs.map(doc => {
      const data = doc.data();
      return {
        uid: doc.id,
        email: data.email || "",
        displayName: data.displayName || "",
        status: data.status || "pending",
        requestedAt: data.requestedAt?.toDate?.()?.toISOString?.() || null
      };
    }).sort((a, b) => (a.status === "pending" ? -1 : 1) - (b.status === "pending" ? -1 : 1));
    return res.json({ users, maxApprovedUsers: MAX_APPROVED_USERS });
  } catch (error) {
    console.error("Firestore admin list failed:", error.message);
    return res.status(503).json({ error: "Could not load access requests." });
  }
});

app.post("/api/admin/users/:uid/approve", requireSignedInUser, requireAdmin, async (req, res) => {
  try {
    const ref = db.collection(ACCESS_COLLECTION).doc(req.params.uid);
    const snapshot = await ref.get();
    if (!snapshot.exists) return res.status(404).json({ error: "User request not found." });
    if (snapshot.data().status === "approved") return res.json({ ok: true, message: "User is already approved." });

    const approvedSnapshot = await db.collection(ACCESS_COLLECTION).where("status", "==", "approved").get();
    if (approvedSnapshot.size >= MAX_APPROVED_USERS - 1) {
      return res.status(409).json({ error: `The limit of ${MAX_APPROVED_USERS} approved users has been reached.` });
    }
    await ref.set({
      status: "approved",
      reviewedAt: FieldValue.serverTimestamp(),
      reviewedBy: req.novaUser.email
    }, { merge: true });
    return res.json({ ok: true, message: "User approved." });
  } catch (error) {
    console.error("Firestore approval failed:", error.message);
    return res.status(503).json({ error: "Could not approve this user." });
  }
});

app.post("/api/admin/users/:uid/reject", requireSignedInUser, requireAdmin, async (req, res) => {
  try {
    const ref = db.collection(ACCESS_COLLECTION).doc(req.params.uid);
    const snapshot = await ref.get();
    if (!snapshot.exists) return res.status(404).json({ error: "User request not found." });
    await ref.set({
      status: "rejected",
      reviewedAt: FieldValue.serverTimestamp(),
      reviewedBy: req.novaUser.email
    }, { merge: true });
    return res.json({ ok: true, message: "User rejected." });
  } catch (error) {
    console.error("Firestore rejection failed:", error.message);
    return res.status(503).json({ error: "Could not reject this user." });
  }
});

app.post("/api/admin/users/:uid/revoke", requireSignedInUser, requireAdmin, async (req, res) => {
  try {
    const ref = db.collection(ACCESS_COLLECTION).doc(req.params.uid);
    const snapshot = await ref.get();
    if (!snapshot.exists) return res.status(404).json({ error: "User record not found." });
    await ref.set({
      status: "revoked",
      reviewedAt: FieldValue.serverTimestamp(),
      reviewedBy: req.novaUser.email
    }, { merge: true });
    return res.json({ ok: true, message: "User access revoked." });
  } catch (error) {
    console.error("Firestore revoke failed:", error.message);
    return res.status(503).json({ error: "Could not revoke this user's access." });
  }
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.RATE_LIMIT_PER_MINUTE || 10),
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    error: "Too many requests. Please wait a minute and try again."
  }
});

let dailyRequestCount = 0;
let dailyCounterDate = new Date().toISOString().slice(0, 10);

function countDailyRequest() {
  const today = new Date().toISOString().slice(0, 10);

  if (today !== dailyCounterDate) {
    dailyCounterDate = today;
    dailyRequestCount = 0;
  }

  const maximum = Number(process.env.MAX_DAILY_REQUESTS || 200);

  if (dailyRequestCount >= maximum) return false;

  dailyRequestCount++;
  return true;
}

// Public health check. Does not expose secrets.
app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "Nova API",
    aiConfigured: Boolean(process.env.GEMINI_API_KEY),
    firebaseConfigured: firebaseAdminReady
  });
});

// Only approved, authenticated users can access the AI endpoint.
app.post(
  "/api/chat",
  requireSignedInUser,
  requireApprovedUser,
  apiLimiter,
  async (req, res) => {
    try {
      if (!process.env.GEMINI_API_KEY) {
        return res.status(503).json({
          error: "The private Gemini key is not configured."
        });
      }

      if (!countDailyRequest()) {
        return res.status(429).json({
          error: "Nova has reached its daily request limit. Try again tomorrow."
        });
      }

      const body = req.body || {};
      const userText =
        typeof body.userText === "string" ? body.userText.trim() : "";

      const messages = Array.isArray(body.messages)
        ? body.messages.slice(-20)
        : [];

      const attachment =
        body.attachment && typeof body.attachment === "object"
          ? body.attachment
          : null;

      const modelTier = ["auto", "fast", "deep"].includes(body.modelTier)
        ? body.modelTier
        : "auto";

      const systemInstruction =
        typeof body.systemInstruction === "string"
          ? body.systemInstruction.slice(0, 1500)
          : "You are Nova, a helpful AI assistant. Use clear Markdown.";

      if (!userText && !attachment) {
        return res.status(400).json({
          error: "Please enter a message or attach a file."
        });
      }

      if (userText.length > 12000) {
        return res.status(413).json({
          error: "Your message is too long."
        });
      }

      const model = modelTier === "deep"
        ? (process.env.GEMINI_MODEL_DEEP || "gemini-2.5-pro")
        : (process.env.GEMINI_MODEL_FAST || "gemini-2.5-flash");

      const contents = messages
        .filter(m =>
          m &&
          (m.role === "user" || m.role === "assistant") &&
          typeof m.text === "string"
        )
        .map(m => ({
          role: m.role === "assistant" ? "model" : "user",
          parts: [{ text: m.text.slice(0, 12000) }]
        }));

      if (
        contents.length === 0 ||
        contents[contents.length - 1].role !== "user"
      ) {
        contents.push({
          role: "user",
          parts: [{ text: userText || "Please review the attachment." }]
        });
      } else if (
        userText &&
        contents[contents.length - 1].parts[0].text !== userText
      ) {
        contents[contents.length - 1].parts[0].text = userText;
      }

      const lastUser = [...contents]
        .reverse()
        .find(item => item.role === "user");

      if (attachment) {
        if (attachment.kind === "text") {
          const fileText =
            typeof attachment.data === "string"
              ? attachment.data.slice(0, 6000)
              : "";

          lastUser.parts[0].text +=
            `\n\nAttached file (${String(attachment.name || "file").slice(0, 120)}):\n${fileText}`;
        } else if (attachment.kind === "image") {
          const mimeType = String(attachment.mimeType || "");
          const base64 =
            typeof attachment.data === "string" ? attachment.data : "";

          const allowedImageTypes = [
            "image/jpeg",
            "image/png",
            "image/webp",
            "image/gif"
          ];

          if (!allowedImageTypes.includes(mimeType)) {
            return res.status(400).json({
              error: "Use JPG, PNG, WEBP, or GIF images."
            });
          }

          if (
            !base64 ||
            base64.length > 7500000 ||
            !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)
          ) {
            return res.status(413).json({
              error: "The image is empty or too large."
            });
          }

          lastUser.parts.push({
            inlineData: { mimeType, data: base64 }
          });
        }
      }

      const apiResponse = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": process.env.GEMINI_API_KEY
          },
          body: JSON.stringify({
            systemInstruction: {
              parts: [{ text: systemInstruction }]
            },
            contents,
            generationConfig: {
              maxOutputTokens: Number(
                process.env.MAX_OUTPUT_TOKENS || 2048
              ),
              temperature: 0.7
            }
          }),
          signal: AbortSignal.timeout(60000)
        }
      );

      const result = await apiResponse.json().catch(() => ({}));

      if (!apiResponse.ok) {
        console.error(
          "Gemini request failed:",
          apiResponse.status,
          result?.error?.message || "Unknown provider error"
        );

        return res.status(502).json({
          error: apiResponse.status === 429
            ? "The AI service is busy or its quota has been reached."
            : "Nova could not get a response from the AI service."
        });
      }

      const answer = (
        result?.candidates?.[0]?.content?.parts || []
      )
        .map(part => part.text || "")
        .join("\n")
        .trim();

      if (!answer) {
        return res.status(502).json({
          error: "The AI service returned an empty answer."
        });
      }

      return res.json({ answer, model });

    } catch (error) {
      console.error("Nova API error:", error.message);

      return res.status(500).json({
        error: "Nova encountered a server error. Please try again."
      });
    }
  }
);

app.use(express.static(path.join(__dirname, "public"), {
  extensions: ["html"],
  maxAge: process.env.NODE_ENV === "production" ? "1h" : 0
}));

app.get("/{*splat}", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, () => {
  console.log(`Nova server is running at http://localhost:${PORT}`);
});
