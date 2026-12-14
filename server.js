require("dotenv").config();

const express = require("express");
const path = require("path");
const { rateLimit } = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(self), geolocation=()");
  next();
});

app.use(express.json({ limit: "10mb" }));

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.RATE_LIMIT_PER_MINUTE || 10),
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many requests. Please wait a minute and try again." }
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
  dailyRequestCount += 1;
  return true;
}

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "Nova API",
    aiConfigured: Boolean(process.env.GEMINI_API_KEY)
  });
});

app.post("/api/chat", apiLimiter, async (req, res) => {
  try {
    if (!process.env.GEMINI_API_KEY) {
      return res.status(503).json({ error: "The Nova server has not been configured with its private Gemini key yet." });
    }
    if (!countDailyRequest()) {
      return res.status(429).json({ error: "Nova has reached its daily request limit. Please try again tomorrow." });
    }

    const body = req.body || {};
    const userText = typeof body.userText === "string" ? body.userText.trim() : "";
    const messages = Array.isArray(body.messages) ? body.messages.slice(-20) : [];
    const attachment = body.attachment && typeof body.attachment === "object" ? body.attachment : null;
    const modelTier = ["auto", "fast", "deep"].includes(body.modelTier) ? body.modelTier : "auto";
    const systemInstruction = typeof body.systemInstruction === "string"
      ? body.systemInstruction.slice(0, 1500)
      : "You are Nova, a helpful AI assistant. Use clear Markdown.";

    if (!userText && !attachment) {
      return res.status(400).json({ error: "Please enter a message or attach a file." });
    }
    if (userText.length > 12000) {
      return res.status(413).json({ error: "Your message is too long. Please keep it under 12,000 characters." });
    }

    const model = modelTier === "deep"
      ? (process.env.GEMINI_MODEL_DEEP || "gemini-2.5-pro")
      : (process.env.GEMINI_MODEL_FAST || "gemini-2.5-flash");

    const contents = messages
      .filter(m => m && (m.role === "user" || m.role === "assistant") && typeof m.text === "string")
      .map(m => ({
        role: m.role === "assistant" ? "model" : "user",
        parts: [{ text: m.text.slice(0, 12000) }]
      }));

    if (contents.length === 0 || contents[contents.length - 1].role !== "user") {
      contents.push({ role: "user", parts: [{ text: userText || "Please review the attachment." }] });
    } else if (userText && contents[contents.length - 1].parts[0].text !== userText) {
      contents[contents.length - 1].parts[0].text = userText;
    }

    const lastUser = [...contents].reverse().find(item => item.role === "user");
    if (attachment) {
      if (attachment.kind === "text") {
        const fileText = typeof attachment.data === "string" ? attachment.data.slice(0, 6000) : "";
        lastUser.parts[0].text += `\n\nAttached file (${String(attachment.name || "file").slice(0, 120)}):\n${fileText}`;
      } else if (attachment.kind === "image") {
        const mimeType = String(attachment.mimeType || "");
        const base64 = typeof attachment.data === "string" ? attachment.data : "";
        const allowedImageTypes = ["image/jpeg", "image/png", "image/webp", "image/gif"];
        if (!allowedImageTypes.includes(mimeType)) {
          return res.status(400).json({ error: "This image format is not supported. Use JPG, PNG, WEBP, or GIF." });
        }
        if (!base64 || base64.length > 7_500_000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) {
          return res.status(413).json({ error: "The image is empty or too large. Please attach a smaller image." });
        }
        lastUser.parts.push({ inlineData: { mimeType, data: base64 } });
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
          systemInstruction: { parts: [{ text: systemInstruction }] },
          contents,
          generationConfig: {
            maxOutputTokens: Number(process.env.MAX_OUTPUT_TOKENS || 2048),
            temperature: 0.7
          }
        }),
        signal: AbortSignal.timeout(60000)
      }
    );

    const result = await apiResponse.json().catch(() => ({}));
    if (!apiResponse.ok) {
      console.error("Gemini request failed:", apiResponse.status, result?.error?.message || "Unknown provider error");
      return res.status(502).json({
        error: apiResponse.status === 429
          ? "The AI service is busy or its quota has been reached. Please try again later."
          : "Nova could not get a response from the AI service. Check the server configuration and try again."
      });
    }

    const answer = (result?.candidates?.[0]?.content?.parts || [])
      .map(part => part.text || "")
      .join("\n")
      .trim();

    if (!answer) {
      return res.status(502).json({ error: "The AI service returned an empty answer. Please try again." });
    }
    return res.json({ answer, model });
  } catch (error) {
    console.error("Nova API error:", error.message);
    return res.status(500).json({ error: "Nova encountered a server error. Please try again." });
  }
});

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
