# Nova AI Assistant

Nova is a browser-based chat interface served by a Node.js backend. The Gemini API key is read only by the backend from the `GEMINI_API_KEY` environment variable; it is not stored in the HTML or browser local storage.

## 1. Install

Install Node.js, open a terminal in this project folder, then run:

```bash
npm install
```

## 2. Configure your private key

1. Copy `.env.example` and name the copy `.env`.
2. Open `.env` and replace `PASTE_YOUR_NEW_KEY_HERE` with your new Gemini API key.
3. Keep `.env` private. Do not upload it to GitHub, share it, or put the key in `public/index.html`.

The previously embedded key was removed from the HTML. Since that key was revoked, this project does not use it.

## 3. Run Nova locally

```bash
npm start
```

Open `http://localhost:3000` in your browser. The top-right status should say **Backend Connected**.

## Important before public launch

This is a local-development starter, not yet a production-safe public service. The included per-IP rate limit and daily request ceiling are basic safeguards, not user authentication. Before making the service publicly available, add real user authentication, per-account quotas, monitoring, HTTPS hosting, and a persistent usage/billing limit. A public unauthenticated endpoint can still be abused and generate Gemini charges.

## Hosting

Deploy the Node.js service on a host that supports Node.js. Set `GEMINI_API_KEY` and the other environment variables in the host's private Environment Variables / Secrets settings. Do not commit `.env`.

The server serves the frontend from `public/` and exposes:
- `GET /api/health`
- `POST /api/chat`

## Android APK

The web app and backend must be deployed and tested before packaging the frontend with Capacitor. The APK must call your deployed HTTPS backend; never include the Gemini key in the APK. Add authentication and usage controls before public distribution.
