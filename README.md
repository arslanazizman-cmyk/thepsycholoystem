# The Psychology Stem

Full-stack psychology education, research, and mental health consultation portal built directly inside the existing website root (`d:\psyholoy stem`) with no separate project subfolder.

## Quick Start (With Backend & Database)

1. Copy `.env.example` to `.env` and set a strong `JWT_SECRET` (plus payment gateway, SMTP, and WebRTC TURN credentials when ready for production).
2. Install dependencies and start the server:
   ```bash
   npm install
   npm start
   ```
3. Open `http://localhost:3000`.

## Database & Security Architecture

- **Schema (`schema.sql`)**: Normalized relational schema covering all 25 entities (`users`, `students`, `clients`, `psychologists`, `psychologist_qualifications`, `specializations`, `appointments`, `availability`, `payments`, `payment_transactions`, `favourite_psychologists`, `messages`, `calls`, `reviews`, `courses`, `enrolments`, `webinars`, `webinar_registrations`, `notes`, `articles`, `research_work`, `certificates`, `contact_messages`, `notifications`, `audit_logs`).
- **Authentication & Security (`server.js`)**:
  - `scrypt` password hashing with per-user salts and timing-safe verification
  - `HttpOnly` JWT session cookies + role-based access control (`student`, `client`, `psychologist`, `admin`)
  - Rate limiting, Helmet security headers, XSS sanitization, and parameterised SQL queries
  - Server-side double-booking prevention, administrator verification gating for psychologists, completed-session gating for reviews, and strict client-psychologist isolation for private messages.

## Configuration Pending External Credentials

- **Payment Gateways**: Configure JazzCash, Easypaisa, and Stripe secrets in `.env` and connect verified webhook callbacks before live payments.
- **Voice & Video Calls**: Configure WebRTC signaling server and STUN/TURN credentials in `.env`.
- **Social Links & Contact**: Update `SOCIAL_LINKS_CONFIG` in `js/main.js` and contact channels in `contact.html` / `.env`.
