# IMMORTAL Friends Community

A private friends platform built with Node.js, Express, SQLite, Socket.IO and Safaricom Daraja STK Push.

## Included
- Individual member accounts created by the administrator and one seeded administrator
- Dashboard and basic financial analytics
- Live group chat
- Events and adventures
- Suggestions and voting
- Notifications
- Contribution history and group expenses
- Daraja STK Push request and callback handling
- Admin member management

## 1. Install prerequisites
Install Node.js 20 or newer from https://nodejs.org/ and Visual Studio Code from https://code.visualstudio.com/.

Restart VS Code after installing Node.js. Open the IMMORTAL folder in VS Code.

## 2. Configure environment
Copy `.env.example` and rename the copy to `.env`.
Change:
- `SESSION_SECRET` to a long random secret.
- `ADMIN_EMAIL` to your own email.
- `ADMIN_PASSWORD` to a strong password of at least 10 characters.

Keep `.env` private. Never upload it to GitHub or share it.

## 3. Install and run
Open Terminal > New Terminal in VS Code, then run:

```bash
npm install
npm run dev
```

Open http://localhost:3000 in Chrome.

Sign in using the admin email and password you put in `.env`. The app creates the administrator the first time it starts if no administrator exists.

## 4. Create member accounts
Sign in as administrator, open **Admin control**, and create accounts for your friends. Give each member their login details privately. Public registration is disabled by default; create member accounts from Admin control. You can enable public registration by setting `ALLOW_PUBLIC_REGISTRATION=true` in `.env`, but that is not recommended for a private group.

The database is created automatically at `data/immortal.sqlite`.

## 5. Configure Safaricom M-Pesa Daraja
1. Register/sign in at https://developer.safaricom.co.ke/.
2. Create an app and obtain the Consumer Key and Consumer Secret.
3. Start with sandbox credentials and the sandbox test shortcode/passkey supplied in the Daraja portal.
4. Put the values into `.env`: `MPESA_ENV=sandbox`, `MPESA_CONSUMER_KEY`, `MPESA_CONSUMER_SECRET`, `MPESA_SHORTCODE`, and `MPESA_PASSKEY`.
5. Deploy the app to a host that supports Node.js and configure a public HTTPS callback URL ending in `/api/mpesa/callback`. Set it as `MPESA_CALLBACK_URL`.
6. Configure the Daraja app and test phone numbers as required by Safaricom's sandbox.
7. Test a payment in sandbox before requesting production access. Switch to `MPESA_ENV=production` only after Safaricom has approved and supplied production credentials.

**Important:** `localhost` is not reachable by Safaricom. The callback URL must be public HTTPS. A successful STK prompt is not proof of payment; the app only marks a contribution paid after a successful callback. For production use, add callback signature/validation controls and reconcile transactions against Safaricom records.

## 6. Security before public launch
This is a starter MVP, not a completed security audit. Before inviting the public:
- Use HTTPS and set `NODE_ENV=production`.
- Set a strong random `SESSION_SECRET`.
- Add a password reset process and stronger account verification.
- Add CSRF protections for every state-changing route and validate callback authenticity.
- Add account lockout / rate limiting to login and registration.
- Back up `data/` regularly and restrict server/database access.
- Review privacy, retention, financial reconciliation and applicable Kenyan data-protection obligations.
- Consider moving to PostgreSQL for a larger community.

## Project structure
```text
IMMORTAL/
  public/
    index.html
    style.css
    app.js
  data/                 # created automatically; do not share
  .env                  # create from .env.example; keep private
  .env.example
  package.json
  server.js
  README.md
```

## Notes
- All amounts are stored as whole KES.
- The first administrator is created from `.env`. The app enforces one administrator account.
- A member's M-Pesa payment is linked to their account.
- The current overdue-payment feature does not yet enforce a contribution schedule. Add a contribution plan/deadline module before using automatic missed-payment alerts.
