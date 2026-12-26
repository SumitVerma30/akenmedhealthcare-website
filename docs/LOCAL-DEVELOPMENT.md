# Local development and PC testing

## Prerequisites

- Node.js 22.16 or later, npm and a browser.
- The platform uses Node's native `node:sqlite` module and no third-party runtime npm packages. Node may display an experimental-feature warning for SQLite.

## First run

```bash
npm run setup
npm start
```

The interactive setup asks for the first admin email/password and optional recovery mobile. It writes a private `.env` file, generates a 32-byte `DATA_ENCRYPTION_KEY`, and derives a scrypt password hash. On Windows, run in PowerShell from the extracted project folder. Do not share `.env`.

**Important:** use `npm start` so Node loads the project's `.env` file. Running `node server.js` directly does **not** load `.env`, so the encryption key, admin email/hash, OTP mode and origin settings may be missing. If you specifically want to launch the file directly, use `node --env-file-if-exists=.env server.js` (Node 22.16+).

Open the site using one consistent local address: `http://localhost:3000`. The development origin guard also accepts `http://127.0.0.1:3000` and `http://[::1]:3000`; do not mix the site URL and API URL across different hostnames.

Open:

- `http://localhost:3000/` — public home
- `http://localhost:3000/products` — product catalogue
- `http://localhost:3000/account` — customer registration/sign-in
- `http://localhost:3000/staff` — employee/admin sign-in
- `http://localhost:3000/admin` — admin workspace
- `http://localhost:3000/portal` — signed-in customer portal
- `http://localhost:3000/api/health` — basic service/database check

In local development only, the one-time code is displayed in the browser and is `246810`. It is not a real delivery channel. Production mode ignores this switch and rejects `DEV_OTP_MODE=true` behaviour.

## Test suite

```bash
npm test
```

The system test starts an isolated temporary server/database, drives HTTP requests through the application, checks protected endpoints and performs an encrypted backup/restore test. It does not call real Resend or MSG91 services and does not verify a public domain.

## Local administrator workflow

1. Sign in at `/staff` with the admin email and original password entered during setup (the password hash is stored in `.env`; do not enter the hash in the login form).
2. Complete local OTP with `246810` while `DEV_OTP_MODE=true`. In local mode this is displayed by the login form; Resend/MSG91 are not contacted.
3. Use `/admin` for Overview, Products, Enquiries, Requests, Customers, Team & Access, Sales, Settings, Payments, Backups and Audit.
4. Before public enquiry form testing, enter reviewed privacy text and enable the privacy-reviewed/enquiry settings. In production, do this only after your actual privacy notice has been approved.
5. Create employees/admins from Team & Access. There is no public staff registration.
6. An `ADMIN_PHONE` supplied during setup is stored as an unverified recovery number. After first login, open Admin Settings → Security, request a phone verification code and verify it before SMS fallback is treated as enrolled.
6. Add a product as an employee to confirm it is saved as a draft. An administrator must verify its information and publish it.

## Reset test data

Stop the server, move or delete the local `data/` directory, then restart. A new database and the four starter products are created. This permanently removes the local test accounts, submissions and backups. Do not do this to production data.

## Useful commands

```bash
npm test
npm start
npm run admin:hash
npm run backup:restore -- path/to/akenmed-manual-YYYY-MM-DDTHH-MM-SS-sssZ.akb ./data-restored
```

For restore, preserve and supply the exact original `DATA_ENCRYPTION_KEY`; the target directory must be empty. Prefer the documented restore procedure with the service stopped. Never test restore over the live data directory.
