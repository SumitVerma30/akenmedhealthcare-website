# Akenmed Healthcare — original full-stack deployment

A premium corporate pharmaceutical website, product catalogue, customer account area, protected staff workspace, enquiries inbox, purchase-request workflow, audit trail and encrypted backup tools.

**This is the original Node.js + SQLite + Docker/Caddy deployment. It is not the Vercel build.** A separate Vercel-compatible version can be prepared later if required.

## Initial medicines catalogue

On first startup after this release, the database runs a one-time, transaction-protected migration for the four supplied launch products: A-sure D3, Hemeken-XT, Esoken-40 and Esoken-D. It places them in the **Medicines** category, repairs their bundled image paths, and makes them visible in the catalogue. The migration marker is stored in `app_settings`; later category, image and visibility edits made by an administrator are not overwritten on subsequent restarts. Keep the existing database volume when updating the application.

The product page opens with **Medicines** selected. Administrators can add further products in the admin product manager; new products default to the Medicines category and can be assigned another category when required.

## Navigation and sign-in

The public header now shows **Admin login** in the upper utility bar. The **Make an enquiry** navigation menu contains links for sending an enquiry, **Customer login**, and **Staff login**. The routes remain `/admin`, `/account`, and `/staff` respectively.

## Important launch scope

This release is designed to launch as a **corporate website + product information catalogue + enquiry and manually reviewed purchase-request portal**. It does not collect payments, perform online medicine checkout, accept prescription uploads, issue invoices or dispatch medicines. The payment switch is intentionally locked. Do not remove that guard simply to enable a dashboard toggle: obtain legal/regulatory review and written payment-provider approval for the exact business model, then build and test the approved checkout and webhook workflow separately.

The four initial catalogue records are seeded from the product artwork supplied with the original ZIP. Their content is marked unverified, has no price or available stock, and remains prescription/licence restricted by default. Verify each product's approved name, composition, dosage form, manufacturer/marketer details, pack, licence/registration, classification, approved label and claims before publishing or accepting purchase requests. Artwork is not a substitute for approved product documentation.

The legal pages contain starter wording. Replace it with Akenmed's actual legal entity, registered office, contact and privacy/retention details, and obtain professional review before enabling public enquiry forms or user onboarding.

## Included capabilities

- Responsive corporate home, company, quality, partnership, product portfolio, product details, privacy, terms and disclaimer pages.
- Searchable/filterable product catalogue, product data, price/stock fields, categories, product image management and publication controls.
- Customer registration and email verification; patient and medical-store account types; trade licence details remain pending until manually reviewed.
- Visible staff sign-in. No public staff registration. Only an administrator can create another administrator or employee.
- Admin and employee roles with server-enforced permissions. Employees can add draft products; an administrator must verify/publish them. Permission changes apply on the next request, including for existing sessions.
- Staff sign-in requires an email OTP. An administrator may enrol and verify a mobile number for optional MSG91 SMS fallback. Signed-in staff and customers can change their password after rechecking the current password; all existing sessions are revoked after a change.
- Admin dashboard, enquiry inbox, purchase-request review, customer/trade licence review, staff access management, sales view (paid sales remain zero while checkout is disabled), content settings, encrypted integration secrets, configurable enquiry retention, audit log, notification outbox and retry.
- Encrypted backups include a database snapshot and uploaded product images. Manual create/download/delete, daily scheduled local snapshots, retention and restore utility.
- Security headers, same-origin checks for state-changing requests, request-body limits, rate limiting, secure cookies, scrypt password hashes, hashed sessions/OTP, AES-256-GCM field encryption and audit records.
- Docker Compose with non-root Node.js container, read-only application filesystem and Caddy HTTPS reverse proxy.

## Requirements

- **Local development:** Node.js 22.16+ (the project uses Node's built-in `node:sqlite`; Node may print its experimental-feature warning), npm and a modern browser.
- **Production:** Linux VPS with Docker Engine and Docker Compose plugin, a domain whose DNS points to the VPS, ports 80 and 443 open, and persistent Docker volumes.
- **Email OTP/notifications:** Resend account, verified sender/domain and API key.
- **Optional admin SMS fallback:** MSG91 account, approved OTP Flow template configured for the integration's expected code variables, Auth Key and Template ID. Verify the live provider template in a staging environment before relying on it.

The application does not need `npm install` dependencies; it uses Node built-ins. `npm install` is harmless but not required.

## Run on your PC

1. Extract this ZIP to a normal folder, for example `C:\Projects\akenmed-healthcare`.
2. Install Node.js 22.16 or later from [nodejs.org](https://nodejs.org/).
3. Open PowerShell/Terminal in the project folder.
4. Run:

   ```powershell
   npm run setup
   ```

   Enter the initial administrator email and a long unique password. The setup creates `.env`, generates a unique encryption key and stores only a scrypt password hash. The `.env` file is private and is excluded from source control.
5. Start the site:

   ```powershell
   npm start
   ```

   **Do not launch with plain `node server.js`** when relying on `.env`: that command does not load it. Use `npm start`, or `node --env-file-if-exists=.env server.js` on Node 22.16+.

6. Open `http://localhost:3000` (or `http://127.0.0.1:3000`, consistently). For local development the API origin guard accepts these loopback addresses; production still requires the exact `APP_ORIGIN` origin. In local development only, use the visible development OTP `246810` when prompted. Never use development OTP mode on an internet-facing site.
7. Useful local pages: `/`, `/products`, `/account`, `/staff`, `/admin`, `/privacy`, `/terms`, `/disclaimer`.
8. Check the service: `http://localhost:3000/api/health`.
9. Run the automated tests with `npm test`.
10. Stop the server with `Ctrl+C`.

Local database and uploaded media are stored in `./data/` by default. Use test identities only. Keep `.env` and `data/` private; do not upload either to GitHub or send them in chat.

## Production deployment (recommended: VPS + Docker Compose + Caddy)

Use the detailed guide in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md). This is the recommended full-featured deployment because the app needs a persistent SQLite database, local private media and scheduled backup storage. Hostinger VPS is one suitable VPS option; any Linux VPS meeting the requirements can be used.

At a high level:

1. Prepare the VPS and DNS. Point the root/www hostname to the VPS public IP; open TCP 80/443 (and optionally UDP 443 for HTTP/3).
2. Copy the project to the VPS. Do not copy your local `.env` or `data/` unless you intentionally migrate encrypted data and its exact original key.
3. Create a production `.env` from `.env.example` or the secure setup output. Set `NODE_ENV=production`, exact `APP_ORIGIN=https://your-domain`, `SITE_ADDRESS=your-domain`, `DATA_DIR=/data`, `TRUST_PROXY=true`, `DEV_OTP_MODE=false`, `DATA_ENCRYPTION_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD_HASH`, `RESEND_API_KEY`, and a verified `EMAIL_FROM`.
4. Start with `docker compose up -d --build` and inspect `docker compose logs -f app caddy`.
5. Verify HTTPS, `/api/health`, OTP delivery, admin sign-in, roles, enquiry workflow, licence review and encrypted backup/restore on staging before public launch.

**First-run production boot intentionally fails closed** if the encryption key, initial admin hash, exact HTTPS origin or Resend sender/API credentials are missing. Read the exact error in container logs and fix the setting; do not weaken the preflight check.

## Documents

- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — VPS, DNS, HTTPS, Docker Compose, Hostinger VPS and production operations.
- [`docs/LOCAL-DEVELOPMENT.md`](docs/LOCAL-DEVELOPMENT.md) — local setup, test users, routes and test commands.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flows and role boundaries.
- [`docs/SECURITY-OPERATIONS.md`](docs/SECURITY-OPERATIONS.md) — encryption, secrets, backups, recovery, limitations and incident response.
- [`docs/FILE-STRUCTURE.md`](docs/FILE-STRUCTURE.md) — project file map.
- [`docs/WEBSITE-MAP.md`](docs/WEBSITE-MAP.md) — public and protected page map.
- [`docs/API-MAP.md`](docs/API-MAP.md) — server API route inventory.
- [`docs/PRODUCTION-CHECKLIST.md`](docs/PRODUCTION-CHECKLIST.md) — staging and live launch checklist.

## Security and encryption — read this carefully

- Passwords are **hashed** with scrypt; they are not reversibly encrypted.
- Email addresses and customer/staff contact data plus enquiry trade-licence numbers stored in selected sensitive fields are **field-encrypted** with AES-256-GCM. Searchable email indexes use keyed HMAC blind indexes. Session and OTP tokens are stored as keyed hashes.
- Admin integration credentials saved in settings are AES-256-GCM encrypted and are never returned from the settings API.
- Backup archives use AES-256-GCM authenticated encryption and include a database snapshot plus uploaded product images.
- The live SQLite database file is **not whole-file encrypted**. Some product data, workflow status, references, timestamps, stock and indexes remain readable in the SQLite file. Configure encrypted VPS block storage/volume and encrypted host backups. The archive is encrypted, but you must preserve the original `DATA_ENCRYPTION_KEY` separately from the server and off-site backups.
- Daily scheduled backups are local to the VPS volume. Off-site replication and external backup-failure alerting are not automatically provisioned by this app. Download/copy encrypted `.akb` files to a separate provider/location and test restores regularly.
- This configuration is a defence-in-depth baseline, not a guarantee that the website cannot be hacked or suffer downtime. Keep the OS, Docker, Node base image and dependencies patched; use least-privilege hosting access, MFA on provider accounts, monitoring, firewalling and tested recovery.

## What is not integrated / not promised

- No payment gateway or live checkout is connected. Payment remains disabled and the server rejects attempts to enable it.
- No prescription upload or medical treatment/advice workflow exists.
- No live pharmacy fulfilment, shipping, invoices, tax calculation, refund processing or inventory deduction on payment exists.
- No guaranteed regulatory classification, product approval or licence validation is inferred from product artwork.
- MSG91 is an optional adapter; test its exact live template and delivery with the business account before depending on it.
- Off-site backups, external uptime monitoring, WAF/CDN and alerting must be configured at hosting/provider level.

## Testing status

Run `npm test` on Node 22.16+. The included automated suite checks field-encryption authentication, password hashing, blind-index normalisation, static pages, key API flows, role restrictions and revocation, staff OTP, product draft/publishing safeguards, enquiry privacy controls, encrypted PII persistence, notification retry, customer verification, blocked ineligible requests, payment guard and encrypted backup/restore. A passing automated test suite does not replace staging tests with actual Resend/MSG91 accounts, domain/DNS/HTTPS, backups and regulatory review.
