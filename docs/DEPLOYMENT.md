# Production deployment — Linux VPS, Docker Compose and Caddy

This application uses a persistent Node.js process and SQLite. The supported full-feature deployment in this package is a Linux VPS with Docker Compose and Caddy. It is not configured as a Vercel serverless project.

## 1. Prepare the VPS

Choose a current supported Ubuntu/Debian VPS (for example, a Hostinger VPS). Use a plan with enough disk for the SQLite database, uploaded images, backups and Docker images. For a small brochure/catalogue start, 2 vCPU and 2–4 GB RAM is a reasonable starting point; scale based on traffic and backups.

- Create a non-root deployment user and use SSH keys.
- Install Docker Engine and the Docker Compose plugin from the official Docker documentation for the VPS operating system.
- Configure the host firewall to allow SSH only from trusted IPs where practical, and inbound TCP 80/443. Do not publish port 3000; Compose exposes it only on the internal Docker network.
- Enable provider-level disk/volume encryption where available.
- Turn on MFA for the VPS/domain/Resend/MSG91 provider accounts.

## 2. DNS and hostname

At your domain DNS provider, create an `A` record for the hostname you intend to use (for example `www`) pointing to the VPS public IPv4 address. If using IPv6, create the matching `AAAA` record only when IPv6 is configured and reachable. Remove incorrect parking records. Wait until DNS resolves to the VPS before requesting certificates.

This template supports one canonical hostname. If you need both apex and `www`, choose one canonical host and add a redirect/second Caddy site block after confirming DNS for both.

## 3. Copy the application

Upload/extract the project to a protected folder such as `/opt/akenmed`. Do not copy a development `.env` or local `data/` folder blindly. Keep the original source art under `source-assets/`; it is not copied into the production image and is not publicly served.

## 4. Create production secrets

Create `.env` with file permissions restricted to the deployment user (`chmod 600 .env`). Start from `.env.example` and set all values:

```dotenv
NODE_ENV=production
PORT=3000
SITE_ADDRESS=www.your-real-domain.in
APP_ORIGIN=https://www.your-real-domain.in
DATA_DIR=/data
TRUST_PROXY=true
DEV_OTP_MODE=false
DATA_ENCRYPTION_KEY=<64 hexadecimal characters from a secure random generator>
ADMIN_EMAIL=your-admin@your-real-domain.in
ADMIN_PASSWORD_HASH=<scrypt hash generated from your long admin password>
ADMIN_PHONE=
RESEND_API_KEY=<Resend API key>
EMAIL_FROM=Akenmed Healthcare <verified-sender@your-real-domain.in>
MSG91_AUTH_KEY=
MSG91_TEMPLATE_ID=
```

Generate a key once, retain a protected recovery copy outside the VPS, and never rotate it without a documented field re-encryption migration. Example Linux key generation: `openssl rand -hex 32`. Protect the output and do not paste it into chat or commit it.

Generate the initial administrator hash on a trusted machine with the project script:

```bash
npm run admin:hash
```

Enter a unique password of at least 12 characters and copy only the generated scrypt hash into `ADMIN_PASSWORD_HASH`. Alternatively use the setup tool to generate a starting configuration, then carefully change the deployment-specific settings above. Do not put the plaintext password in `.env`.

## 5. Resend email sender

Create a Resend account and verify the sending domain. Add the DNS records Resend provides (usually domain verification plus SPF/DKIM, and DMARC is recommended). Create a restricted API key. Set `RESEND_API_KEY` and a verified `EMAIL_FROM` sender in `.env`.

The initial administrator login requires email OTP; production startup deliberately fails closed if email is not configured. The notification outbox sends reference-only alert emails to `ADMIN_EMAIL`; sensitive customer content remains in the protected staff workspace.

## 6. Build and start

From `/opt/akenmed`:

```bash
docker compose config
docker compose up -d --build
docker compose ps
docker compose logs -f app caddy
```

Caddy obtains and renews HTTPS certificates when the hostname resolves correctly and ports 80/443 are reachable. Check the logs for certificate issuance and confirm the hostname serves HTTPS. The app container is non-root, read-only except `/data`, with a private named volume for SQLite/media/backups. Caddy data/config volumes persist certificates.

If `docker compose config` reports a missing variable, correct `.env`. If app exits, inspect `docker compose logs app`; production preflight validates `APP_ORIGIN`, admin bootstrap and Resend email configuration. Do not remove those checks.

## 7. First production sign-in and settings

1. Open `https://www.your-real-domain.in/staff`.
2. Sign in with the initial admin email/password; complete email OTP.
3. Open `/admin` and enter the actual company phone, email, registered office address and public website text.
4. Replace the privacy wording and legal-page starter text with actual company-approved policies. Review consent wording and retention. Only after legal review, enable the privacy-reviewed and public enquiry settings.
5. Verify each product against approved packaging/documentation; enter correct price/stock and product classification. Leave prescription/licence restrictions enabled unless an authorised professional confirms otherwise.
6. Create employees and grant only the minimum permissions they need. Staff registration is not public.
7. Enrol and verify the administrator recovery mobile from Admin Settings only after MSG91 credentials/template have been configured and tested.
8. Create an encrypted manual backup, download it, copy it offsite and perform a restore drill in a separate empty directory/environment.

## 8. Updates

Before updating, create/download an encrypted backup and preserve `.env` plus the exact encryption key separately. Copy the new version, inspect its release notes/schema changes, then:

```bash
docker compose up -d --build
docker compose ps
docker compose logs --since=10m app caddy
```

Re-run the production smoke checks in `PRODUCTION-CHECKLIST.md`. Never delete the named `akenmed_data` volume when updating.

## 9. Hostinger note

For full functionality, use a **Hostinger VPS** with Docker and persistent volumes. A managed Node.js hosting product may not provide the Docker/Caddy/SQLite persistence model described here; do not deploy this compose setup to a static/shared hosting plan. Confirm the selected Hostinger plan permits Docker and provides root/SSH access before purchasing.

## 10. Rollback and restore

- Keep at least one tested encrypted backup from before the release.
- Stop the app before replacing the SQLite file.
- Follow `SECURITY-OPERATIONS.md` to restore to an empty directory using the original encryption key.
- Validate the restored database with the app health endpoint and test logins in staging before switching traffic.
- Do not overwrite a damaged production volume without a separate copy and a pre-restore backup.

## 11. External services not provisioned automatically

Configure off-site backup replication, uptime monitoring, alerting, DNS provider MFA, VPS snapshots, firewall rules, host-disk encryption and provider-account recovery. The application schedules local encrypted backups but cannot create a separate cloud account or offsite storage destination by itself.
