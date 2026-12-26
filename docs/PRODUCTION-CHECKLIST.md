# Staging and production launch checklist

## Company and product approval

- [ ] Confirm the exact legal company name, CIN/GSTIN where applicable, registered office, operating address and public contact information.
- [ ] Replace all starter privacy/terms/disclaimer text and have qualified counsel/privacy lead review it.
- [ ] Confirm applicable drug-manufacturing/marketing/distribution licences and whether company/product information may be published.
- [ ] Verify each product's approved label, composition, dosage form, pack size, manufacturer/marketer, licence/registration, Rx classification, claims and images against approved records.
- [ ] Keep prescription/licence restrictions on until an authorised professional confirms product eligibility.
- [ ] Do not claim GMP/WHO/ISO certifications or quality approvals unless documented and authorised for publication.

## Hosting and secrets

- [ ] Domain DNS resolves to the VPS; only intended canonical host is configured.
- [ ] Host firewall: SSH restricted, TCP 80/443 open; no public 3000.
- [ ] Provider-level disk/volume encryption enabled where available.
- [ ] `.env` permissions are restricted; no secrets committed to Git.
- [ ] `DATA_ENCRYPTION_KEY` generated securely, backed up separately and tested.
- [ ] `ADMIN_PASSWORD_HASH` is from a unique 12+ character password; bootstrap admin email confirmed.
- [ ] `APP_ORIGIN` is the exact canonical HTTPS origin; `SITE_ADDRESS` matches DNS.
- [ ] `DEV_OTP_MODE=false`; `NODE_ENV=production`; Resend verified sender/API key configured.
- [ ] Provider accounts use MFA and recovery details are controlled.

## Staging smoke tests

- [ ] `docker compose config` and `docker compose up -d --build` succeed.
- [ ] `docker compose ps` shows healthy application and running Caddy.
- [ ] TLS certificate is valid; HTTP redirects/serves canonical HTTPS according to Caddy.
- [ ] Home, products, account, staff, portal, admin and legal pages load on mobile and desktop.
- [ ] `/api/health` returns `200` and database `connected`.
- [ ] Initial admin email OTP arrives; invalid/expired/replayed OTP is rejected.
- [ ] Create second admin and employee; verify public employee registration does not exist.
- [ ] Grant employee only product view/add; confirm employee cannot manage staff, settings, backups, audit, payments or enquiries without permission.
- [ ] Revoke permission and confirm an existing employee session loses access on the next request.
- [ ] Employee-created products remain drafts; admin can verify and publish after checking approved documentation.
- [ ] Customer registration and email verification work; medical-store licence is pending until admin review.
- [ ] Contact form remains disabled until privacy language is approved and setting enabled; then submit a test enquiry and verify outbox alert and staff inbox.
- [ ] Notification retry works in staging; provider failure is visible without leaking customer details in email.
- [ ] Ineligible products/prescription flags block purchase requests; no payment request can be enabled.
- [ ] Create encrypted manual backup, download it, copy offsite and test restore on an isolated empty data directory.
- [ ] Restart/rebuild application without losing data; confirm named volume persists.
- [ ] Test disk-space alerts, external uptime monitoring and provider recovery.

## Live launch

- [ ] Remove test accounts/submissions and rotate test credentials/secrets.
- [ ] Replace placeholders with verified company contact/legal text.
- [ ] Re-confirm catalogue product restrictions and content approval.
- [ ] Enable public forms only after legal review.
- [ ] Ensure off-site encrypted backup copy and key recovery process exist.
- [ ] Have a named person responsible for patching, account access, incident response and backups.
- [ ] Monitor server logs and provider status after launch.

## Scope reminder

This package is not a live medicine checkout or payment integration. Do not advertise payment, cart, online prescription submission, confirmed stock reservation or home delivery. Obtain legal/regulatory sign-off and written provider approval before adding those features.
