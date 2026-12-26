# Architecture and feature boundaries

## Runtime shape

```text
Browser
  │ HTTPS
  ▼
Caddy reverse proxy (TLS, gzip/zstd)
  │ private Docker network
  ▼
Node.js 22 HTTP application
  ├── Static HTML/CSS/JS and product artwork
  ├── JSON API + sessions + roles/permissions
  ├── SQLite database (/data/akenmed.sqlite)
  ├── Private uploaded product media (/data/media)
  ├── Encrypted backups (/data/backups)
  ├── Resend email API (OTP and reference-only notifications)
  └── Optional MSG91 OTP API (verified admin phone fallback)
```

There is no frontend framework build. The site is a static multi-page frontend with progressive JavaScript. API and pages are served by the same Node process/origin. The app uses Node built-ins and native SQLite; no third-party npm runtime package is needed.

## Main data domains

- `users`: patient and medical-store accounts, password hash, encrypted identity/contact fields, email verification and manual trade licence status.
- `staff`: admins/employees, password hash, encrypted email/name/mobile and permissions.
- `sessions`: keyed hash of random session token, actor identity/type, idle/absolute expiry and keyed hashes of request metadata.
- `otp_challenges`: short-lived OTP challenge, attempt limit, keyed hash for email/dev codes or MSG91 provider verification; encrypted destination.
- `products`: catalogue identity, composition/form/category, description, image, price/stock/minimum, publication verification and prescription/licence flags.
- `inquiries`: encrypted contact details/message and trade-licence number, consent wording version, workflow state.
- `order_requests`: encrypted line-item snapshot/address/notes, manual-review status, trade/licence snapshot and payment status.
- `notification_outbox`: reference-only admin email alerts, delivery state, retries and encrypted error detail.
- `audit_log`: event, actor, entity, limited structured details and keyed IP hash.
- `app_settings`: AES-256-GCM encrypted text settings and provider secrets.

## Role model

### Public visitor

Can read public company pages and products and submit enquiries only after admin-approved privacy/consent wording is saved and enquiry forms are enabled. Cannot see staff/customer data or create staff accounts.

### Customer account

Can register as patient or medical store, verify email and see their own profile/request history. Medical-store licence information is submitted for manual administrator review; it is not auto-verified. Customer accounts cannot access staff endpoints.

### Employee

Only admins create employees. Every employee is given explicit granular permissions (view/add/edit/publish products, view/manage enquiries/orders/customers, sales/report views). Server routes enforce these permissions. Product addition is forced into an unpublished draft with conservative controls; an admin must verify and publish. Employees cannot manage team, admin settings, payment controls, backup files or the audit log.

### Administrator

Admins have full application access and can create other admin/employee accounts, disable them, grant/revoke employee permissions, manage catalogue, review enquiries/purchase requests/trade licences, view sales data, configure content/integrations, and manage local encrypted backups and audit log. External DNS/hosting/firewall/payment-provider permissions remain outside the app.

## Product and order flow

1. Admin imports/edits product information and verifies it against approved product documentation.
2. Catalogue page displays only active products. Verification status is visible to staff.
3. Customer creates an account and verifies email.
4. Purchase request checks product active/verified status, stock, minimum order, prescription flag and medical-store licence status.
5. If an item is prescription-restricted, or a trade customer has no verified licence, the request is blocked. No prescription upload or checkout exists.
6. Eligible request is saved for manual review; no payment is captured and no automated medicine fulfilment is done.

## Payment boundary

Payment endpoints are deliberately hard-blocked. There is no Razorpay/UPI/card SDK, webhook, capture/refund or payment reconciliation implementation in this project. Do not label a manual purchase request as a completed sale. The Sales view only counts records with a `paid` payment status; with the checkout disabled this should remain zero unless an approved payment integration is separately implemented and tested.

## Security boundaries

- Browser and API share a same-origin deployment.
- State-changing API calls require the exact configured `Origin`.
- Staff/customer session token is random and only its keyed hash is stored.
- Role/permission is loaded from the database on each request, so revocation is effective without relying on stale claims in the browser. Rate-limit counters are process-local, so keep one app instance with SQLite and add a trusted edge/WAF rate limiter before multi-instance deployment.
- All public/private routes use server-side access checks; hiding a button in JavaScript is not the authorization boundary.
- Persistent state resides under private `/data`, never within public static directories.
