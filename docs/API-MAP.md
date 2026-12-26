# API route map

All API routes are same-origin. State-changing requests require the configured exact `Origin`. Responses carrying private account data use `Cache-Control: no-store`.

## Public

| Method | Route | Function |
|---|---|---|
| GET | `/api/health` | Basic app and SQLite availability check; no secret/config detail |
| GET | `/api/site-settings` | Public website copy/contact/enquiry flag |
| GET | `/api/products` | Active catalogue, optional `q` and `category` filters |
| GET | `/api/products/:slug` | Active product detail |
| POST | `/api/inquiries` | Submit enquiry if privacy review and form switch are enabled |

## Customer authentication and workspace

| Method | Route | Function |
|---|---|---|
| POST | `/api/auth/register` | Register patient or medical-store account; sends verification OTP |
| POST | `/api/auth/verify-email` | Verify email OTP and create customer session |
| POST | `/api/auth/login` | Customer email/password login after email verification; creates a customer session |
| GET | `/api/auth/session` | Current customer session summary |
| POST | `/api/auth/logout` | Revoke current session |
| POST | `/api/auth/change-password` | Recheck current password, change hash and revoke sessions |
| GET | `/api/orders` | List own purchase requests |
| POST | `/api/orders` | Create manually reviewed request only when product/account gates pass |

## Staff authentication/security

| Method | Route | Function |
|---|---|---|
| POST | `/api/staff/login` | Staff password check and OTP challenge |
| POST | `/api/staff/verify-otp` | Verify staff OTP and create staff session |
| GET | `/api/staff/session` | Staff session/role/permissions |
| POST | `/api/staff/logout` | Revoke current staff session |
| POST | `/api/staff/security/phone/start` | Admin-only SMS recovery phone enrolment challenge |
| POST | `/api/staff/security/phone/verify` | Verify/enrol admin recovery phone |

There is intentionally no public staff-registration endpoint.

## Admin/employee workspace

Protected routes under `/api/admin/*` enforce roles and permission scopes. Only admins manage staff, global settings, payments, backups, integrations, audit and notification outbox. Employees see only features granted by their current permission list.

| Method | Route | Function |
|---|---|---|
| GET | `/api/admin/dashboard` | Dashboard metrics |
| GET / POST | `/api/admin/products` | List or create product; employee create is forced to a draft |
| PUT / DELETE | `/api/admin/products/:id` | Admin product edit/hide operations |
| POST | `/api/admin/product-images` | Validate/optimise upload and store in private media area |
| GET / PATCH | `/api/admin/inquiries` and enquiry detail route | View/manage enquiry inbox and workflow |
| GET / PATCH | `/api/admin/orders` and request detail route | View/manage manual purchase requests |
| GET / PATCH | `/api/admin/customers` and customer detail route | View customer details; review trade licence state |
| GET / POST / PATCH | `/api/admin/staff` and `/api/admin/staff/:id` | Admin-only staff create, role, permissions and active state |
| GET | `/api/admin/sales` | Sales view where granted; real paid sales require a future approved payment integration |
| GET / PUT | `/api/admin/settings` | Website/privacy settings, integration status, encrypted credentials and backup retention |
| POST | `/api/admin/retention/cleanup` | Admin-triggered run of expired enquiry and linked outbox deletion, using configured retention days |
| GET / PUT | `/api/admin/payments` | Reports/maintains locked payment state; cannot enable checkout |
| GET / POST | `/api/admin/backups` | List/create encrypted local archive |
| GET / DELETE | `/api/admin/backups/:filename` | Download/delete archive |
| GET | `/api/admin/notifications` | Notification outbox status |
| POST | `/api/admin/notifications/:id/retry` | Retry a failed/not-configured alert, within retry limits |
| GET | `/api/admin/audit` | Admin audit trail |
| GET | `/api/admin/export` | Admin data export excluding passwords, OTPs and sessions |

For exact request/response field names, inspect route handlers in `server.js` and the browser client code in `public/assets/`.
