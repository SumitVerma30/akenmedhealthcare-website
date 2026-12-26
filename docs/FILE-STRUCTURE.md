# File and directory map

```text
akenmed-healthcare-original-deploy/
├── README.md                  Main setup, scope and quick deployment guide
├── package.json               Node scripts and Node version requirement
├── server.js                  HTTP server, API routes, auth, permissions and static routing
├── Dockerfile                 Non-root application image
├── compose.yaml               App + Caddy + persistent volumes
├── Caddyfile                  HTTPS reverse proxy config
├── .env.example               Names/placeholders for private deployment settings
├── .gitignore                 Excludes .env, data, logs and dependencies
├── .dockerignore              Excludes secrets, source artwork and local state from image
├── src/
│   ├── db.js                  SQLite schema, seed products, settings and audit functions
│   ├── security.js            AES-GCM field crypto, HMAC indexes, scrypt and token hashing
│   ├── integrations.js        Resend email and MSG91 OTP adapters
│   └── backup.js              Database snapshot, encrypted archive, retention
├── scripts/
│   ├── setup.js               Interactive local .env and first-admin setup
│   ├── hash-password.js       Generate a scrypt hash for production bootstrap
│   └── restore-backup.js      Verify and restore encrypted archive to an empty directory
├── public/
│   ├── index.html             Corporate homepage
│   ├── products.html          Product catalogue
│   ├── product.html           Product detail template
│   ├── account.html           Customer register/login and verification
│   ├── portal.html            Customer profile and request history
│   ├── staff.html             Admin/employee staff sign-in
│   ├── admin.html             Staff control workspace
│   ├── privacy.html           Privacy notice starter
│   ├── terms.html             Terms starter
│   ├── disclaimer.html        Product/site disclaimer starter
│   └── assets/
│       ├── mark.svg           Supplied Akenmed logo mark, prepared for web use
│       ├── site.css           Corporate responsive design system
│       ├── admin.css          Admin workspace styles
│       ├── site.js            Shared public navigation/settings behaviour
│       ├── home.js            Homepage catalogue preview and contact form
│       ├── products.js        Catalogue search/filter
│       ├── product-detail.js  Product detail rendering
│       ├── account.js         Customer authentication UI
│       ├── staff.js           Staff OTP sign-in UI
│       ├── portal.js          Customer portal and purchase requests
│       ├── admin.js           Admin panels, forms and API actions
│       └── products/          Four cropped product artworks
├── source-assets/             Original uploaded product promotional sheets (not web-served)
├── docs/                      Architecture, deployment, security and page/API maps
└── test/
    ├── security.test.js       Unit tests for crypto/password/index helpers
    └── system.test.js         HTTP integration and backup/restore tests
```

Runtime writable data is outside `public/` under `DATA_DIR` (production `/data`):

```text
/data/
├── akenmed.sqlite
├── media/       Privately managed uploaded product images (served via controlled route)
└── backups/    Encrypted .akb backup archives and short-lived snapshot files
```

Never place `.env`, database, uploaded private media or backup archives inside `public/` or source control.
