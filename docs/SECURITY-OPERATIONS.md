# Security operations, encryption and recovery

## Cryptographic controls in this application

- **Field encryption:** AES-256-GCM with a fresh random 96-bit nonce per value and authentication tag. HKDF derives purpose-specific keys (field encryption, blind indexing, sessions and OTPs) from the single 32-byte `DATA_ENCRYPTION_KEY`.
- **Searchable email:** case/whitespace-normalised email is indexed with keyed HMAC-SHA-256. Raw email value is stored separately as authenticated ciphertext.
- **Passwords:** scrypt with a random salt and fixed cost parameters. Passwords are one-way hashed, not encrypted. Minimum 12 characters; the app never stores the plaintext password.
- **Sessions:** random 256-bit token sent in an HttpOnly, SameSite=Strict cookie; only its keyed HMAC is stored. Staff session maximum is 12 hours with 30-minute idle expiry. Customer sessions have a seven-day maximum with the same idle timeout. Production cookies are Secure.
- **OTP:** email/development OTP is stored as keyed HMAC; challenges expire after five minutes and permit at most five attempts. MSG91 codes are verified by MSG91 and never stored as plaintext.
- **Backups:** SQLite snapshot plus uploaded product images are gzip packed and wrapped with AES-256-GCM. Restore verifies authenticated decryption, archive format, SQLite magic, SHA-256 checksum and image file format/size before writing into an empty directory.
- **Secrets:** provider API keys saved through Admin Settings are encrypted and are never returned by the settings API. The Resend API key in environment is not stored in code.

## What is not encrypted

This is not whole-file database encryption. Product names/compositions, catalogue fields, row IDs, timestamps, workflow states, stock, some account metadata, audit-event fields, references and keyed email indexes are visible to someone who can read the SQLite file. Selected personally identifying information, sensitive messages, mobile numbers, licence details and provider credentials are field-encrypted. Product artwork must be public to render and is not encrypted.

Enable provider-level encryption for VPS disks/volumes/snapshots and host backup storage. The encrypted `.akb` archive is an additional layer, not a substitute for encrypted disks and access controls. Offsite copies must be in a separate account/provider or location.

## Key management — essential

1. Generate `DATA_ENCRYPTION_KEY` once with a secure random generator.
2. Store one protected recovery copy in a password manager or organisational secrets vault separate from the VPS.
3. Restrict `.env` to the deployment account (`chmod 600`); never commit or email it.
4. Do not rotate the key by simply replacing the environment variable. Existing encrypted values and backups become unreadable. A key rotation requires a planned re-encryption migration and verified dual-key backup strategy.
5. Protect the key recovery copy with access control and MFA; record who may access it.

Losing the key means encrypted fields and backup archives cannot be decrypted. A backup without its original key is not a recoverable backup.

## Backup policy

- The app creates scheduled encrypted local snapshots and supports manual encrypted backups from Admin Settings.
- Retention defaults to 30 days (configurable within 7–365 days). Pruning runs as part of the scheduled backup cycle.
- Local backup files reside inside `/data/backups`. They are on the same VPS volume and therefore are not off-site disaster recovery.
- Enquiry data retention defaults to 365 days and is configurable in Admin Settings (30–1,825 days). The scheduled maintenance pass removes expired enquiry records and their linked notification outbox entries; admins can run cleanup manually. Confirm the chosen period matches the approved privacy notice and any applicable legal retention requirements. Enquiry data already captured in older encrypted backups remains in those archives until backup retention removes them.
- Admin should regularly download/copy `.akb` files to a separate encrypted off-site destination. Use provider lifecycle retention/immutability where appropriate.
- Test restore into a new empty directory/isolated staging VM regularly; record restore date, duration and validation results.
- Backup alerts are shown in Admin Settings; the application does not send dedicated alert notifications for every scheduled backup failure in this release.

## Restore procedure

1. Obtain the `.akb` file and the exact original `DATA_ENCRYPTION_KEY` from separate protected sources.
2. Stop the app (`docker compose stop app`). Keep a separate copy of the current `/data` volume before making changes.
3. On a trusted host with Node 22.16+, put the archive in a restricted directory and run:

   ```bash
   DATA_ENCRYPTION_KEY='<original-64-hex-key>' node scripts/restore-backup.js /path/to/akenmed-manual-....akb /path/to/empty-restore-target
   ```

4. Review the restore output. The target directory must be empty; the script refuses to overwrite existing contents.
5. Restore the generated `akenmed.sqlite` and `media/` into a controlled copy of the app data volume, preserving ownership and restrictive permissions. Do not start two app instances against the same SQLite file.
6. Start in staging first. Verify health, admin OTP, products and a sample encrypted record. Only then plan production cutover.

## Access and operations

- Use SSH keys; disable password SSH where feasible; restrict SSH source IPs.
- Enable MFA for VPS provider, registrar/DNS, Resend, MSG91 and Git hosting.
- Give staff only the minimum role permissions. Disable accounts immediately when employment/contract access ends.
- Use separate admin accounts per person; do not share initial credentials. Change the staff password from the workspace sidebar and customer password from the customer portal; the endpoint verifies the current password and revokes existing sessions.
- Review audit events, login/provider logs and outbox failures.
- Keep system packages, Docker, base image and Node runtime patched. Rebuild images regularly.
- Use external uptime/availability monitoring and host resource/disk alerts; do not rely only on `/api/health`.

## Incident response

1. Restrict/disable compromised account and revoke its sessions; if compromise is suspected, stop public writes or take the service offline.
2. Preserve logs and a copy of the current volume for analysis.
3. Rotate compromised provider credentials (Resend/MSG91) in provider and app settings.
4. If field-encryption key exposure is suspected, treat existing records as exposed. Plan key rotation and re-encryption; replacing the key alone will break decryption.
5. Patch the cause, restore only from a known-good backup and test in isolation before reopening traffic.
6. Notify affected users/authorities as required by applicable law and professional advice.

No application is guaranteed hack-proof or outage-proof. Security depends on code, hosting, credentials, people, provider controls, patching, monitoring and recovery practice together.
