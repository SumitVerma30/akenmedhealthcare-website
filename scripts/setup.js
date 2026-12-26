import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { randomBytes } from 'node:crypto';
import { writeFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { hashPassword } from '../src/security.js';

const rl=createInterface({input:stdin,output:stdout});
try {
  const file=resolve('.env');
  if(existsSync(file)) {
    const overwrite=(await rl.question('.env already exists. Replace it with a new local setup? Type YES to continue: ')).trim();
    if(overwrite!=='YES') { console.log('Setup cancelled; existing .env was not changed.'); process.exitCode=1; }
    else await configure(true);
  } else await configure(false);
} finally { rl.close(); }

async function configure(overwrite=false){
  const email=(await rl.question('Initial administrator email: ')).trim().toLowerCase();
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw new Error('Enter a valid administrator email.');
  const password=await rl.question('Initial administrator password (12+ characters): ');
  if(password.length<12||password.length>256) throw new Error('Password must be between 12 and 256 characters.');
  const confirm=await rl.question('Confirm administrator password: ');
  if(password!==confirm) throw new Error('The passwords do not match.');
  const phone=(await rl.question('Optional recovery mobile in international format (e.g. +919876543210), or press Enter: ')).trim();
  if(phone&&!/^\+[1-9]\d{7,14}$/.test(phone)) throw new Error('Phone must use international format.');
  const hash=hashPassword(password),key=randomBytes(32).toString('hex');
  const lines=[
    '# Private local environment. Do not commit or share this file.',
    'NODE_ENV=development','PORT=3000','APP_ORIGIN=http://localhost:3000','DATA_DIR=./data','TRUST_PROXY=false',
    `DATA_ENCRYPTION_KEY=${key}`,`ADMIN_EMAIL=${email}`,`ADMIN_PASSWORD_HASH=${hash}`,`ADMIN_PHONE=${phone}`,'DEV_OTP_MODE=true',
    'RESEND_API_KEY=','EMAIL_FROM=','MSG91_AUTH_KEY=','MSG91_TEMPLATE_ID=',''
  ];
  writeFileSync(resolve('.env'),lines.join('\n'),{mode:0o600,flag:overwrite?'w':'wx'});
  console.log('\nLocal configuration created in .env (permissions 0600).');
  console.log('Run: npm start');
  console.log('Open: http://localhost:3000');
  console.log('In development only, OTP is 246810. Never enable DEV_OTP_MODE in production.');
  console.log('The encryption key is essential to decrypt stored information and backups. Keep a separate recovery copy.');
}
