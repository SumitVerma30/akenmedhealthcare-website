import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { hashPassword } from '../src/security.js';
const rl=createInterface({input:stdin,output:stdout});
try {
  const password=await rl.question('New password (12+ characters): ');
  const confirmation=await rl.question('Confirm password: ');
  if(password!==confirmation) throw new Error('Passwords do not match.');
  console.log('\nADMIN_PASSWORD_HASH='+hashPassword(password));
  console.log('Set this value in the server environment. Do not paste it into source code or chat.');
} finally {rl.close();}
