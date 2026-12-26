import test from 'node:test';
import assert from 'node:assert/strict';
import { encrypt, decrypt, hashPassword, verifyPassword, blindIndex } from '../src/security.js';

test('field encryption authenticates ciphertext and round-trips values',()=>{
  const value='Private customer record: customer@example.test';
  const encrypted=encrypt(value);
  assert.notEqual(encrypted,value);
  assert.equal(decrypt(encrypted),value);
  const parts=encrypted.split(':');
  parts[3]=(parts[3][0]==='a'?'b':'a')+parts[3].slice(1);
  assert.throws(()=>decrypt(parts.join(':')));
});

test('password storage is a one-way scrypt hash',()=>{
  const password='Akenmed-Test-Password-2026!';
  const encoded=hashPassword(password);
  assert.notEqual(encoded,password);
  assert.match(encoded,/^scrypt\$32768\$8\$1\$/);
  assert.equal(verifyPassword(password,encoded),true);
  assert.equal(verifyPassword('wrong-password',encoded),false);
});

test('email blind index is case- and whitespace-normalised',()=>{
  assert.equal(blindIndex('Admin@Example.com'),blindIndex(' admin@example.com '));
});
