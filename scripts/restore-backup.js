import { createDecipheriv, createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, chmodSync, statSync } from 'node:fs';
import { resolve, join, basename } from 'node:path';

const backupPath=resolve(process.argv[2]||'');
const target=resolve(process.argv[3]||'./data-restored');
const keyHex=process.env.DATA_ENCRYPTION_KEY||'';
if(!process.argv[2]||!process.argv[3]) {
  console.error('Usage: DATA_ENCRYPTION_KEY=<64-hex-key> node scripts/restore-backup.js <backup.akb> <empty-target-directory>');
  process.exit(2);
}
if(!/^[0-9a-f]{64}$/i.test(keyHex)) throw new Error('DATA_ENCRYPTION_KEY must be the original 64-character key.');
if(!existsSync(backupPath)||!statSync(backupPath).isFile()||!/^akenmed-(manual|scheduled)-[\w-]+\.akb$/.test(basename(backupPath))) throw new Error('Select a valid Akenmed .akb backup file.');
const archive=readFileSync(backupPath);
if(archive.length>750*1024*1024) throw new Error('Backup is larger than the 750 MB restore safety limit.');
if(archive.subarray(0,8).toString()!=='AKENMED1'||archive.length<36) throw new Error('Backup header is invalid.');
const decipher=createDecipheriv('aes-256-gcm',Buffer.from(keyHex,'hex'),archive.subarray(8,20));
decipher.setAuthTag(archive.subarray(20,36));
const packed=Buffer.concat([decipher.update(archive.subarray(36)),decipher.final()]);
const payload=JSON.parse(gunzipSync(packed,{maxOutputLength:1024*1024*1024}).toString('utf8'));
if(payload.format!=='akenmed-backup-v1'||typeof payload.database!=='string'||typeof payload.sha256!=='string') throw new Error('Backup manifest is invalid.');
const database=Buffer.from(payload.database,'base64');
if(database.subarray(0,16).toString()!=='SQLite format 3\u0000') throw new Error('Backup database is not a SQLite database.');
if(createHash('sha256').update(database).digest('hex')!==payload.sha256) throw new Error('Database checksum failed.');
if(existsSync(target)&&readdirSync(target).length) throw new Error('Restore target must be an empty directory.');
mkdirSync(target,{recursive:true,mode:0o700});
const dbTarget=join(target,'akenmed.sqlite');writeFileSync(dbTarget,database,{flag:'wx',mode:0o600});
const mediaTarget=join(target,'media');mkdirSync(mediaTarget,{recursive:true,mode:0o700});
const media=payload.media&&typeof payload.media==='object'?Object.entries(payload.media):[];
if(media.length>10000) throw new Error('Backup contains too many media files.');
for(const [filename,encoded] of media){
  if(!/^[0-9a-f-]{36}\.png$/i.test(filename)||typeof encoded!=='string') throw new Error('Backup media manifest contains an invalid filename.');
  const image=Buffer.from(encoded,'base64');
  if(image.length<24||image.length>2*1024*1024||image.subarray(0,8).toString('hex')!=='89504e470d0a1a0a') throw new Error(`Backup image ${filename} did not pass validation.`);
  writeFileSync(join(mediaTarget,filename),image,{flag:'wx',mode:0o600});
}
for(const dir of [target,mediaTarget])try{chmodSync(dir,0o700);}catch{}
try{chmodSync(dbTarget,0o600);}catch{}
console.log(`Restore verified: ${payload.createdAt||'unknown date'}`);
console.log(`Database: ${database.length} bytes; media files: ${media.length}`);
console.log(`Restored to: ${target}`);
console.log('Do not start the service until you have reviewed the restored files and confirmed DATA_ENCRYPTION_KEY is the original key.');
