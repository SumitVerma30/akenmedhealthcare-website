import { backup } from 'node:sqlite';
import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { readdirSync, readFileSync, writeFileSync, rmSync, mkdirSync, statSync, chmodSync, existsSync } from 'node:fs';
import { join, basename } from 'node:path';
import { db, dbPath, mediaDir, backupDir, nowIso } from './db.js';

const keyHex = process.env.DATA_ENCRYPTION_KEY || '';
if (process.env.NODE_ENV === 'production' && !/^[0-9a-f]{64}$/i.test(keyHex)) throw new Error('Backup encryption requires DATA_ENCRYPTION_KEY.');
const key = /^[0-9a-f]{64}$/i.test(keyHex) ? Buffer.from(keyHex,'hex') : Buffer.alloc(32, 9);

function encryptArchive(bytes) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(bytes), cipher.final()]);
  return Buffer.concat([Buffer.from('AKENMED1'), iv, cipher.getAuthTag(), encrypted]);
}

export function decryptArchive(archive) {
  if (archive.subarray(0,8).toString() !== 'AKENMED1' || archive.length < 36) throw new Error('Invalid Akenmed backup file.');
  const iv = archive.subarray(8,20);
  const tag = archive.subarray(20,36);
  const decipher = createDecipheriv('aes-256-gcm',key,iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(archive.subarray(36)),decipher.final()]);
}

export async function createEncryptedBackup({ type='manual', actor='system' }={}) {
  const stamp = new Date().toISOString().replace(/[:.]/g,'-');
  const tmp = join(backupDir,`.snapshot-${process.pid}-${Date.now()}.sqlite`);
  try {
    await backup(db,tmp,{rate:100});
    const media = {};
    for (const file of readdirSync(mediaDir)) {
      const full = join(mediaDir,file);
      if (statSync(full).isFile() && /^[0-9a-f-]{36}\.png$/i.test(file)) media[file] = readFileSync(full).toString('base64');
    }
    const database = readFileSync(tmp);
    const payload = {
      format:'akenmed-backup-v1', createdAt:nowIso(), type, actor,
      database:database.toString('base64'),
      media,
      sha256:createHash('sha256').update(database).digest('hex'),
    };
    const packed = gzipSync(Buffer.from(JSON.stringify(payload)),{level:9});
    const encrypted = encryptArchive(packed);
    const filename = `akenmed-${type}-${stamp}.akb`;
    writeFileSync(join(backupDir,filename),encrypted,{flag:'wx',mode:0o600});
    return { filename, bytes:encrypted.length, created_at:payload.createdAt, sha256:payload.sha256 };
  } finally {
    try { rmSync(tmp,{force:true}); } catch {}
  }
}

export function listBackups() {
  return readdirSync(backupDir).filter((f)=>/^akenmed-(manual|scheduled)-[\w-]+\.akb$/.test(f)).map((filename)=>{
    const full=join(backupDir,filename); const s=statSync(full);
    return {filename,bytes:s.size,created_at:s.mtime.toISOString()};
  }).sort((a,b)=>b.created_at.localeCompare(a.created_at));
}
export function backupPath(filename) {
  if (!/^akenmed-(manual|scheduled)-[\w-]+\.akb$/.test(filename)) return null;
  const full=join(backupDir,basename(filename));
  return existsSync(full)?full:null;
}
export function deleteBackup(filename) {
  const full=backupPath(filename); if(!full) return false;
  rmSync(full,{force:true}); return true;
}
export function pruneBackups(retentionDays=30) {
  const cutoff=Date.now()-Math.max(1,Math.min(365,Number(retentionDays)||30))*86400000;
  let removed=0;
  for(const item of listBackups()) if(new Date(item.created_at).getTime()<cutoff){deleteBackup(item.filename);removed++;}
  return removed;
}

// Used by scripts/restore-backup.js. Run only with the application stopped.
export function restoreEncryptedBackup(archivePath, targetDataDir) {
  const plain=gunzipSync(decryptArchive(readFileSync(archivePath)));
  const payload=JSON.parse(plain.toString('utf8'));
  if(payload.format!=='akenmed-backup-v1' || !payload.database || !payload.sha256) throw new Error('Backup manifest is invalid.');
  const database=Buffer.from(payload.database,'base64');
  if(createHash('sha256').update(database).digest('hex')!==payload.sha256) throw new Error('Database checksum does not match. Backup may be corrupt.');
  mkdirSync(targetDataDir,{recursive:true,mode:0o700});
  const dbTarget=join(targetDataDir,'akenmed.sqlite');
  writeFileSync(dbTarget,database,{mode:0o600});
  const mediaTarget=join(targetDataDir,'media'); mkdirSync(mediaTarget,{recursive:true,mode:0o700});
  for(const [filename,encoded] of Object.entries(payload.media||{})){
    if(!/^[0-9a-f-]{36}\.png$/i.test(filename)) continue;
    writeFileSync(join(mediaTarget,filename),Buffer.from(encoded,'base64'),{mode:0o600});
  }
  try { chmodSync(targetDataDir,0o700);chmodSync(dbTarget,0o600);chmodSync(mediaTarget,0o700); } catch {}
  return {createdAt:payload.createdAt,files:Object.keys(payload.media||{}).length,bytes:database.length};
}
