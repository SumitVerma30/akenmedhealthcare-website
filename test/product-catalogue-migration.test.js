import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { hashPassword } from '../src/security.js';

const root=resolve(import.meta.dirname,'..');
async function freePort(){const server=createServer();await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const port=server.address().port;await new Promise(resolve=>server.close(resolve));return port;}
async function startBackend(port,dataDir){
  const origin=`http://127.0.0.1:${port}`;
  const child=spawn(process.execPath,['server.js'],{cwd:root,env:{...process.env,NODE_ENV:'development',PORT:String(port),APP_ORIGIN:origin,DATA_DIR:dataDir,DATA_ENCRYPTION_KEY:'ef'.repeat(32),ADMIN_EMAIL:'admin@akenmed.test',ADMIN_PASSWORD_HASH:hashPassword('Akenmed-Migration-Admin-Password!'),DEV_OTP_MODE:'true',TRUST_PROXY:'false',RESEND_API_KEY:'',EMAIL_FROM:'',MSG91_AUTH_KEY:'',MSG91_TEMPLATE_ID:''},stdio:['ignore','pipe','pipe']});
  let logs='';child.stdout.on('data',chunk=>logs+=chunk.toString());child.stderr.on('data',chunk=>logs+=chunk.toString());
  for(let i=0;i<80;i++){if(child.exitCode!==null)throw new Error(`Backend exited during migration test: ${child.exitCode}\n${logs}`);try{const response=await fetch(`${origin}/api/health`);if(response.ok)return {child,origin,logs:()=>logs};}catch{}await new Promise(resolve=>setTimeout(resolve,100));}
  child.kill('SIGKILL');throw new Error(`Backend did not become healthy.\n${logs}`);
}
async function stopBackend(child){if(child.exitCode!==null)return;child.kill('SIGTERM');await new Promise(resolve=>{child.once('exit',resolve);setTimeout(()=>{child.kill('SIGKILL');resolve();},4000).unref();});}

test('legacy product categories migrate once into Medicines and preserve later admin edits',async(t)=>{
  const dataDir=mkdtempSync(join(tmpdir(),'akenmed-catalogue-migration-'));
  const port=await freePort();let running=await startBackend(port,dataDir);
  t.after(async()=>{if(running?.child)await stopBackend(running.child);rmSync(dataDir,{recursive:true,force:true});});
  await stopBackend(running.child);

  const database=new DatabaseSync(join(dataDir,'akenmed.sqlite'));
  database.prepare("UPDATE products SET category=CASE slug WHEN 'asure-d3' THEN 'Bone health' WHEN 'hemeken-xt' THEN 'Haematology' ELSE 'Gastroenterology' END, active=0").run();
  database.prepare("DELETE FROM app_settings WHERE key='initial_medicines_catalog_v1'").run();
  database.close();

  running=await startBackend(port,dataDir);
  const response=await fetch(`${running.origin}/api/products`);assert.equal(response.status,200);
  const catalogue=await response.json();assert.equal(catalogue.products.length,4);
  assert.deepEqual([...new Set(catalogue.products.map(product=>product.category))],['Medicines']);
  assert.ok(catalogue.products.every(product=>product.image_path.startsWith('/assets/products/')));
  assert.ok(catalogue.categories.includes('Medicines'));
  await stopBackend(running.child);

  const afterMigration=new DatabaseSync(join(dataDir,'akenmed.sqlite'));
  afterMigration.prepare("UPDATE products SET category='Specialty care' WHERE slug='asure-d3'").run();
  afterMigration.close();
  running=await startBackend(port,dataDir);
  const second=(await (await fetch(`${running.origin}/api/products`)).json()).products;
  assert.equal(second.find(product=>product.slug==='asure-d3').category,'Specialty care','the one-time migration must not overwrite later admin edits');
});
