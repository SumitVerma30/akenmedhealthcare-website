import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { hashPassword } from '../src/security.js';

const root=resolve(import.meta.dirname,'..');
async function freePort(){const server=createServer();await new Promise(r=>server.listen(0,'127.0.0.1',r));const p=server.address().port;await new Promise(r=>server.close(r));return p;}
async function waitFor(url,child){for(let i=0;i<80;i++){if(child.exitCode!==null)throw new Error(`Test server exited early: ${child.exitCode}`);try{const r=await fetch(url);if(r.ok)return;}catch{}await new Promise(r=>setTimeout(r,100));}throw new Error('Test server did not become healthy.');}
function responseCookie(response){const header=response.headers.get('set-cookie')||'';return header.split(';')[0];}

test('full website, accounts, staff permissions, privacy, notifications and backup flows',async(t)=>{
  const dataDir=mkdtempSync(join(tmpdir(),'akenmed-test-'));
  const port=await freePort();
  const origin=`http://127.0.0.1:${port}`;
  const adminPassword='Akenmed-Admin-Password-2026!';
  const child=spawn(process.execPath,['server.js'],{cwd:root,env:{...process.env,NODE_ENV:'development',PORT:String(port),APP_ORIGIN:origin,DATA_DIR:dataDir,DATA_ENCRYPTION_KEY:'ab'.repeat(32),ADMIN_EMAIL:'admin@akenmed.test',ADMIN_PASSWORD_HASH:hashPassword(adminPassword),DEV_OTP_MODE:'true',TRUST_PROXY:'false',RESEND_API_KEY:'',EMAIL_FROM:'',MSG91_AUTH_KEY:'',MSG91_TEMPLATE_ID:''},stdio:['ignore','pipe','pipe']});
  let logs='';child.stdout.on('data',d=>logs+=d.toString());child.stderr.on('data',d=>logs+=d.toString());
  t.after(async()=>{child.kill('SIGTERM');await new Promise(r=>{if(child.exitCode!==null)return r();child.once('exit',r);setTimeout(()=>{child.kill('SIGKILL');r();},4000).unref();});rmSync(dataDir,{recursive:true,force:true});});
  await waitFor(`${origin}/api/health`,child);
  const req=async(path,{method='GET',body,cookie,withOrigin=true}={})=>{
    const headers={};if(body!==undefined)headers['content-type']='application/json';if(withOrigin)headers.origin=origin;if(cookie)headers.cookie=cookie;
    const r=await fetch(`${origin}${path}`,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
    const data=await r.json().catch(()=>null);return {r,data};
  };

  const home=await fetch(origin);assert.equal(home.status,200);const homeHtml=await home.text();assert.match(homeHtml,/Healthcare/);assert.match(homeHtml,/name="subject"/,'contact form must send the required subject');assert.match(homeHtml,/name="licenceNumber"/,'trade enquiry must collect a licence number');assert.equal(home.headers.get('x-frame-options'),'DENY');assert.match(home.headers.get('content-security-policy'),/frame-ancestors 'none'/);
  for(const path of ['/products','/account','/staff','/admin','/privacy','/terms','/disclaimer'])assert.equal((await fetch(`${origin}${path}`)).status,200,path);
  assert.equal((await fetch(`${origin}/assets/products/asure-d3.png`)).status,200);
  assert.equal((await (await req('/api/health')).r).status,200);
  const products=(await req('/api/products')).data.products;assert.equal(products.length,4);
  assert.deepEqual(products.map(p=>p.slug).sort(),['asure-d3','esoken-40','esoken-d','hemeken-xt']);

  const badOrigin=await req('/api/auth/logout',{method:'POST',body:{},withOrigin:false});assert.equal(badOrigin.r.status,403);
  const localhostOrigin=`http://localhost:${port}`;
  const localhostLogin=await fetch(`${localhostOrigin}/api/staff/login`,{method:'POST',headers:{origin:localhostOrigin,'content-type':'application/json'},body:JSON.stringify({email:'missing@akenmed.test',password:'Wrong-Password-123!'})});
  assert.equal(localhostLogin.status,401,'localhost alias is accepted in development and reaches credential validation');
  const foreignOrigin=await fetch(`${origin}/api/staff/login`,{method:'POST',headers:{origin:'https://attacker.example','content-type':'application/json'},body:JSON.stringify({email:'missing@akenmed.test',password:'Wrong-Password-123!'})});
  assert.equal(foreignOrigin.status,403,'foreign origins remain blocked in development');
  assert.equal((await req('/api/staff/register',{method:'POST',body:{email:'open@akenmed.test',password:'not-a-real-password'}})).r.status,404,'public staff registration must not exist');

  const adminLogin=await req('/api/staff/login',{method:'POST',body:{email:'admin@akenmed.test',password:adminPassword}});
  assert.equal(adminLogin.r.status,200);assert.equal(adminLogin.data.mfaRequired,true);assert.equal(adminLogin.data.role,'admin');
  const adminVerify=await req('/api/staff/verify-otp',{method:'POST',body:{challengeId:adminLogin.data.challengeId,code:adminLogin.data.developmentCode}});
  assert.equal(adminVerify.r.status,200);const adminCookie=responseCookie(adminVerify.r);assert.match(adminCookie,/akenmed_session=/);
  assert.equal((await req('/api/admin/dashboard',{cookie:adminCookie})).r.status,200);
  const adminSession=(await req('/api/staff/session',{cookie:adminCookie})).data.staff;
  const demoteLastAdmin=await req(`/api/admin/staff/${adminSession.id}`,{method:'PATCH',cookie:adminCookie,body:{role:'employee',active:true}});assert.equal(demoteLastAdmin.r.status,409,'the last active admin cannot demote themselves');

  const employeeCreate=await req('/api/admin/staff',{method:'POST',cookie:adminCookie,body:{name:'Product Staff',email:'staff@akenmed.test',password:'Akenmed-Staff-Password-2026!',role:'employee',permissions:['products.view','products.add']}});
  assert.equal(employeeCreate.r.status,201);
  const employeeLogin=await req('/api/staff/login',{method:'POST',body:{email:'staff@akenmed.test',password:'Akenmed-Staff-Password-2026!'}});
  assert.equal(employeeLogin.r.status,200);assert.equal(employeeLogin.data.mfaRequired,true,'employee login must also require an OTP');
  const employeeVerify=await req('/api/staff/verify-otp',{method:'POST',body:{challengeId:employeeLogin.data.challengeId,code:employeeLogin.data.developmentCode}});
  assert.equal(employeeVerify.r.status,200);const employeeCookie=responseCookie(employeeVerify.r);
  assert.equal((await req('/api/admin/staff',{cookie:employeeCookie})).r.status,403,'employees cannot manage accounts');
  assert.equal((await req('/api/admin/inquiries',{cookie:employeeCookie})).r.status,403,'employees cannot view inquiries without permission');
  const employeeProduct=await req('/api/admin/products',{cookie:employeeCookie});assert.equal(employeeProduct.r.status,200);
  const draft=await req('/api/admin/products',{method:'POST',cookie:employeeCookie,body:{slug:'staff-created-product',name:'Staff Draft',ingredient:'Verified details pending',dosage_form:'Tablet',category:'Other',description:'Draft for administrator review.',image_path:'/assets/products/asure-d3.png',price_paise:null,stock:0,min_order:1,prescription_required:false,licence_required:false,content_verified:true,active:true}});
  assert.equal(draft.r.status,201);assert.equal(draft.data.product.active,false);assert.equal(draft.data.product.content_verified,false);assert.equal(draft.data.product.prescription_required,true);
  assert.equal((await req(`/api/admin/products/${draft.data.product.id}`,{method:'PUT',cookie:employeeCookie,body:{}})).r.status,403,'employee cannot edit products');
  const revoke=await req(`/api/admin/staff/${employeeCreate.data.staff.id}`,{method:'PATCH',cookie:adminCookie,body:{active:true,permissions:['products.view']}});assert.equal(revoke.r.status,200);
  const blockedAdd=await req('/api/admin/products',{method:'POST',cookie:employeeCookie,body:{slug:'revoked-draft',name:'Blocked Draft',ingredient:'Not allowed',dosage_form:'Tablet',category:'Other',description:'Should not be added.',image_path:'/assets/products/asure-d3.png',price_paise:null,stock:0,min_order:1,prescription_required:true,licence_required:true,content_verified:false,active:false}});assert.equal(blockedAdd.r.status,403,'permission revocation applies to existing sessions immediately');
  const secondAdmin=await req('/api/admin/staff',{method:'POST',cookie:adminCookie,body:{name:'Second Administrator',email:'admin2@akenmed.test',password:'Akenmed-Second-Admin-2026!',role:'admin',permissions:[]}});assert.equal(secondAdmin.r.status,201);assert.deepEqual(secondAdmin.data.staff.permissions,['*']);
  const salesEmployee=await req('/api/admin/staff',{method:'POST',cookie:adminCookie,body:{name:'Sales Viewer',email:'sales@akenmed.test',password:'Akenmed-Sales-Password-2026!',role:'employee',permissions:['sales.view']}});assert.equal(salesEmployee.r.status,201);
  const salesLogin=await req('/api/staff/login',{method:'POST',body:{email:'sales@akenmed.test',password:'Akenmed-Sales-Password-2026!'}});
  const salesVerify=await req('/api/staff/verify-otp',{method:'POST',body:{challengeId:salesLogin.data.challengeId,code:salesLogin.data.developmentCode}});const salesCookie=responseCookie(salesVerify.r);
  assert.equal((await req('/api/admin/sales',{cookie:salesCookie})).r.status,200,'sales.view permission grants the sales report');
  assert.equal((await req('/api/admin/dashboard',{cookie:salesCookie})).r.status,403,'sales.view does not implicitly grant the general dashboard');

  const settings=await req('/api/admin/settings',{cookie:adminCookie});assert.equal(settings.r.status,200);assert.equal(settings.data.settings.enquiriesEnabled,false);
  const enabled=await req('/api/admin/settings',{method:'PUT',cookie:adminCookie,body:{heroTitle:'Healthcare,\nconsidered.',heroText:'A considered healthcare partner.',aboutText:'Responsible, reliable business relationships.',email:'contact@akenmed.test',phone:'+91 90000 00000',address:'Registered office address placeholder, India',footerLine:'Healthcare partnerships, built on trust.',privacyText:'This is test-only privacy wording for enabling a test enquiry form. No real visitors are involved.',consentVersion:'test-1',privacyReviewed:true,enquiriesEnabled:true,backupRetentionDays:30}});
  assert.equal(enabled.r.status,200);assert.equal(enabled.data.settings.enquiriesEnabled,true);
  const enquiry=await req('/api/inquiries',{method:'POST',body:{type:'general',name:'Test Contact',email:'private@example.test',company:'Test Company',phone:'+919876543210',subject:'Business partnership enquiry',message:'Please share additional information about your professional portfolio.',consent:true}});
  assert.equal(enquiry.r.status,201);assert.match(enquiry.data.reference,/^ENQ-/);
  const buyerMissingLicence=await req('/api/inquiries',{method:'POST',body:{type:'buyer',name:'Trade Contact',email:'trade@example.test',company:'Medical Store',phone:'+919876543210',subject:'Trade supply discussion',message:'Please contact us with the required trade documents and process.',consent:true}});assert.equal(buyerMissingLicence.r.status,400,'trade enquiry must require a licence number');
  const buyerEnquiry=await req('/api/inquiries',{method:'POST',body:{type:'buyer',name:'Trade Contact',email:'trade@example.test',company:'Medical Store',phone:'+919876543210',licenceNumber:'DL-TEST-12345',subject:'Trade supply discussion',message:'Please contact us with the required trade documents and process.',consent:true}});assert.equal(buyerEnquiry.r.status,201);
  await new Promise(r=>setTimeout(r,150));
  const outbox=await req('/api/admin/notifications',{cookie:adminCookie});assert.equal(outbox.r.status,200);assert.equal(outbox.data.notifications.length,2);assert.equal(outbox.data.notifications[0].status,'failed');
  const retry=await req(`/api/admin/notifications/${outbox.data.notifications[0].id}/retry`,{method:'POST',cookie:adminCookie,body:{}});assert.equal(retry.r.status,200);assert.equal(retry.data.notification.status,'failed');

  const sqlite=new DatabaseSync(join(dataDir,'akenmed.sqlite'),{readOnly:true});
  const privateRow=sqlite.prepare('SELECT name_enc,email_enc,message_enc FROM inquiries ORDER BY created_at LIMIT 1').get();
  assert.ok(privateRow);assert.ok(!privateRow.name_enc.includes('Test Contact'));assert.ok(!privateRow.email_enc.includes('private@example.test'));assert.ok(!privateRow.message_enc.includes('professional portfolio'));
  const tradePrivateRow=sqlite.prepare("SELECT licence_no_enc FROM inquiries WHERE type='buyer' LIMIT 1").get();assert.ok(tradePrivateRow.licence_no_enc);assert.ok(!tradePrivateRow.licence_no_enc.includes('DL-TEST-12345'),'trade licence number is encrypted at rest');
  sqlite.close();

  const customer=await req('/api/auth/register',{method:'POST',body:{accountType:'patient',name:'Customer Test',phone:'+919812345678',email:'customer@akenmed.test',password:'Akenmed-Customer-Password-2026!',acceptTerms:true}});
  assert.equal(customer.r.status,201);assert.ok(customer.data.userId);assert.ok(customer.data.developmentCode);
  const verified=await req('/api/auth/verify-email',{method:'POST',body:{userId:customer.data.userId,challengeId:customer.data.challengeId,code:customer.data.developmentCode}});
  assert.equal(verified.r.status,200);const customerCookie=responseCookie(verified.r);
  assert.equal((await req('/api/auth/session',{cookie:customerCookie})).data.authenticated,true);
  assert.equal((await req('/api/orders',{cookie:customerCookie})).r.status,200);
  const notEligible=await req('/api/orders',{method:'POST',cookie:customerCookie,body:{items:[{productId:products[0].id,quantity:1}],deliveryAddress:'123 Test Street, Jammu, India',notes:'Test only'}});
  assert.equal(notEligible.r.status,400,'unverified seed product cannot be ordered');
  assert.equal((await req('/api/admin/dashboard',{cookie:customerCookie})).r.status,401,'customers cannot access staff dashboard');

  const payments=await req('/api/admin/payments',{cookie:adminCookie});assert.equal(payments.r.status,200);assert.equal(payments.data.enabled,false);
  const enablePayment=await req('/api/admin/payments',{method:'PUT',cookie:adminCookie,body:{enabled:true}});assert.equal(enablePayment.r.status,423,'payment enablement remains compliance-gated');
  const backup=await req('/api/admin/backups',{method:'POST',cookie:adminCookie,body:{}});assert.equal(backup.r.status,201);
  const backupPath=join(dataDir,'backups',backup.data.backup.filename);
  const backupBytes=readFileSync(backupPath);assert.equal(backupBytes.subarray(0,8).toString(),'AKENMED1');
  const restoredDir=join(dataDir,'restored');
  const restored=spawnSync(process.execPath,['scripts/restore-backup.js',backupPath,restoredDir],{cwd:root,env:{...process.env,DATA_ENCRYPTION_KEY:'ab'.repeat(32)},encoding:'utf8'});
  assert.equal(restored.status,0,`backup restore failed: ${restored.stderr}`);
  const restoredDb=new DatabaseSync(join(restoredDir,'akenmed.sqlite'),{readOnly:true});
  assert.equal(restoredDb.prepare('SELECT count(*) AS n FROM products').get().n,5);
  assert.equal(restoredDb.prepare('SELECT count(*) AS n FROM inquiries').get().n,2);
  restoredDb.close();
  const retentionDb=new DatabaseSync(join(dataDir,'akenmed.sqlite'));retentionDb.prepare('UPDATE inquiries SET created_at=? WHERE rowid=(SELECT rowid FROM inquiries ORDER BY created_at ASC LIMIT 1)').run(new Date(Date.now()-400*86400000).toISOString());retentionDb.close();
  const retention=await req('/api/admin/retention/cleanup',{method:'POST',cookie:adminCookie,body:{}});assert.equal(retention.r.status,200);assert.equal(retention.data.deleted,1,'expired enquiry and its outbox record are purged');
  const afterRetention=new DatabaseSync(join(dataDir,'akenmed.sqlite'),{readOnly:true});assert.equal(afterRetention.prepare('SELECT count(*) AS n FROM inquiries').get().n,1);assert.equal(afterRetention.prepare('SELECT count(*) AS n FROM notification_outbox').get().n,1);afterRetention.close();
  assert.equal((await req('/api/admin/backups',{cookie:employeeCookie})).r.status,403,'backup access is admin only');
  const passwordChange=await req('/api/auth/change-password',{method:'POST',cookie:customerCookie,body:{currentPassword:'Akenmed-Customer-Password-2026!',newPassword:'Akenmed-Customer-New-Password-2026!'}});
  assert.equal(passwordChange.r.status,200,'customer can change their password with current-password verification');
  assert.equal((await req('/api/auth/session',{cookie:customerCookie})).data.authenticated,false,'password change revokes existing sessions');
  const customerLogin=await req('/api/auth/login',{method:'POST',body:{email:'customer@akenmed.test',password:'Akenmed-Customer-New-Password-2026!'}});
  assert.equal(customerLogin.r.status,200,'new customer password works after change');

  assert.equal(logs.includes('Unhandled request error:'),false,`Unexpected server error in test logs:\n${logs}`);
});
