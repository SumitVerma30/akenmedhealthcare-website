import { createServer } from 'node:http';
import { readFileSync, writeFileSync, existsSync, createReadStream, readdirSync, statSync, chmodSync, mkdirSync } from 'node:fs';
import { join, extname, resolve, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { db, dbPath, publicDir, dataDir, mediaDir, backupDir, nowIso, newId, settingGet, settingSet, addAudit } from './src/db.js';
import { encrypt, decrypt, encryptJson, decryptJson, blindIndex, hashIp, hashSession, hashOtp, verifyOtpHash, hashPassword, verifyPassword, newSessionToken, newOtp, randomToken, safeEqualText } from './src/security.js';
import { sendEmail, sendSmsOtp, verifySmsOtp, integrationStatus } from './src/integrations.js';
import { createEncryptedBackup, listBackups, backupPath, deleteBackup, pruneBackups } from './src/backup.js';

const PORT = Number(process.env.PORT || 3000);
const PRODUCTION = process.env.NODE_ENV === 'production';
const DEV_OTP = process.env.DEV_OTP_MODE === 'true' && !PRODUCTION;
const APP_ORIGIN = process.env.APP_ORIGIN || `http://localhost:${PORT}`;
const COOKIE_NAME = 'akenmed_session';
const SESSION_IDLE_MS = 30 * 60 * 1000;
const SESSION_MAX_MS = 12 * 60 * 60 * 1000;
const CUSTOMER_SESSION_MAX_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_JSON_BYTES = 128 * 1024;
const MAX_IMAGE_BYTES = 2 * 1024 * 1024;
const PERMISSIONS = [
  'products.view','products.add','products.edit','products.publish',
  'inquiries.view','inquiries.manage','orders.view','orders.manage',
  'customers.view','customers.verify','sales.view','reports.view',
];
const MIME = {
  '.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8',
  '.svg':'image/svg+xml','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp',
  '.ico':'image/x-icon','.txt':'text/plain; charset=utf-8','.xml':'application/xml; charset=utf-8',
};

if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error('PORT must be a valid TCP port.');
if (PRODUCTION) {
  if (!process.env.APP_ORIGIN || new URL(APP_ORIGIN).protocol !== 'https:' || new URL(APP_ORIGIN).origin !== APP_ORIGIN) throw new Error('Set APP_ORIGIN to your exact HTTPS site origin.');
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD_HASH) throw new Error('Set ADMIN_EMAIL and ADMIN_PASSWORD_HASH before production start.');
  const status = integrationStatus();
  if (!status.email) throw new Error('Configure Resend email OTP before the first production administrator login. MSG91 can be enrolled later as an SMS fallback.');
}

const loginBuckets = new Map();
const sendBuckets = new Map();
const DUMMY_HASH = hashPassword('not-a-real-password-used-for-timing-only');
const origin = new URL(APP_ORIGIN).origin;

function json(res,status,payload,headers={}) {
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers});
  res.end(JSON.stringify(payload));
}
function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  res.setHeader('Cross-Origin-Opener-Policy','same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies','none');
  res.setHeader('Content-Security-Policy',[
    "default-src 'self'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
    "img-src 'self' data:", "object-src 'none'", "script-src 'self'", "style-src 'self'",
    "connect-src 'self'", "upgrade-insecure-requests",
  ].join('; '));
  res.setHeader('Cache-Control','no-store');
  if (PRODUCTION) res.setHeader('Strict-Transport-Security','max-age=31536000; includeSubDomains');
}
function clientIp(req) {
  if (process.env.TRUST_PROXY === 'true' && typeof req.headers['x-forwarded-for']==='string') return req.headers['x-forwarded-for'].split(',').pop().trim().slice(0,80) || 'unknown';
  return req.socket.remoteAddress || 'unknown';
}
function rateLimit(map,key,{limit=8,windowMs=15*60*1000}={}) {
  const now=Date.now(); const item=map.get(key);
  if (!item || now>=item.until) { map.set(key,{count:1,until:now+windowMs}); return true; }
  if(item.count>=limit) return false;
  item.count++; return true;
}
setInterval(()=>{const now=Date.now();for(const map of [loginBuckets,sendBuckets])for(const [k,v] of map)if(now>v.until)map.delete(k);},60_000).unref();

async function readJson(req,maxBytes=MAX_JSON_BYTES) {
  if(!req.headers['content-type']?.toLowerCase().startsWith('application/json')) throw Object.assign(new Error('Expected an application/json request.'),{status:415});
  let size=0;const chunks=[];
  for await(const chunk of req){size+=chunk.length;if(size>maxBytes)throw Object.assign(new Error('Request is too large.'),{status:413});chunks.push(chunk);}
  try{return JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{throw Object.assign(new Error('Request body is not valid JSON.'),{status:400});}
}
const clean=(v,max=500)=>typeof v==='string'?v.trim().replace(/[\u0000-\u001f\u007f]/g,'').slice(0,max):'';
const emailNorm=(v)=>clean(v,254).toLowerCase();
const validEmail=(v)=>/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v);
const validPhone=(v)=>/^\+?[1-9]\d{7,14}$/.test(String(v||'').replace(/[\s()-]/g,''));
const parseCookie=(header='')=>Object.fromEntries(header.split(';').map((p)=>p.trim().split(/=(.*)/s).slice(0,2)).filter(([k,v])=>k&&v!==undefined));
function setSessionCookie(res,token,maxAge) {
  const secure=PRODUCTION?'; Secure':'';
  res.setHeader('Set-Cookie',`${COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(maxAge/1000)}${secure}`);
}
function clearSessionCookie(res) { res.setHeader('Set-Cookie',`${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${PRODUCTION?'; Secure':''}`); }
function requireSameOrigin(req,res) {
  const requestOrigin=req.headers.origin;
  let allowed=Boolean(requestOrigin && requestOrigin===origin);
  // In local development, browsers commonly use either localhost or 127.0.0.1
  // for the same loopback server. Permit only those explicit loopback origins;
  // production continues to require an exact APP_ORIGIN match.
  if(!allowed && !PRODUCTION && typeof requestOrigin==='string'){
    const localOrigins=new Set([
      `http://localhost:${PORT}`,
      `http://127.0.0.1:${PORT}`,
      `http://[::1]:${PORT}`,
    ]);
    allowed=localOrigins.has(requestOrigin);
  }
  if(!allowed){json(res,403,{error:'This request origin is not allowed. Open the site using the configured APP_ORIGIN and restart with the project .env loaded.'});return false;}
  return true;
}
function getSession(req) {
  const raw=parseCookie(req.headers.cookie||'')[COOKIE_NAME];
  if(!raw || raw.length>100) return null;
  const tokenHash=hashSession(raw);
  const row=db.prepare('SELECT * FROM sessions WHERE token_hash=?').get(tokenHash);
  if(!row) return null;
  const now=Date.now();
  if(Date.parse(row.expires_at)<=now || now-Date.parse(row.last_seen_at)>SESSION_IDLE_MS){db.prepare('DELETE FROM sessions WHERE token_hash=?').run(tokenHash);return null;}
  let actor;
  if(row.actor_type==='staff'){
    const staff=db.prepare('SELECT * FROM staff WHERE id=? AND active=1').get(row.actor_id);
    if(!staff)return null;
    actor={id:staff.id,type:'staff',role:staff.role,email:decrypt(staff.email_enc),name:decrypt(staff.name_enc),phone:decrypt(staff.phone_enc),phoneVerified:Boolean(staff.phone_verified),permissions:staff.role==='admin'?['*']:JSON.parse(staff.permissions_json||'[]')};
  }else{
    const user=db.prepare('SELECT * FROM users WHERE id=? AND active=1').get(row.actor_id);
    if(!user)return null;
    actor={id:user.id,type:'customer',role:'customer',email:decrypt(user.email_enc),name:decrypt(user.name_enc),phone:decrypt(user.phone_enc),accountType:user.account_type,company:decrypt(user.company_enc),licenceStatus:user.licence_status,emailVerified:Boolean(user.email_verified)};
  }
  db.prepare('UPDATE sessions SET last_seen_at=? WHERE token_hash=?').run(nowIso(),tokenHash);
  return actor;
}
function createSession(req,res,actorId,actorType) {
  const token=newSessionToken();const tokenHash=hashSession(token);const now=nowIso();
  const maxAge=actorType==='customer'?CUSTOMER_SESSION_MAX_MS:SESSION_MAX_MS;
  const expires=new Date(Date.now()+maxAge).toISOString();
  db.prepare('INSERT INTO sessions(token_hash,actor_id,actor_type,created_at,last_seen_at,expires_at,ip_hash,user_agent_hash) VALUES(?,?,?,?,?,?,?,?)')
    .run(tokenHash,actorId,actorType,now,now,expires,hashIp(clientIp(req)),hashIp(req.headers['user-agent']||''));
  setSessionCookie(res,token,maxAge);
}
function destroySession(req,res) {
  const raw=parseCookie(req.headers.cookie||'')[COOKIE_NAME];
  if(raw)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hashSession(raw));
  clearSessionCookie(res);
}
function permission(actor,scope,res) {
  if(!actor || actor.type!=='staff'){json(res,401,{error:'Staff sign-in required.'});return false;}
  if(actor.role==='admin' || actor.permissions.includes('*') || actor.permissions.includes(scope))return true;
  json(res,403,{error:'Your staff account does not have permission for this action.'});return false;
}
function adminOnly(actor,res) {
  if(!actor || actor.type!=='staff'){json(res,401,{error:'Administrator sign-in required.'});return false;}
  if(actor.role!=='admin'){json(res,403,{error:'Only an administrator can perform this action.'});return false;}
  return true;
}
function audit(actor,req,event,entityType='system',entityId=null,detail={}) {
  try{addAudit({actorId:actor?.id||null,actorRole:actor?.role||'public',event,entityType,entityId,detail,ipHash:hashIp(clientIp(req))});}catch(e){console.error('Audit write failed:',e.message);}
}
function staffView(row) {
  return {id:row.id,email:decrypt(row.email_enc),name:decrypt(row.name_enc),role:row.role,permissions:row.role==='admin'?['*']:JSON.parse(row.permissions_json||'[]'),phone:row.phone_enc?decrypt(row.phone_enc):'',phoneVerified:Boolean(row.phone_verified),active:Boolean(row.active),createdAt:row.created_at};
}
function productView(row) {
  return {...row,prescription_required:Boolean(row.prescription_required),licence_required:Boolean(row.licence_required),content_verified:Boolean(row.content_verified),active:Boolean(row.active)};
}
function publicProduct(row) {
  return {id:row.id,slug:row.slug,name:row.name,ingredient:row.ingredient,dosage_form:row.dosage_form,category:row.category,description:row.description,image_path:row.image_path,price_paise:row.price_paise,available:Number(row.stock)>0,min_order:row.min_order,prescription_required:Boolean(row.prescription_required),licence_required:Boolean(row.licence_required),content_verified:Boolean(row.content_verified)};
}
function createReference(prefix) {return `${prefix}-${new Date().toISOString().slice(2,10).replaceAll('-','')}-${randomToken(4).toUpperCase()}`;}

async function createOtpChallenge({actorId,actorType,purpose,email,phone,forceSms=false}) {
  const challengeId=newId();const now=nowIso();const expires=new Date(Date.now()+5*60*1000).toISOString();
  const isDev=DEV_OTP;
  let channel=isDev?'dev':(forceSms?'sms':'email');
  let code=isDev?'246810':newOtp();let providerRef=null;let destination='';
  if(channel==='email'){
    if(!email)throw new Error('No verified email address is available for OTP delivery.');
    try{await sendEmail({to:email,subject:'Your Akenmed security code',text:`Your Akenmed verification code is ${code}. It expires in 5 minutes. Do not share this code with anyone.`});destination=email;}
    catch(error){
      if(phone && validPhone(phone) && integrationStatus().sms){channel='sms';providerRef=await sendSmsOtp({mobile:phone});destination=phone;code='external';}
      else throw error;
    }
  }else if(channel==='sms'){
    if(!phone || !validPhone(phone))throw new Error('A verified phone number is not available for SMS OTP.');
    providerRef=await sendSmsOtp({mobile:phone});destination=phone;code='external';
  }else destination='development only';
  const codeHash=channel==='email'||channel==='dev'?hashOtp(challengeId,code):null;
  db.prepare(`INSERT INTO otp_challenges(id,actor_id,actor_type,purpose,channel,code_hash,destination_enc,provider_ref,expires_at,created_at)
    VALUES(?,?,?,?,?,?,?,?,?,?)`).run(challengeId,actorId,actorType,purpose,channel,codeHash,destination==='development only'?null:encrypt(destination),providerRef,expires,now);
  return {challengeId,channel,expiresAt:expires,...(isDev?{developmentCode:code}:{})};
}
async function verifyChallenge(challengeId,code,actorId,purpose) {
  const row=db.prepare('SELECT * FROM otp_challenges WHERE id=? AND actor_id=? AND purpose=?').get(challengeId,actorId,purpose);
  if(!row || row.consumed_at || Date.parse(row.expires_at)<=Date.now() || row.attempts>=5)return false;
  db.prepare('UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?').run(challengeId);
  if(row.channel==='sms'){
    const ok=await verifySmsOtp({mobile:decrypt(row.destination_enc),code:String(code)});
    if(ok)db.prepare('UPDATE otp_challenges SET consumed_at=? WHERE id=?').run(nowIso(),challengeId);
    return ok;
  }
  const ok=verifyOtpHash(challengeId,String(code||''),row.code_hash);
  if(ok)db.prepare('UPDATE otp_challenges SET consumed_at=? WHERE id=?').run(nowIso(),challengeId);
  return ok;
}

function siteSettings() {
  const stored=JSON.parse(settingGet('site_content')||'{}');
  return {
    brand:'Akenmed Healthcare',
    heroTitle:stored.heroTitle||'Healthcare,\nconsidered.',
    heroText:stored.heroText||'Akenmed Healthcare is building trusted connections across the healthcare ecosystem through a considered product portfolio and dependable professional partnerships.',
    aboutText:stored.aboutText||'We believe reliable healthcare partnerships are built on clear communication, responsible product information and a commitment to doing things carefully.',
    phone:stored.phone||'',
    email:stored.email||'',
    address:stored.address||'',
    footerLine:stored.footerLine||'Healthcare partnerships, built on trust.',
    privacyText:stored.privacyText||'Akenmed Healthcare uses the information you submit only to respond to your enquiry and manage the business relationship. Final privacy and retention wording must be reviewed before enabling live forms.',
    consentVersion:stored.consentVersion||'1.0',
    enquiriesEnabled:settingGet('enquiries_enabled')==='true',
    privacyReviewed:settingGet('privacy_reviewed')==='true',
  };
}
function queueAdminNotification(reference, kind) {
  const id=newId(),time=nowIso();
  db.prepare("INSERT INTO notification_outbox(id,reference,kind,status,attempts,created_at,updated_at) VALUES(?,?,?,'queued',0,?,?)").run(id,reference,kind,time,time);
  void deliverAdminNotification(id);
  return id;
}
async function deliverAdminNotification(id) {
  const row=db.prepare('SELECT * FROM notification_outbox WHERE id=?').get(id);
  if(!row)return;
  if(row.status==='sent'||row.status==='sending'||row.attempts>=5)return;
  const recipient=process.env.ADMIN_EMAIL;
  if(!recipient){db.prepare("UPDATE notification_outbox SET status='not_configured',last_error_enc=?,updated_at=? WHERE id=?").run(encrypt('ADMIN_EMAIL is not configured.'),nowIso(),id);return;}
  db.prepare("UPDATE notification_outbox SET status='sending',attempts=attempts+1,updated_at=? WHERE id=?").run(nowIso(),id);
  try {
    await sendEmail({to:recipient,subject:row.kind==='inquiry'?'New Akenmed website enquiry':'New Akenmed purchase request',text:`A new ${row.kind==='inquiry'?'enquiry':'purchase request'} ${row.reference} has been received. Sign in to the protected staff workspace to review it. No customer contact details are included in this email.`});
    db.prepare("UPDATE notification_outbox SET status='sent',last_error_enc=NULL,updated_at=? WHERE id=?").run(nowIso(),id);
  } catch(error) {
    db.prepare("UPDATE notification_outbox SET status='failed',last_error_enc=?,updated_at=? WHERE id=?").run(encrypt(String(error.message||'Delivery failed').slice(0,500)),nowIso(),id);
    console.error('Admin notification delivery failed:',error.message);
  }
}

function validateProduct(body) {
  if(!body||typeof body!=='object'||Array.isArray(body))return null;
  const p={
    slug:clean(body.slug,80).toLowerCase(),name:clean(body.name,120),ingredient:clean(body.ingredient,300),
    dosage_form:clean(body.dosage_form,100),category:clean(body.category,80),description:clean(body.description,1500),
    image_path:clean(body.image_path,160),price_paise:body.price_paise===null||body.price_paise===''?null:Number(body.price_paise),
    stock:Number(body.stock),min_order:Number(body.min_order),prescription_required:body.prescription_required===true,
    licence_required:body.licence_required===true,content_verified:body.content_verified===true,active:body.active===true,
  };
  if(!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(p.slug)||p.name.length<2||p.ingredient.length<2||p.dosage_form.length<2||p.category.length<2)return null;
  if(!(p.image_path.startsWith('/assets/products/')&&/^\/assets\/products\/[a-z0-9-]+\.png$/.test(p.image_path)) && !/^\/media\/[0-9a-f-]{36}\.png$/i.test(p.image_path))return null;
  if(p.price_paise!==null&&(!Number.isSafeInteger(p.price_paise)||p.price_paise<0||p.price_paise>100_000_000))return null;
  if(!Number.isSafeInteger(p.stock)||p.stock<0||p.stock>1_000_000||!Number.isSafeInteger(p.min_order)||p.min_order<1||p.min_order>100_000)return null;
  return p;
}
function validImagePath(p) {return /^\/assets\/products\/[a-z0-9-]+\.png$/.test(p)||/^\/media\/[0-9a-f-]{36}\.png$/i.test(p);}
function requireSession(req,res,type='customer') {
  const actor=getSession(req);
  if(!actor||actor.type!==type){json(res,401,{error:type==='customer'?'Please sign in to continue.':'Staff sign-in required.'});return null;}
  return actor;
}

async function handleApi(req,res,url) {
  const path=url.pathname;
  // Public health is deliberately minimal and does not reveal environment/configuration state.
  if(req.method==='GET'&&path==='/api/health'){
    try{db.prepare('SELECT 1').get();json(res,200,{status:'ok',database:'connected'});}catch(e){console.error('Health check:',e.stack||e);json(res,503,{status:'unavailable'});}return true;
  }
  if(req.method==='GET'&&path==='/api/site-settings'){json(res,200,{settings:siteSettings()});return true;}
  if(req.method==='GET'&&path==='/api/products'){
    const q=clean(url.searchParams.get('q')||'',80).toLowerCase();const category=clean(url.searchParams.get('category')||'',80).toLowerCase();
    let rows=db.prepare('SELECT * FROM products WHERE active=1 ORDER BY category,name').all();
    if(q)rows=rows.filter(p=>[p.name,p.ingredient,p.category,p.dosage_form].join(' ').toLowerCase().includes(q));
    if(category&&category!=='all')rows=rows.filter(p=>p.category.toLowerCase()===category);
    json(res,200,{products:rows.map(publicProduct),categories:[...new Set(db.prepare('SELECT category FROM products WHERE active=1 ORDER BY category').all().map(x=>x.category))]});return true;
  }
  if(req.method==='GET'&&path.startsWith('/api/products/')){
    const slug=path.split('/').pop();const row=db.prepare('SELECT * FROM products WHERE slug=? AND active=1').get(slug);
    if(!row){json(res,404,{error:'Product not found.'});return true;}json(res,200,{product:publicProduct(row)});return true;
  }
  if(req.method==='POST'&&path==='/api/inquiries'){
    if(!requireSameOrigin(req,res))return true;
    if(!siteSettings().enquiriesEnabled||!siteSettings().privacyReviewed){json(res,423,{error:'Enquiry forms are temporarily paused while company privacy and consent settings are reviewed.'});return true;}
    if(!rateLimit(sendBuckets,`inquiry:${clientIp(req)}`,{limit:5,windowMs:3600000})){json(res,429,{error:'Too many requests. Please try again later.'});return true;}
    const body=await readJson(req);
    if(clean(body.website,200)){json(res,201,{message:'Thank you. Your enquiry has been received.'});return true;}
    const type=['general','buyer','product'].includes(body.type)?body.type:'general';
    const name=clean(body.name,100),email=emailNorm(body.email),company=clean(body.company,140),phone=clean(body.phone,32),subject=clean(body.subject,120),message=clean(body.message,2500);
    const consent=body.consent===true;const licence=clean(body.licenceNumber,80);
    if(name.length<2||!validEmail(email)||subject.length<3||message.length<10||!consent||(type==='buyer'&&(company.length<2||phone.length<8||licence.length<5))){json(res,400,{error:'Please complete all required fields and confirm the privacy notice.'});return true;}
    const id=newId(),reference=createReference('ENQ'),time=nowIso();
    db.prepare(`INSERT INTO inquiries(id,reference,user_id,type,name_enc,email_enc,email_hash,company_enc,phone_enc,licence_no_enc,subject_enc,message_enc,status,consent_version,notification_status,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'new',?,'queued',?,?)`).run(id,reference,null,type,encrypt(name),encrypt(email),blindIndex(email),company?encrypt(company):null,phone?encrypt(phone):null,licence?encrypt(licence):null,encrypt(subject),encrypt(message),siteSettings().consentVersion,time,time);
    audit(null,req,'inquiry.created','inquiry',id,{type});queueAdminNotification(reference,'inquiry');
    json(res,201,{message:'Thank you. Your enquiry has been received.',reference});return true;
  }
  if(req.method==='POST'&&path==='/api/auth/register'){
    if(!requireSameOrigin(req,res))return true;
    if(!rateLimit(loginBuckets,`register:${clientIp(req)}`,{limit:4,windowMs:3600000})){json(res,429,{error:'Too many registration attempts. Try again later.'});return true;}
    const b=await readJson(req);const email=emailNorm(b.email),name=clean(b.name,100),phone=clean(b.phone,20),password=String(b.password||''),type=b.accountType==='medical_store'?'medical_store':'patient';
    const company=clean(b.company,150),licence=clean(b.licenceNumber,100);
    if(!validEmail(email)||name.length<2||!validPhone(phone.replace(/[\s()-]/g,''))||password.length<12||password.length>256||b.acceptTerms!==true||(type==='medical_store'&&(company.length<2||licence.length<5))){json(res,400,{error:'Please check your details. Passwords must be at least 12 characters and business accounts need a licence number.'});return true;}
    const emailHash=blindIndex(email);if(db.prepare('SELECT id FROM users WHERE email_hash=?').get(emailHash)||db.prepare('SELECT id FROM staff WHERE email_hash=?').get(emailHash)){json(res,409,{error:'An account with this email already exists.'});return true;}
    const id=newId(),time=nowIso();
    db.prepare(`INSERT INTO users(id,email_hash,email_enc,password_hash,name_enc,phone_enc,account_type,company_enc,licence_no_enc,licence_no_hash,licence_status,email_verified,active,created_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,0,1,?,?)`).run(id,emailHash,encrypt(email),hashPassword(password),encrypt(name),encrypt(phone),type,company?encrypt(company):null,licence?encrypt(licence):null,licence?blindIndex(licence):null,type==='medical_store'?'pending':'not_submitted',time,time);
    const challenge=await createOtpChallenge({actorId:id,actorType:'customer',purpose:'email_verify',email});
    audit({id,role:'customer'},req,'customer.registered','customer',id,{accountType:type});
    json(res,201,{message:'Account created. Verify your email to activate order-request features.',userId:id,challengeId:challenge.challengeId,channel:challenge.channel,expiresAt:challenge.expiresAt,...(challenge.developmentCode?{developmentCode:challenge.developmentCode}:{})});return true;
  }
  if(req.method==='POST'&&path==='/api/auth/verify-email'){
    if(!requireSameOrigin(req,res))return true;
    const b=await readJson(req);const id=clean(b.userId,80),challengeId=clean(b.challengeId,80),code=clean(b.code,12);
    const user=db.prepare('SELECT id,email_enc FROM users WHERE id=? AND active=1').get(id);
    if(!user||!await verifyChallenge(challengeId,code,id,'email_verify')){json(res,400,{error:'The verification code is invalid or expired.'});return true;}
    db.prepare('UPDATE users SET email_verified=1,updated_at=? WHERE id=?').run(nowIso(),id);
    createSession(req,res,id,'customer');audit({id,role:'customer'},req,'customer.email_verified','customer',id);
    json(res,200,{message:'Email verified.',user:{id,email:decrypt(user.email_enc)}});return true;
  }
  if(req.method==='POST'&&path==='/api/auth/login'){
    if(!requireSameOrigin(req,res))return true;
    const ip=clientIp(req);if(!rateLimit(loginBuckets,`customer-login:${ip}`,{limit:8,windowMs:15*60*1000})){json(res,429,{error:'Too many sign-in attempts. Try again later.'});return true;}
    const b=await readJson(req);const email=emailNorm(b.email),password=String(b.password||'');const row=db.prepare('SELECT * FROM users WHERE email_hash=? AND active=1').get(blindIndex(email));
    const ok=verifyPassword(password,row?.password_hash||DUMMY_HASH)&&Boolean(row);
    if(!ok){json(res,401,{error:'Email or password is incorrect.'});return true;}
    createSession(req,res,row.id,'customer');audit({id:row.id,role:'customer'},req,'customer.login','customer',row.id);
    json(res,200,{message:'Signed in.',user:{id:row.id,name:decrypt(row.name_enc),email:decrypt(row.email_enc),accountType:row.account_type,emailVerified:Boolean(row.email_verified),licenceStatus:row.licence_status}});return true;
  }
  if(req.method==='POST'&&path==='/api/auth/logout'){
    if(!requireSameOrigin(req,res))return true;const actor=getSession(req);destroySession(req,res);if(actor)audit(actor,req,'auth.logout',actor.type,actor.id);json(res,200,{message:'Signed out.'});return true;
  }
  if(req.method==='GET'&&path==='/api/auth/session'){
    const actor=getSession(req);if(!actor||actor.type!=='customer'){json(res,200,{authenticated:false});return true;}
    json(res,200,{authenticated:true,user:{id:actor.id,name:actor.name,email:actor.email,phone:actor.phone,accountType:actor.accountType,company:actor.company,emailVerified:actor.emailVerified,licenceStatus:actor.licenceStatus}});return true;
  }
  if(req.method==='POST'&&path==='/api/staff/login'){
    if(!requireSameOrigin(req,res))return true;
    const ip=clientIp(req);if(!rateLimit(loginBuckets,`staff-login:${ip}`,{limit:6,windowMs:15*60*1000})){json(res,429,{error:'Too many staff sign-in attempts. Try again later.'});return true;}
    const b=await readJson(req);const email=emailNorm(b.email),password=String(b.password||'');const row=db.prepare('SELECT * FROM staff WHERE email_hash=? AND active=1').get(blindIndex(email));
    const ok=verifyPassword(password,row?.password_hash||DUMMY_HASH)&&Boolean(row);
    if(!ok){json(res,401,{error:'Email or password is incorrect.'});return true;}
    if(row.role==='admin'||row.role==='employee'){
      try{
        const challenge=await createOtpChallenge({actorId:row.id,actorType:'staff',purpose:'staff_login',email:decrypt(row.email_enc),phone:row.role==='admin'&&row.phone_verified?decrypt(row.phone_enc):''});
        audit({id:row.id,role:row.role},req,'staff.mfa_challenge','staff',row.id,{channel:challenge.channel});
        json(res,200,{mfaRequired:true,challengeId:challenge.challengeId,channel:challenge.channel,role:row.role,expiresAt:challenge.expiresAt,...(challenge.developmentCode?{developmentCode:challenge.developmentCode}:{})});
      }catch(error){console.error('Admin OTP delivery failed:',error.stack||error);json(res,503,{error:'We could not send your sign-in code. Check the configured email or verified SMS channel.'});}
    }else{
      createSession(req,res,row.id,'staff');audit({id:row.id,role:row.role},req,'employee.login','staff',row.id);
      json(res,200,{mfaRequired:false,staff:staffView(row)});
    }return true;
  }
  if(req.method==='POST'&&path==='/api/staff/verify-otp'){
    if(!requireSameOrigin(req,res))return true;const b=await readJson(req);const challengeId=clean(b.challengeId,80),code=clean(b.code,12);
    const challenge=db.prepare('SELECT actor_id FROM otp_challenges WHERE id=? AND purpose=?').get(challengeId,'staff_login');
    if(!challenge||!await verifyChallenge(challengeId,code,challenge.actor_id,'staff_login')){json(res,400,{error:'The sign-in code is incorrect or expired.'});return true;}
    const row=db.prepare('SELECT * FROM staff WHERE id=? AND active=1').get(challenge.actor_id);if(!row){json(res,401,{error:'Staff account is no longer active.'});return true;}
    createSession(req,res,row.id,'staff');audit({id:row.id,role:row.role},req,row.role==='admin'?'admin.login':'employee.login','staff',row.id);json(res,200,{message:'Staff member signed in.',staff:staffView(row)});return true;
  }
  if(req.method==='POST'&&path==='/api/staff/login/sms'){
    if(!requireSameOrigin(req,res))return true;const b=await readJson(req);const id=clean(b.challengeId,80);
    const challenge=db.prepare('SELECT actor_id FROM otp_challenges WHERE id=? AND purpose=? AND consumed_at IS NULL').get(id,'staff_login');
    const staff=challenge?db.prepare('SELECT * FROM staff WHERE id=? AND role=\'admin\' AND active=1').get(challenge.actor_id):null;
    if(!staff||!staff.phone_verified||!staff.phone_enc){json(res,400,{error:'A verified admin phone number is not enrolled. Use email OTP or enrol a phone in Admin Security settings.'});return true;}
    try{
      db.prepare('UPDATE otp_challenges SET consumed_at=? WHERE id=?').run(nowIso(),id);
      const sms=await createOtpChallenge({actorId:staff.id,actorType:'staff',purpose:'staff_login',email:'',phone:decrypt(staff.phone_enc),forceSms:true});
      json(res,200,{challengeId:sms.challengeId,channel:'sms',expiresAt:sms.expiresAt,...(sms.developmentCode?{developmentCode:sms.developmentCode}:{})});
    }catch(error){json(res,503,{error:'SMS OTP could not be sent. Check MSG91 configuration.'});}return true;
  }
  if(req.method==='GET'&&path==='/api/staff/session'){
    const actor=getSession(req);if(!actor||actor.type!=='staff'){json(res,200,{authenticated:false});return true;}
    json(res,200,{authenticated:true,staff:{id:actor.id,name:actor.name,email:actor.email,role:actor.role,permissions:actor.permissions}});return true;
  }
  if(req.method==='POST'&&path==='/api/staff/logout'){
    if(!requireSameOrigin(req,res))return true;const actor=getSession(req);destroySession(req,res);if(actor)audit(actor,req,'staff.logout','staff',actor.id);json(res,200,{message:'Signed out.'});return true;
  }
  if(req.method==='POST'&&path==='/api/staff/security/phone/start'){
    if(!requireSameOrigin(req,res))return true;const actor=requireSession(req,res,'staff');if(!actor)return true;if(actor.role!=='admin'){json(res,403,{error:'Only administrators can enrol a recovery phone.'});return true;}if(!rateLimit(sendBuckets,`phone-enrol:${actor.id}`,{limit:4,windowMs:3600000})){json(res,429,{error:'Too many phone verification attempts. Try again later.'});return true;}
    const b=await readJson(req);const phone=clean(b.phone,20).replace(/[\s()-]/g,'');if(!validPhone(phone)){json(res,400,{error:'Enter a phone number in international format, for example +919876543210.'});return true;}
    try{
      const challenge=await createOtpChallenge({actorId:actor.id,actorType:'staff',purpose:'admin_phone_enrol',email:'',phone,forceSms:true});
      // Save the candidate number encrypted on the challenge; it is not trusted yet.
      db.prepare('UPDATE otp_challenges SET destination_enc=? WHERE id=?').run(encrypt(phone),challenge.challengeId);
      json(res,200,{challengeId:challenge.challengeId,expiresAt:challenge.expiresAt,...(challenge.developmentCode?{developmentCode:challenge.developmentCode}:{})});
    }catch(e){json(res,503,{error:'Phone verification could not be sent. Check MSG91 settings.'});}return true;
  }
  if(req.method==='POST'&&path==='/api/staff/security/phone/verify'){
    if(!requireSameOrigin(req,res))return true;const actor=requireSession(req,res,'staff');if(!actor)return true;if(actor.role!=='admin'){json(res,403,{error:'Only administrators can enrol a recovery phone.'});return true;}
    const b=await readJson(req),id=clean(b.challengeId,80),code=clean(b.code,12);const ok=await verifyChallenge(id,code,actor.id,'admin_phone_enrol');
    if(!ok){json(res,400,{error:'The verification code is incorrect or expired.'});return true;}
    const challenge=db.prepare('SELECT destination_enc FROM otp_challenges WHERE id=?').get(id);db.prepare('UPDATE staff SET phone_enc=?,phone_verified=1,updated_at=? WHERE id=?').run(challenge.destination_enc,nowIso(),actor.id);
    audit(actor,req,'admin.phone_enrolled','staff',actor.id);json(res,200,{message:'Recovery phone verified.'});return true;
  }
  if(req.method==='POST'&&path==='/api/auth/change-password'){
    if(!requireSameOrigin(req,res))return true;const actor=getSession(req);if(!actor){json(res,401,{error:'Sign in to continue.'});return true;}
    const b=await readJson(req),oldPassword=String(b.currentPassword||''),newPassword=String(b.newPassword||'');
    const table=actor.type==='staff'?'staff':'users';const row=db.prepare(`SELECT password_hash FROM ${table} WHERE id=?`).get(actor.id);
    if(!row||!verifyPassword(oldPassword,row.password_hash)){json(res,400,{error:'Current password is incorrect.'});return true;}
    if(newPassword.length<12){json(res,400,{error:'New password must be at least 12 characters.'});return true;}
    db.prepare(`UPDATE ${table} SET password_hash=?,updated_at=? WHERE id=?`).run(hashPassword(newPassword),nowIso(),actor.id);
    db.prepare('DELETE FROM sessions WHERE actor_id=? AND actor_type=?').run(actor.id,actor.type);clearSessionCookie(res);audit(actor,req,'account.password_changed',actor.type,actor.id);json(res,200,{message:'Password changed. Please sign in again.'});return true;
  }
  if(req.method==='GET'&&path==='/api/orders'){
    const actor=requireSession(req,res,'customer');if(!actor)return true;
    const rows=db.prepare('SELECT id,reference,status,items_count,is_trade,licence_status_snapshot,payment_status,created_at,updated_at FROM order_requests WHERE user_id=? ORDER BY created_at DESC LIMIT 100').all(actor.id);
    json(res,200,{orders:rows});return true;
  }
  if(req.method==='POST'&&path==='/api/orders'){
    if(!requireSameOrigin(req,res))return true;const actor=requireSession(req,res,'customer');if(!actor)return true;if(!rateLimit(sendBuckets,`purchase-request:${actor.id}`,{limit:10,windowMs:3600000})){json(res,429,{error:'Too many purchase requests. Try again later.'});return true;}
    const user=db.prepare('SELECT * FROM users WHERE id=?').get(actor.id);if(!user.email_verified){json(res,403,{error:'Verify your email before submitting a purchase request.'});return true;}
    const b=await readJson(req);const items=Array.isArray(b.items)?b.items.slice(0,20):[];const address=clean(b.deliveryAddress,500),notes=clean(b.notes,1200);
    if(!items.length||items.some(i=>!i||typeof i.productId!=='string'||!Number.isSafeInteger(Number(i.quantity))||Number(i.quantity)<1||Number(i.quantity)>10000)){json(res,400,{error:'Add valid products and quantities.'});return true;}
    const snapshots=[];let requiresShop=false;let requiresRx=false;let invalid=false;let estimate=0;let estimateAvailable=true;
    for(const i of items){const p=db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(i.productId);if(!p||!p.content_verified||p.stock<Number(i.quantity)||Number(i.quantity)<p.min_order){invalid=true;break;}
      requiresShop ||= Boolean(p.licence_required);requiresRx ||= Boolean(p.prescription_required);
      snapshots.push({productId:p.id,slug:p.slug,name:p.name,quantity:Number(i.quantity),unitPricePaise:p.price_paise});
      if(p.price_paise===null)estimateAvailable=false;else estimate+=p.price_paise*Number(i.quantity);
    }
    if(invalid){json(res,400,{error:'One or more products are unavailable, not approved for requests, or below the minimum order quantity.'});return true;}
    if(requiresRx){json(res,423,{error:'This catalogue request includes prescription-controlled or unclassified items. Please contact Akenmed for a professional review; online checkout and prescription submission are not enabled.'});return true;}
    if(requiresShop&&(user.account_type!=='medical_store'||user.licence_status!=='verified')){json(res,403,{error:'A verified medical-store account with an approved drug licence is required for this trade request.'});return true;}
    if(address.length<10){json(res,400,{error:'Enter a complete delivery/business address.'});return true;}
    const id=newId(),reference=createReference('REQ'),t=nowIso();
    db.prepare(`INSERT INTO order_requests(id,reference,user_id,status,items_enc,delivery_address_enc,notes_enc,items_count,is_trade,licence_status_snapshot,total_estimate_paise,payment_status,created_at,updated_at)
      VALUES(?,?,?,'submitted',?,?,?,?,?,?,?,?,?,?)`).run(id,reference,actor.id,encryptJson(snapshots),encrypt(address),notes?encrypt(notes):null,snapshots.length,Number(user.account_type==='medical_store'),user.licence_status,estimateAvailable?estimate:null,'not_enabled',t,t);
    audit(actor,req,'purchase_request.submitted','purchase_request',id,{items:snapshots.length});queueAdminNotification(reference,'purchase_request');
    json(res,201,{message:'Your purchase request has been sent for manual review. No payment has been taken and this is not an order confirmation.',reference,status:'submitted'});return true;
  }
  if(req.method==='GET'&&path==='/api/payments/status'){json(res,200,{enabled:false,mode:'disabled',message:'Online medicine payment is disabled pending product eligibility, regulatory review and written payment-provider approval.'});return true;}

  // Authenticated admin and employee APIs.
  const actor=getSession(req);
  if(path.startsWith('/api/admin/')||path==='/api/admin/dashboard'){
    if(!actor||actor.type!=='staff'){json(res,401,{error:'Staff sign-in required.'});return true;}
    if(req.method==='GET'&&path==='/api/admin/dashboard'){
      if(!(actor.role==='admin'||actor.permissions.includes('*')||actor.permissions.includes('reports.view'))){json(res,403,{error:'Reports permission required.'});return true;}
      const counts={products:db.prepare('SELECT count(*) AS n FROM products').get().n,published:db.prepare('SELECT count(*) AS n FROM products WHERE active=1').get().n,inquiries:db.prepare("SELECT count(*) AS n FROM inquiries WHERE status IN ('new','in_progress')").get().n,customers:db.prepare('SELECT count(*) AS n FROM users').get().n,requests:db.prepare("SELECT count(*) AS n FROM order_requests WHERE status NOT IN ('completed','rejected','cancelled')").get().n,staff:db.prepare('SELECT count(*) AS n FROM staff WHERE active=1').get().n,salesCount:db.prepare("SELECT count(*) AS n FROM order_requests WHERE payment_status='paid'").get().n,salesPaise:db.prepare("SELECT coalesce(sum(total_estimate_paise),0) AS n FROM order_requests WHERE payment_status='paid'").get().n};
      json(res,200,{counts,integrations:integrationStatus(),payments:{enabled:false}});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/sales'){
      if(!permission(actor,'sales.view',res))return true;
      const metrics=db.prepare("SELECT count(*) AS sales_count, coalesce(sum(total_estimate_paise),0) AS sales_paise FROM order_requests WHERE payment_status='paid'").get();
      const requests=db.prepare("SELECT count(*) AS n FROM order_requests WHERE status NOT IN ('completed','rejected','cancelled')").get().n;
      json(res,200,{salesCount:metrics.sales_count,salesPaise:metrics.sales_paise,openRequests:requests,paymentsEnabled:false});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/products'){
      if(!permission(actor,'products.view',res))return true;json(res,200,{products:db.prepare('SELECT * FROM products ORDER BY category,name').all().map(productView)});return true;
    }
    if(req.method==='POST'&&path==='/api/admin/products'){
      if(!requireSameOrigin(req,res))return true;if(!permission(actor,'products.add',res))return true;
      const p=validateProduct(await readJson(req));if(!p){json(res,400,{error:'Please check all product fields.'});return true;}
      if(actor.role!=='admin'){p.active=false;p.content_verified=false;p.prescription_required=true;p.licence_required=true;}
      const id=newId(),t=nowIso();
      try{db.prepare(`INSERT INTO products(id,slug,name,ingredient,dosage_form,category,description,image_path,price_paise,stock,min_order,prescription_required,licence_required,content_verified,active,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(id,p.slug,p.name,p.ingredient,p.dosage_form,p.category,p.description,p.image_path,p.price_paise,p.stock,p.min_order,Number(p.prescription_required),Number(p.licence_required),Number(p.content_verified),Number(p.active),t,t);}
      catch(e){if(String(e.message).includes('UNIQUE')){json(res,409,{error:'A product with this URL slug already exists.'});return true;}throw e;}
      audit(actor,req,'product.created','product',id,{draft:!p.active});json(res,201,{product:productView(db.prepare('SELECT * FROM products WHERE id=?').get(id))});return true;
    }
    const productMatch=path.match(/^\/api\/admin\/products\/([0-9a-f-]{36})$/i);
    if(productMatch&&['PUT','DELETE'].includes(req.method)){
      if(!requireSameOrigin(req,res))return true;const pRow=db.prepare('SELECT * FROM products WHERE id=?').get(productMatch[1]);if(!pRow){json(res,404,{error:'Product not found.'});return true;}
      if(req.method==='DELETE'){
        if(!permission(actor,'products.publish',res))return true;db.prepare('UPDATE products SET active=0,updated_at=? WHERE id=?').run(nowIso(),pRow.id);audit(actor,req,'product.hidden','product',pRow.id);json(res,200,{message:'Product hidden from the public catalogue.'});return true;
      }
      if(!permission(actor,'products.edit',res))return true;const p=validateProduct(await readJson(req));if(!p){json(res,400,{error:'Please check all product fields.'});return true;}
      if(p.active&&!p.content_verified){json(res,423,{error:'A product cannot be published until an administrator confirms its product information and regulatory classification.'});return true;}
      if(p.active&&!permission(actor,'products.publish',res))return true;
      try{db.prepare(`UPDATE products SET slug=?,name=?,ingredient=?,dosage_form=?,category=?,description=?,image_path=?,price_paise=?,stock=?,min_order=?,prescription_required=?,licence_required=?,content_verified=?,active=?,updated_at=? WHERE id=?`)
        .run(p.slug,p.name,p.ingredient,p.dosage_form,p.category,p.description,p.image_path,p.price_paise,p.stock,p.min_order,Number(p.prescription_required),Number(p.licence_required),Number(p.content_verified),Number(p.active),nowIso(),pRow.id);}
      catch(e){if(String(e.message).includes('UNIQUE')){json(res,409,{error:'A product with this URL slug already exists.'});return true;}throw e;}
      audit(actor,req,'product.updated','product',pRow.id,{published:p.active,contentVerified:p.content_verified});json(res,200,{product:productView(db.prepare('SELECT * FROM products WHERE id=?').get(pRow.id))});return true;
    }
    if(req.method==='POST'&&path==='/api/admin/product-images'){
      if(!requireSameOrigin(req,res))return true;if(!permission(actor,'products.add',res))return true;
      const b=await readJson(req,3*1024*1024);const data=typeof b.image==='string'?b.image:'';const match=data.match(/^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/);
      if(!match){json(res,400,{error:'Upload a PNG image only.'});return true;}const image=Buffer.from(match[1],'base64');
      if(image.length<24||image.length>MAX_IMAGE_BYTES||image.subarray(0,8).toString('hex')!=='89504e470d0a1a0a'||image.readUInt32BE(12)!==0x49484452){json(res,400,{error:'Invalid PNG or file exceeds 2 MB.'});return true;}
      const w=image.readUInt32BE(16),h=image.readUInt32BE(20);if(!w||!h||w>5000||h>5000||w*h>16_000_000){json(res,400,{error:'Image dimensions exceed the safe upload limit.'});return true;}
      if(!rateLimit(sendBuckets,`product-image:${actor.id}`,{limit:12,windowMs:60*60*1000})){json(res,429,{error:'Image upload limit reached. Try again later.'});return true;}
    const id=newId();writeFileSync(join(mediaDir,`${id}.png`),image,{flag:'wx',mode:0o600});audit(actor,req,'product.image_uploaded','media',id);json(res,201,{image_path:`/media/${id}.png`});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/inquiries'){
      if(!permission(actor,'inquiries.view',res))return true;const status=clean(url.searchParams.get('status')||'',20);const offset=Math.max(0,Math.min(10000,Number(url.searchParams.get('offset'))||0));
      const rows=db.prepare(`SELECT * FROM inquiries ${['new','in_progress','resolved','archived'].includes(status)?'WHERE status=?':''} ORDER BY created_at DESC LIMIT 50 OFFSET ?`).all(...(['new','in_progress','resolved','archived'].includes(status)?[status,offset]:[offset]));
      const total=db.prepare(`SELECT count(*) AS n FROM inquiries ${['new','in_progress','resolved','archived'].includes(status)?'WHERE status=?':''}`).get(...(['new','in_progress','resolved','archived'].includes(status)?[status]:[])).n;
      json(res,200,{total,offset,inquiries:rows.map(r=>({id:r.id,reference:r.reference,type:r.type,name:decrypt(r.name_enc),email:decrypt(r.email_enc),company:decrypt(r.company_enc),phone:decrypt(r.phone_enc),licenceNumber:decrypt(r.licence_no_enc),subject:decrypt(r.subject_enc),status:r.status,notificationStatus:r.notification_status,createdAt:r.created_at}))});return true;
    }
    const inquiryMatch=path.match(/^\/api\/admin\/inquiries\/([0-9a-f-]{36})$/i);
    if(inquiryMatch&&req.method==='GET'){
      if(!permission(actor,'inquiries.view',res))return true;const r=db.prepare('SELECT * FROM inquiries WHERE id=?').get(inquiryMatch[1]);if(!r){json(res,404,{error:'Enquiry not found.'});return true;}
      json(res,200,{inquiry:{id:r.id,reference:r.reference,type:r.type,name:decrypt(r.name_enc),email:decrypt(r.email_enc),company:decrypt(r.company_enc),phone:decrypt(r.phone_enc),licenceNumber:decrypt(r.licence_no_enc),subject:decrypt(r.subject_enc),message:decrypt(r.message_enc),status:r.status,notificationStatus:r.notification_status,createdAt:r.created_at}});return true;
    }
    if(inquiryMatch&&['PATCH','DELETE'].includes(req.method)){
      if(!requireSameOrigin(req,res))return true;if(!permission(actor,'inquiries.manage',res))return true;const id=inquiryMatch[1];
      if(req.method==='DELETE'){db.prepare('DELETE FROM inquiries WHERE id=?').run(id);audit(actor,req,'inquiry.deleted','inquiry',id);json(res,200,{message:'Enquiry deleted.'});return true;}
      const b=await readJson(req),status=clean(b.status,20);if(!['new','in_progress','resolved','archived'].includes(status)){json(res,400,{error:'Invalid enquiry status.'});return true;}
      const result=db.prepare('UPDATE inquiries SET status=?,updated_at=? WHERE id=?').run(status,nowIso(),id);if(!result.changes){json(res,404,{error:'Enquiry not found.'});return true;}audit(actor,req,'inquiry.status_changed','inquiry',id,{status});json(res,200,{message:'Enquiry status updated.'});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/orders'){
      if(!permission(actor,'orders.view',res))return true;const rows=db.prepare(`SELECT o.*,u.name_enc,u.email_enc,u.account_type,u.licence_status FROM order_requests o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 100`).all();
      json(res,200,{orders:rows.map(r=>({id:r.id,reference:r.reference,status:r.status,items:decryptJson(r.items_enc,[]),itemsCount:r.items_count,isTrade:Boolean(r.is_trade),customerName:decrypt(r.name_enc),customerEmail:decrypt(r.email_enc),accountType:r.account_type,licenceStatus:r.licence_status,address:decrypt(r.delivery_address_enc),notes:decrypt(r.notes_enc),estimatePaise:r.total_estimate_paise,paymentStatus:r.payment_status,createdAt:r.created_at}))});return true;
    }
    const orderMatch=path.match(/^\/api\/admin\/orders\/([0-9a-f-]{36})$/i);
    if(orderMatch&&req.method==='PATCH'){
      if(!requireSameOrigin(req,res))return true;if(!permission(actor,'orders.manage',res))return true;const b=await readJson(req);const status=clean(b.status,60);
      if(!['submitted','under_review','awaiting_documents','approved_for_offline_fulfilment','rejected','cancelled','completed'].includes(status)){json(res,400,{error:'Invalid request status.'});return true;}
      const result=db.prepare('UPDATE order_requests SET status=?,updated_at=? WHERE id=?').run(status,nowIso(),orderMatch[1]);if(!result.changes){json(res,404,{error:'Purchase request not found.'});return true;}audit(actor,req,'purchase_request.status_changed','purchase_request',orderMatch[1],{status});json(res,200,{message:'Request status updated. No payment has been collected.'});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/customers'){
      if(!permission(actor,'customers.view',res))return true;const rows=db.prepare('SELECT * FROM users ORDER BY created_at DESC LIMIT 200').all();json(res,200,{customers:rows.map(r=>({id:r.id,name:decrypt(r.name_enc),email:decrypt(r.email_enc),phone:decrypt(r.phone_enc),accountType:r.account_type,company:decrypt(r.company_enc),licenceNumber:decrypt(r.licence_no_enc),licenceStatus:r.licence_status,emailVerified:Boolean(r.email_verified),active:Boolean(r.active),createdAt:r.created_at}))});return true;
    }
    const customerMatch=path.match(/^\/api\/admin\/customers\/([0-9a-f-]{36})\/verification$/i);
    if(customerMatch&&req.method==='PATCH'){
      if(!requireSameOrigin(req,res))return true;if(!permission(actor,'customers.verify',res))return true;const b=await readJson(req);const status=clean(b.status,20);
      if(!['pending','verified','rejected'].includes(status)){json(res,400,{error:'Invalid verification status.'});return true;}
      const result=db.prepare("UPDATE users SET licence_status=?,updated_at=? WHERE id=? AND account_type='medical_store'").run(status,nowIso(),customerMatch[1]);if(!result.changes){json(res,404,{error:'Medical-store account not found.'});return true;}audit(actor,req,'customer.licence_status_changed','customer',customerMatch[1],{status});json(res,200,{message:'Business verification status updated.'});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/staff'){
      if(!adminOnly(actor,res))return true;json(res,200,{staff:db.prepare('SELECT * FROM staff ORDER BY created_at DESC').all().map(staffView)});return true;
    }
    if(req.method==='POST'&&path==='/api/admin/staff'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;const b=await readJson(req);const email=emailNorm(b.email),name=clean(b.name,100)||'Akenmed Team Member',password=String(b.password||''),role=b.role==='admin'?'admin':'employee';
      if(!validEmail(email)||password.length<12||password.length>256){json(res,400,{error:'Enter a valid email and a password of at least 12 characters.'});return true;}
      const emailHash=blindIndex(email);if(db.prepare('SELECT id FROM staff WHERE email_hash=?').get(emailHash)||db.prepare('SELECT id FROM users WHERE email_hash=?').get(emailHash)){json(res,409,{error:'An account with this email already exists.'});return true;}
      let perms=Array.isArray(b.permissions)?b.permissions.filter(x=>PERMISSIONS.includes(x)):['products.view','products.add'];if(role==='admin')perms=['*'];
      const id=newId(),t=nowIso();db.prepare('INSERT INTO staff(id,email_hash,email_enc,password_hash,name_enc,role,permissions_json,active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,1,?,?)').run(id,emailHash,encrypt(email),hashPassword(password),encrypt(name),role,JSON.stringify(perms),t,t);
      audit(actor,req,'staff.created','staff',id,{role,permissions:perms});json(res,201,{staff:staffView(db.prepare('SELECT * FROM staff WHERE id=?').get(id))});return true;
    }
    const staffMatch=path.match(/^\/api\/admin\/staff\/([0-9a-f-]{36})$/i);
    if(staffMatch&&req.method==='PATCH'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;const id=staffMatch[1],target=db.prepare('SELECT * FROM staff WHERE id=?').get(id);if(!target){json(res,404,{error:'Staff account not found.'});return true;}
      const b=await readJson(req);
      if(id===actor.id&&b?.active===false){json(res,400,{error:'You cannot disable your own active administrator account.'});return true;}const active=b.active===undefined?Boolean(target.active):b.active===true;const role=b.role==='admin'?'admin':b.role==='employee'?'employee':target.role;
      let perms=Array.isArray(b.permissions)?b.permissions.filter(x=>PERMISSIONS.includes(x)):JSON.parse(target.permissions_json||'[]');if(role==='admin')perms=['*'];
      if(target.role==='admin'&&(role!=='admin'||!active)&&db.prepare("SELECT count(*) AS n FROM staff WHERE role='admin' AND active=1 AND id<>?").get(id).n===0){json(res,409,{error:'At least one other active administrator must remain before this administrator can be disabled or demoted.'});return true;}
      db.prepare('UPDATE staff SET active=?,role=?,permissions_json=?,updated_at=? WHERE id=?').run(Number(active),role,JSON.stringify(perms),nowIso(),id);
      if(!active)db.prepare("DELETE FROM sessions WHERE actor_type='staff' AND actor_id=?").run(id);
      audit(actor,req,'staff.access_updated','staff',id,{active,role,permissions:perms});json(res,200,{staff:staffView(db.prepare('SELECT * FROM staff WHERE id=?').get(id))});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/notifications'){
      if(!adminOnly(actor,res))return true;
      const rows=db.prepare('SELECT * FROM notification_outbox ORDER BY created_at DESC LIMIT 100').all();
      json(res,200,{notifications:rows.map(r=>({id:r.id,reference:r.reference,kind:r.kind,status:r.status,attempts:r.attempts,lastError:decrypt(r.last_error_enc),createdAt:r.created_at,updatedAt:r.updated_at}))});return true;
    }
    const notificationMatch=path.match(/^\/api\/admin\/notifications\/([0-9a-f-]{36})\/retry$/i);
    if(notificationMatch&&req.method==='POST'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;
      const id=notificationMatch[1],row=db.prepare('SELECT * FROM notification_outbox WHERE id=?').get(id);if(!row){json(res,404,{error:'Notification not found.'});return true;}
      if(row.status==='sent'||row.status==='sending'){json(res,409,{error:'This notification is already sent or being delivered.'});return true;}
      if(row.attempts>=5){json(res,429,{error:'This notification has reached the retry limit.'});return true;}
      if(!rateLimit(sendBuckets,`notification-retry:${actor.id}`,{limit:10,windowMs:3600000})){json(res,429,{error:'Too many notification retries. Try again later.'});return true;}
      await deliverAdminNotification(id);const updated=db.prepare('SELECT * FROM notification_outbox WHERE id=?').get(id);audit(actor,req,'notification.retried','notification',id,{status:updated.status});
      json(res,200,{notification:{id:updated.id,status:updated.status,attempts:updated.attempts,lastError:decrypt(updated.last_error_enc)}});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/audit'){
      if(!adminOnly(actor,res))return true;const rows=db.prepare('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 250').all();json(res,200,{entries:rows.map(r=>({id:r.id,actorId:r.actor_id,actorRole:r.actor_role,event:r.event,entityType:r.entity_type,entityId:r.entity_id,detail:JSON.parse(r.detail_json||'{}'),createdAt:r.created_at}))});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/settings'){
      if(!adminOnly(actor,res))return true;const settings=siteSettings(),status=integrationStatus();json(res,200,{settings,integrations:status,smsPhone:actor.phone,phoneVerified:actor.phoneVerified,backupRetentionDays:Number(settingGet('backup_retention_days')||30),inquiryRetentionDays:Number(settingGet('inquiry_retention_days')||365),backupSchedule:settingGet('backup_schedule')||'daily'});return true;
    }
    if(req.method==='PUT'&&path==='/api/admin/settings'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;const b=await readJson(req);const old=JSON.parse(settingGet('site_content')||'{}');
      const content={
        heroTitle:clean(b.heroTitle,180)||old.heroTitle||'Healthcare deserves a more thoughtful standard.',
        heroText:clean(b.heroText,600)||old.heroText||'',aboutText:clean(b.aboutText,800)||old.aboutText||'',
        phone:clean(b.phone,60)||old.phone||'',email:emailNorm(b.email)||old.email||'',address:clean(b.address,240)||old.address||'',
        footerLine:clean(b.footerLine,180)||old.footerLine||'',privacyText:clean(b.privacyText,1800)||old.privacyText||'',
        consentVersion:clean(b.consentVersion,30)||old.consentVersion||'1.0',
      };
      if(content.email&&!validEmail(content.email)){json(res,400,{error:'Enter a valid public contact email.'});return true;}
      settingSet('site_content',JSON.stringify(content));
      const reviewed=b.privacyReviewed===true;settingSet('privacy_reviewed',String(reviewed));
      const enable=reviewed&&b.enquiriesEnabled===true&&content.privacyText.length>=60;settingSet('enquiries_enabled',String(enable));
      const retention=Math.max(7,Math.min(365,Number(b.backupRetentionDays)||30));settingSet('backup_retention_days',String(retention));const inquiryRetention=Math.max(30,Math.min(1825,Number(b.inquiryRetentionDays)||365));settingSet('inquiry_retention_days',String(inquiryRetention));
      // API credentials are encrypted in the database and never returned by the settings API.
      const secretFields=[['resendApiKey','resend_api_key'],['emailFrom','email_from'],['msg91AuthKey','msg91_authkey'],['msg91TemplateId','msg91_template_id']];
      for(const [input,key] of secretFields)if(typeof b[input]==='string'&&b[input].trim())settingSet(key,b[input].trim());
      audit(actor,req,'admin.settings_updated','settings',null,{enquiriesEnabled:enable,privacyReviewed:reviewed});json(res,200,{message:'Settings saved. Secret values remain encrypted and are not displayed.',settings:siteSettings(),integrations:integrationStatus()});return true;
    }
    if(req.method==='POST'&&path==='/api/admin/retention/cleanup'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;const result=pruneExpiredEnquiries();audit(actor,req,'data_retention.cleanup','inquiry',null,{deleted:result.deleted,retentionDays:result.retentionDays});json(res,200,{message:`Removed ${result.deleted} expired enquiry record(s).`,...result});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/payments'){
      if(!adminOnly(actor,res))return true;json(res,200,{enabled:false,provider:'Not configured',status:'blocked',reason:'No live checkout is active. A pharmacy-related payment provider must explicitly approve this exact business model and the company must complete the applicable legal and licensing review. No card or UPI credentials are stored by Akenmed.'});return true;
    }
    if(req.method==='PUT'&&path==='/api/admin/payments'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;const b=await readJson(req);
      if(b.enabled===true){audit(actor,req,'payment.enable_blocked','payments',null,{reason:'compliance_gate'});json(res,423,{error:'Live medicine payments cannot be enabled by a dashboard switch alone. Obtain written payment-provider approval and legal sign-off, then implement and test that provider’s verified server-side checkout and webhook integration.'});return true;}
      settingSet('payments_enabled','false');audit(actor,req,'payment.disabled','payments');json(res,200,{enabled:false,message:'Payments remain disabled.'});return true;
    }
    if(req.method==='GET'&&path==='/api/admin/backups'){
      if(!adminOnly(actor,res))return true;json(res,200,{backups:listBackups(),lastBackup:settingGet('last_backup_at'),lastBackupStatus:settingGet('last_backup_status')||'not_run'});return true;
    }
    if(req.method==='POST'&&path==='/api/admin/backups'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;try{const result=await createEncryptedBackup({type:'manual',actor:actor.email});settingSet('last_backup_at',result.created_at);settingSet('last_backup_status','success');audit(actor,req,'backup.created','backup',result.filename,{bytes:result.bytes});json(res,201,{backup:result});}catch(e){settingSet('last_backup_status','failed');console.error('Backup failed:',e.stack||e);json(res,500,{error:'Backup could not be created. Check server storage and encryption-key configuration.'});}return true;
    }
    const backupMatch=path.match(/^\/api\/admin\/backups\/([^/]+)$/);
    if(backupMatch&&req.method==='GET'){
      if(!adminOnly(actor,res))return true;const full=backupPath(decodeURIComponent(backupMatch[1]));if(!full){json(res,404,{error:'Backup not found.'});return true;}res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Length':statSync(full).size,'Content-Disposition':`attachment; filename="${basename(full)}"`,'Cache-Control':'no-store'});createReadStream(full).pipe(res);return true;
    }
    if(backupMatch&&req.method==='DELETE'){
      if(!requireSameOrigin(req,res))return true;if(!adminOnly(actor,res))return true;const filename=decodeURIComponent(backupMatch[1]);if(!deleteBackup(filename)){json(res,404,{error:'Backup not found.'});return true;}audit(actor,req,'backup.deleted','backup',filename);json(res,200,{message:'Backup deleted.'});return true;
    }
    // Admin can download their own full data export, excluding passwords, OTPs and sessions.
    if(req.method==='GET'&&path==='/api/admin/export'){
      if(!adminOnly(actor,res))return true;const data={exportedAt:nowIso(),products:db.prepare('SELECT * FROM products').all(),inquiries:db.prepare('SELECT * FROM inquiries').all().map(r=>({...r,name:decrypt(r.name_enc),email:decrypt(r.email_enc),company:decrypt(r.company_enc),phone:decrypt(r.phone_enc),licenceNumber:decrypt(r.licence_no_enc),subject:decrypt(r.subject_enc),message:decrypt(r.message_enc),name_enc:undefined,email_enc:undefined,company_enc:undefined,phone_enc:undefined,subject_enc:undefined,message_enc:undefined})),orders:db.prepare('SELECT * FROM order_requests').all()};
      res.writeHead(200,{'Content-Type':'application/json','Content-Disposition':'attachment; filename="akenmed-export.json"','Cache-Control':'no-store'});res.end(JSON.stringify(data,null,2));return true;
    }
    return false;
  }
  return false;
}

function staticFile(req,res,pathname) {
  let relative=pathname==='/'?'index.html':pathname.replace(/^\//,'');
  if(/^products\/?$/.test(relative))relative='products.html';
  else if(/^account\/?$/.test(relative))relative='account.html';
  else if(/^staff\/?$/.test(relative))relative='staff.html';
  else if(/^portal\/?$/.test(relative))relative='portal.html';
  else if(/^admin\/?$/.test(relative))relative='admin.html';
  else if(relative==='privacy'||relative==='privacy/')relative='privacy.html';
  else if(relative==='terms'||relative==='terms/')relative='terms.html';
  else if(relative==='disclaimer'||relative==='disclaimer/')relative='disclaimer.html';
  else if(/^product\/[a-z0-9-]+\/?$/.test(relative))relative='product.html';
  let decoded;
  try{decoded=decodeURIComponent(relative);}catch{res.writeHead(400);res.end('Bad request');return;}
  const full=resolve(publicDir,decoded);
  if(!full.startsWith(publicDir+ '/')&&!full.startsWith(publicDir+'\\')){res.writeHead(403);res.end('Forbidden');return;}
  if(!existsSync(full)||!statSync(full).isFile()){res.writeHead(404);res.end('Not found');return;}
  const type=MIME[extname(full).toLowerCase()]||'application/octet-stream';
  res.writeHead(200,{'Content-Type':type,'X-Content-Type-Options':'nosniff','Cache-Control':type.startsWith('text/html')?'no-store':'public, max-age=86400'});
  if(req.method==='HEAD'){res.end();return;}
  createReadStream(full).pipe(res);
}

function pruneExpiredEnquiries(){
  const retentionDays=Math.max(30,Math.min(1825,Number(settingGet('inquiry_retention_days')||365)));
  const cutoff=new Date(Date.now()-retentionDays*86400000).toISOString();
  const expired=db.prepare('SELECT reference FROM inquiries WHERE created_at < ?').all(cutoff);
  if(!expired.length)return {deleted:0,retentionDays,cutoff};
  let deleted=0;
  db.exec('BEGIN IMMEDIATE');
  try{
    db.prepare('DELETE FROM notification_outbox WHERE reference IN (SELECT reference FROM inquiries WHERE created_at < ?)').run(cutoff);
    deleted=db.prepare('DELETE FROM inquiries WHERE created_at < ?').run(cutoff).changes;
    db.exec('COMMIT');
  }catch(error){db.exec('ROLLBACK');throw error;}
  addAudit({actorId:null,actorRole:'system',event:'data_retention.automatic_cleanup',entityType:'inquiry',entityId:null,detail:{deleted,retentionDays},ipHash:hashIp('system')});
  return {deleted,retentionDays,cutoff};
}

const server=createServer(async(req,res)=>{
  securityHeaders(res);
  try{
    const host=req.headers.host||'localhost';const url=new URL(req.url||'/',`http://${host}`);
    if(url.pathname.startsWith('/api/')){
      const handled=await handleApi(req,res,url);if(!handled)json(res,404,{error:'API route not found.'});return;
    }
    if(req.method==='GET'||req.method==='HEAD'){
      if(url.pathname.startsWith('/media/')){
        const match=url.pathname.match(/^\/media\/([0-9a-f-]{36})\.png$/i);if(!match){res.writeHead(404);res.end('Not found');return;}
        const full=join(mediaDir,`${match[1]}.png`);if(!existsSync(full)){res.writeHead(404);res.end('Not found');return;}
        res.writeHead(200,{'Content-Type':'image/png','Cache-Control':'private, max-age=3600','X-Content-Type-Options':'nosniff'});if(req.method==='HEAD')res.end();else createReadStream(full).pipe(res);return;
      }
      staticFile(req,res,url.pathname);return;
    }
    json(res,405,{error:'Method not allowed.'});
  }catch(error){
    console.error('Unhandled request error:',error.stack||error);
    if(!res.headersSent)json(res,error.status||500,{error:error.status?error.message:'A server error occurred. The incident has been logged.'});else res.destroy();
  }
});
server.headersTimeout=10000;server.requestTimeout=30000;server.keepAliveTimeout=5000;server.maxRequestsPerSocket=100;
server.listen(PORT,'0.0.0.0',()=>console.log(`Akenmed Healthcare is listening on :${PORT} (${PRODUCTION?'production':'development'})`));

// Daily encrypted snapshots on the persistent private volume. Off-site replication remains a host-level integration.
const dailyBackup=setInterval(async()=>{
  try{const last=settingGet('last_scheduled_backup_at');if(!last||Date.now()-Date.parse(last)>=23*3600000){const result=await createEncryptedBackup({type:'scheduled'});settingSet('last_scheduled_backup_at',result.created_at);settingSet('last_backup_at',result.created_at);settingSet('last_backup_status','success');pruneBackups(Number(settingGet('backup_retention_days')||30));}}
  catch(e){settingSet('last_backup_status','failed');console.error('Scheduled encrypted backup failed:',e.stack||e);}
  try{const lastRetention=settingGet('last_enquiry_retention_at');if(!lastRetention||Date.now()-Date.parse(lastRetention)>=23*3600000){const result=pruneExpiredEnquiries();settingSet('last_enquiry_retention_at',nowIso());if(result.deleted)console.log(`Data-retention cleanup removed ${result.deleted} expired enquiry record(s).`);}}
  catch(e){console.error('Enquiry retention cleanup failed:',e.stack||e);}
},60*60*1000);dailyBackup.unref();

function shutdown(){clearInterval(dailyBackup);server.close(()=>{try{db.close();}catch{}process.exit(0);});setTimeout(()=>process.exit(1),8000).unref();}
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
