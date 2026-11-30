import {hkdfSync,createDecipheriv} from 'node:crypto';
import {mkdir,chmod} from 'node:fs/promises';
import {join,isAbsolute} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

const TABLE='tilda_gateway_connections';
const FIELDS=['id','name','name_key','encrypted_token','version','created_at','updated_at'];
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SCHEMA='CREATE TABLE IF NOT EXISTS '+TABLE+' (id TEXT PRIMARY KEY,name TEXT NOT NULL,name_key TEXT NOT NULL UNIQUE,encrypted_token TEXT NOT NULL,version TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)';

export function validateNeonUrl(value){
 let url;
 try{url=new URL(value);}catch{throw Error('Invalid Neon URL');}
 if(!['postgres:','postgresql:'].includes(url.protocol)|| !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.neon\.tech$/i.test(url.hostname)||!url.username||!url.password||url.pathname.length<2)throw Error('Only authenticated Neon PostgreSQL URLs are accepted');
 if(url.searchParams.get('sslmode')==='disable')throw Error('TLS must not be disabled');
 return value;
}
function validateAndDecrypt(rows,secret){
 if(!/^[a-f0-9]{64}$/i.test(secret))throw Error('Invalid original encryption key');
 if(!Array.isArray(rows)||rows.length>10000)throw Error('Invalid import rows');
 const key=Buffer.from(hkdfSync('sha256',Buffer.from(secret,'hex'),Buffer.alloc(0),'tilda-connection-v1',32));
 const ids=new Set(),names=new Set();
 for(const row of rows){
  if(!row||FIELDS.some(k=>typeof row[k]!=='string')||!UUID.test(row.id)||!UUID.test(row.version)||!row.name||row.name.length>100||row.name_key!==row.name.toLowerCase()||!row.created_at||!row.updated_at)throw Error('Invalid imported record metadata');
  if(ids.has(row.id)||names.has(row.name_key))throw Error('Duplicate connection in import');
  ids.add(row.id);names.add(row.name_key);
  try{
   const encoded=row.encrypted_token;
   if(!/^[A-Za-z0-9_-]+$/.test(encoded))throw Error('bad ciphertext');
   const bytes=Buffer.from(encoded,'base64url');
   if(bytes.length<29)throw Error('bad ciphertext');
   const decipher=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));
   decipher.setAAD(Buffer.from(row.id));decipher.setAuthTag(bytes.subarray(12,28));
   const token=Buffer.concat([decipher.update(bytes.subarray(28)),decipher.final()]).toString('utf8');
   if(!/^[\x21-\x7e]{1,4096}$/.test(token))throw Error('bad token');
  }catch{throw Error('Encrypted record validation failed; check original key and data');}
 }
 return rows;
}
export async function readNeonRows(url){
 validateNeonUrl(url);
 const {neon}=await import('@neondatabase/serverless');
 const sql=neon(url);
 return sql.query('SELECT id::text,name,name_key,encrypted_token,version::text,created_at,updated_at FROM tilda_gateway.connections ORDER BY name_key',[],{fetchOptions:{signal:AbortSignal.timeout(20000)}});
}
export async function importEncryptedRows({rows,secret,dataDir,afterInsert}){
 if(!isAbsolute(dataDir))throw Error('Absolute DATA_DIR required');
 validateAndDecrypt(rows,secret); // Fail before touching destination
 await mkdir(dataDir,{recursive:true,mode:0o700});
 const file=join(dataDir,'connections.sqlite');
 const db=new DatabaseSync(file);
 try{
  await chmod(file,0o600);
  db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; '+SCHEMA);
  db.exec('BEGIN IMMEDIATE');
  try{
   if(db.prepare('SELECT COUNT(*) AS n FROM '+TABLE).get().n!==0)throw Error('Destination not empty; refusing overwrite');
   const insert=db.prepare('INSERT INTO '+TABLE+' (id,name,name_key,encrypted_token,version,created_at,updated_at) VALUES (?,?,?,?,?,?,?)');
   for(let i=0;i<rows.length;i++){
    const r=rows[i];insert.run(...FIELDS.map(k=>r[k]));
    if(afterInsert)afterInsert(i);
   }
   if(db.prepare('SELECT COUNT(*) AS n FROM '+TABLE).get().n!==rows.length)throw Error('Import count mismatch');
   db.exec('COMMIT');
  }catch(e){db.exec('ROLLBACK');throw e;}
  return {count:rows.length};
 }finally{db.close();}
}
