import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {createStore} from '../src/store.mjs';
import {importEncryptedRows,validateNeonUrl} from '../src/local-import.mjs';

async function fixtures(fn){
 const root=await mkdtemp(join(tmpdir(),'tilda-import-test-'));
 const secret=randomBytes(32).toString('hex');
 try{
  const from=join(root,'source'),to=join(root,'target');
  const store=await createStore({DATA_DIR:from},secret);
  await store.add('Alpha','token-alpha-secret');
  await store.add('Beta','token-beta-secret');
  store.close();
  const db=new DatabaseSync(join(from,'connections.sqlite'));
  const rows=db.prepare('SELECT * FROM tilda_gateway_connections ORDER BY name_key').all();db.close();
  await fn({root,from,to,secret,rows});
 }finally{await rm(root,{recursive:true,force:true});}
}
const count=path=>{const db=new DatabaseSync(join(path,'connections.sqlite'));try{return db.prepare('SELECT COUNT(*) AS n FROM tilda_gateway_connections').get().n;}finally{db.close();}};

test('preserves UUID, metadata and encrypted bytes without plaintext in SQLite',()=>fixtures(async({to,secret,rows})=>{
 assert.deepEqual(await importEncryptedRows({rows,secret,dataDir:to}),{count:2});
 const db=new DatabaseSync(join(to,'connections.sqlite'));const actual=db.prepare('SELECT * FROM tilda_gateway_connections ORDER BY name_key').all();db.close();
 assert.deepEqual(actual,rows);
 const store=await createStore({DATA_DIR:to},secret);
 assert.equal((await store.get(rows[0].id)).token,'token-alpha-secret');
 store.close();
 assert(!JSON.stringify(actual).includes('token-alpha-secret'));
}));
test('wrong original key does not create destination',()=>fixtures(async({to,rows})=>{
 await assert.rejects(importEncryptedRows({rows,secret:randomBytes(32).toString('hex'),dataDir:to}),/validation failed/);
}));
test('corrupted ciphertext rejected',()=>fixtures(async({to,secret,rows})=>{
 rows[1].encrypted_token='AAAA';
 await assert.rejects(importEncryptedRows({rows,secret,dataDir:to}),/validation failed/);
}));
test('duplicate IDs and names rejected',()=>fixtures(async({to,secret,rows})=>{
 await assert.rejects(importEncryptedRows({rows:[rows[0],{...rows[1],id:rows[0].id}],secret,dataDir:to}),/Duplicate/);
 await assert.rejects(importEncryptedRows({rows:[rows[0],{...rows[1],name:rows[0].name,name_key:rows[0].name_key}],secret,dataDir:to}),/Duplicate/);
}));
test('rollback leaves zero rows on injected mid-transaction failure',()=>fixtures(async({to,secret,rows})=>{
 await assert.rejects(importEncryptedRows({rows,secret,dataDir:to,afterInsert:i=>{if(i===0)throw Error('synthetic write failure');}}),/synthetic write failure/);
 assert.equal(count(to),0);
}));
test('existing destination is not overwritten',()=>fixtures(async({to,secret,rows})=>{
 await importEncryptedRows({rows,secret,dataDir:to});
 await assert.rejects(importEncryptedRows({rows,secret,dataDir:to}),/Destination not empty/);
 assert.equal(count(to),2);
}));
test('rejects non-Neon endpoints and disabled TLS',()=>{
 assert.throws(()=>validateNeonUrl('postgres://a:b@evil.example/db'));
 assert.throws(()=>validateNeonUrl('postgres://a:b@fake.neon.tech.evil.example/db'));
 assert.throws(()=>validateNeonUrl('postgres://a:b@db.neon.tech/db?sslmode=disable'));
 assert.equal(validateNeonUrl('postgresql://a:b@db.neon.tech/db?sslmode=require').startsWith('postgresql:'),true);
});
