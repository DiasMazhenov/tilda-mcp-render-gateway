import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { spawnSync, spawn } from 'node:child_process';
import { request } from 'node:http';
import { chmod, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root=fileURLToPath(new URL('..',import.meta.url));
const installer=join(root,'scripts','install-macos.mjs');
async function ephemeral(){
 return await new Promise((yes,no)=>{
  const s=createServer();s.once('error',no);
  s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>yes(p));});
 });
}
const run=(args)=>spawnSync(process.execPath,[installer,...args],{cwd:root,encoding:'utf8',timeout:120000,maxBuffer:10000});
test('macOS isolated installer: plan, prepare, no overwrite and no launchd activation',{skip:process.platform!=='darwin'},async()=>{
 const temp=await mkdtemp(join(tmpdir(),'tmcp-'));
 const children=[];
 try{
  const api=join(temp,'synthetic-api-key');
  const fake=join(temp,'synthetic-tunnel-client');
  const secret='sk-'+randomBytes(32).toString('base64url');
  await writeFile(api,secret+'\n',{mode:0o600});
  await writeFile(fake,'#!/bin/sh\nexit 0\n',{mode:0o700});
  await chmod(fake,0o700);
  const target=join(temp,'i');
  const gateway=await ephemeral(),health=await ephemeral();
  const args=['--instance','test-tilda-independent','--tunnel-id','tunnel_synthetic_example_1234567','--tunnel-client',fake,'--api-key-file',api,'--port',String(gateway),'--health-port',String(health),'--target-dir',target];
  const before=await readdir(temp);
  let out=run(['--plan',...args]);assert.equal(out.status,0,out.stderr);
  assert.match(out.stdout,/PLAN_OK.*no_changes=true/);
  assert.deepEqual(await readdir(temp),before);
  out=run(['--prepare',...args]);assert.equal(out.status,0,out.stderr);
  assert.match(out.stdout,/PREPARED_OK.*launch_agents_not_installed=true/);
  const privateFiles=['oauth-signing-secret','admin-password','tunnel-runtime-api-key'];
  for(const f of privateFiles){const s=await stat(join(target,'data',f));assert.equal(s.mode&0o777,0o600);}
  assert.equal((await readFile(join(target,'data','tunnel-runtime-api-key'),'utf8')).trim(),secret);
  assert.ok((await readFile(join(target,'data','admin-password'),'utf8')).trim().length>=10);
  assert.equal((await stat(join(target,'data'))).mode&0o777,0o700);
  const profile=await readFile(join(target,'config','tunnel-profile.yaml'),'utf8');
  assert.match(profile,new RegExp('127\\.0\\.0\\.1:'+health));
  assert.match(profile,new RegExp('127\\.0\\.0\\.1:'+gateway));
  assert.doesNotMatch(profile,/sk-[A-Za-z0-9_-]{25,}/);
  const configFiles=await readdir(join(target,'config'));
  assert.equal(configFiles.filter(x=>x.endsWith('.plist')).length,3);
  assert.equal((await readdir(join(temp))).filter(x=>x.includes('.stage-')).length,0);
  const env={...process.env,TILDA_LOCAL_DATA_DIR:join(target,'data'),TILDA_LOCAL_PORT:String(gateway),TILDA_LOCAL_SOCKET_NAME:'t.sock',TILDA_LOCAL_PUBLIC_BASE_URL:'https://tilda-local.invalid'};
  const gatewayProc=spawn(process.execPath,[join(target,'server','scripts','run-local.mjs')],{cwd:join(target,'server'),env,stdio:'ignore'});
  children.push(gatewayProc);
  let ready=false;
  for(let i=0;i<100;i++){try{const r=await fetch('http://localhost:'+gateway+'/healthz',{signal:AbortSignal.timeout(350)});if(r.ok){ready=true;break;}}catch{}await new Promise(x=>setTimeout(x,60));}
  assert.ok(ready,'Prepared gateway must boot on custom port');
  const settings=await fetch('http://localhost:'+gateway+'/settings');
  assert.equal(settings.status,200);
  const bridgeProc=spawn(process.execPath,[join(target,'server','scripts','tunnel-mcp-bridge.mjs')],{cwd:join(target,'server'),env,stdio:'ignore'});
  children.push(bridgeProc);
  const socket=join(target,'data','t.sock');
  let socketReady=false;
  for(let i=0;i<100;i++){try{if((await stat(socket)).isSocket()){socketReady=true;break;}}catch{}await new Promise(x=>setTimeout(x,60));}
  assert.ok(socketReady,'Prepared bridge must create private Unix socket');
  const payload=JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}});
  const rpc=await new Promise((resolve,reject)=>{
   const q=request({socketPath:socket,path:'/mcp/tilda',method:'POST',headers:{'content-type':'application/json','content-length':Buffer.byteLength(payload)}},res=>{let data='';res.on('data',x=>data+=x);res.on('end',()=>resolve({status:res.statusCode,data}));});
   q.on('error',reject);q.end(payload);
  });
  assert.equal(rpc.status,200);
  assert.ok(JSON.parse(rpc.data).result?.tools?.length>=3);
  out=run(['--prepare',...args]);assert.notEqual(out.status,0);
  assert.match(out.stderr,/Destination already exists/);
  assert.doesNotMatch(out.stdout+out.stderr,new RegExp(secret));
  console.log('INSTALLER_ISOLATED_PREPARE_PASS; REAL_MAC_SERVICES_UNTOUCHED');
 }finally{
  for(const child of children){if(child.exitCode===null){child.kill('SIGTERM');await Promise.race([new Promise(r=>child.once('exit',r)),new Promise(r=>setTimeout(r,1800))]);if(child.exitCode===null)child.kill('SIGKILL');}}
  await rm(temp,{recursive:true,force:true});
 }
});
