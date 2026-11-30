import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { constants } from 'node:fs';
import { access, chmod, copyFile, lstat, mkdir, mkdtemp, open, readFile, readdir, rename, rm, stat, unlink, writeFile } from 'node:fs/promises';
import { homedir, platform, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';

const source = resolve(fileURLToPath(new URL('..', import.meta.url)));
const home = homedir();
const labelBase = 'com.mazhenov.tildamcp.installed';
const usage = 'Usage: node scripts/install-macos.mjs --plan|--prepare|--install --instance NAME --tunnel-id tunnel_... --tunnel-client /ABSOLUTE/BINARY --api-key-file /ABSOLUTE/PRIVATE/FILE [--port 18955] [--health-port 18958] [--target-dir /TEMP/ABSOLUTE (prepare only)]';
function fail(message){throw new Error(message);}
function parse(argv){
 const o={mode:'',instance:'tilda-mcp-local',port:18955,healthPort:18958};
 const seen=new Set();
 for(let i=0;i<argv.length;i++){
  const k=argv[i];
  if(['--plan','--prepare','--install'].includes(k)){if(o.mode)fail('Choose one mode');o.mode=k.slice(2);continue;}
  if(k==='--help'){o.mode='help';continue;}
  const v=argv[++i];
  if(!v||v.startsWith('--'))fail('Missing value for '+k);
  const name={'--instance':'instance','--port':'port','--health-port':'healthPort','--tunnel-id':'tunnelId','--tunnel-client':'tunnelClient','--api-key-file':'apiKeyFile','--target-dir':'targetDir'}[k];
  if(!name)fail('Unknown option '+k);
  if(seen.has(name))fail('Duplicate option '+k);
  seen.add(name);
  o[name]=v;
 }
 if(o.mode==='help')return o;
 if(!o.mode)fail(usage);
 if(!/^[a-z][a-z0-9-]{2,28}$/.test(o.instance))fail('Invalid --instance slug');
 o.port=Number(o.port);o.healthPort=Number(o.healthPort);
 for(const n of [o.port,o.healthPort])if(!Number.isInteger(n)||n<1024||n>65535)fail('Port must be 1024-65535');
 if(o.port===o.healthPort)fail('Gateway and tunnel health ports must differ');
 if(!/^tunnel_[a-zA-Z0-9_-]{12,}$/.test(o.tunnelId||''))fail('Supply a distinct --tunnel-id from your OpenAI tunnel');
 for(const key of ['tunnelClient','apiKeyFile'])if(!isAbsolute(o[key]||''))fail('--'+key+' requires an absolute path');
 if(o.mode==='install' && o.targetDir)fail('--target-dir is only available in --prepare');
 if(o.targetDir && !isAbsolute(o.targetDir))fail('Target dir must be absolute');
 return o;
}
function xml(s){return String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&apos;');}
function plist(label,args,env){
 const strings = values => values.map(x=>'<string>'+xml(x)+'</string>').join('');
 const entries = Object.entries(env).map(([k,v])=>'<key>'+xml(k)+'</key><string>'+xml(v)+'</string>').join('');
 return '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>'+xml(label)+'</string><key>ProgramArguments</key><array>'+strings(args)+'</array><key>EnvironmentVariables</key><dict>'+entries+'</dict><key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>ProcessType</key><string>Background</string></dict></plist>\n';
}
function shell(program,args,options={}){
 const r=spawnSync(program,args,{encoding:'utf8',timeout:90000,maxBuffer:50000,env:{...process.env, ...(options.env||{})},cwd:options.cwd||source});
 if(r.error)fail('Command failed: '+program+' ('+r.error.code+')');
 if(r.status!==0)fail('Command failed: '+basename(program)+' (exit '+r.status+') '+String(r.stderr||'').slice(0,240));
 return r.stdout||'';
}
async function checkEmptyPath(p){
 try{await lstat(p);fail('Destination already exists; refusing overwrite');}
 catch(e){if(e.code!=='ENOENT')throw e;}
}
async function requirePrivateFile(p){
 const s=await lstat(p);
 if(!s.isFile()||(s.mode&0o077)!==0||s.uid!==process.getuid())fail('Secret source must be an owner-held private regular file (0600)');
 if(s.size<20||s.size>10000)fail('Secret source size out of bounds');
}
async function rejectReusedTunnel(tunnelId,apiKey){
 const configs=[
  join(home,'Library','Application Support','TildaMCP Local','config','tilda-local.yaml'),
  join(home,'Documents','TildaMCP-data','tunnel-profiles','tilda-local.yaml')
 ];
 const keys=[
  join(home,'Library','Application Support','TildaMCP Local','data','tunnel-runtime-api-key'),
  join(home,'Documents','TildaMCP-data','tunnel-runtime-api-key')
 ];
 const others=join(home,'Library','Application Support','TildaMCP Local Instances');
 try{for(const e of await readdir(others)){configs.push(join(others,e,'config','tunnel-profile.yaml'));keys.push(join(others,e,'data','tunnel-runtime-api-key'));}}catch(e){if(e.code!=='ENOENT')throw e;}
 for(const config of configs){
  try{
   const text=await readFile(config,'utf8');
   if(text.includes(tunnelId))fail('Tunnel identifier already belongs to another local installation');
  }catch(e){if(e.code!=='ENOENT')throw e;}
 }
 const hash=createHash('sha256').update(apiKey).digest();
 for(const source of keys){
  try{
   const current=(await readFile(source,'utf8')).trim();
   const other=createHash('sha256').update(current).digest();
   if(timingSafeEqual(hash,other))fail('Use a separate API key for the new local installation');
  }catch(e){if(e.code!=='ENOENT')throw e;}
 }
}
async function freePort(port){
 return new Promise((yes,no)=>{const socket=createServer();
 socket.once('error',()=>no(Error('Local port is unavailable: '+port)));
 socket.listen(port,'127.0.0.1',()=>socket.close(()=>yes()));
 });
}
async function copyProject(stage){
 const folder=join(stage,'server');
 await mkdir(folder,{recursive:true,mode:0o700});
 for(const name of ['package.json','package-lock.json']){
  await copyFile(join(source,name),join(folder,name));
 }
 for(const sub of ['src']){
  await mkdir(join(folder,sub),{mode:0o700});
  for(const entry of await readdir(join(source,sub))){
   if(!/^[a-z0-9-]+\.mjs$/i.test(entry))fail('Unexpected source entry');
   const file=join(source,sub,entry);
   if(!(await lstat(file)).isFile())fail('Source entry is not a file');
   await copyFile(file,join(folder,sub,entry));
  }
 }
 await mkdir(join(folder,'scripts'),{mode:0o700});
 for(const f of ['run-local.mjs','tunnel-mcp-bridge.mjs'])await copyFile(join(source,'scripts',f),join(folder,'scripts',f));
}
function profile(options,root){
 const data=join(root,'data');
 return [
  'config_version: 1','control_plane:',
  '  base_url: "https://api.openai.com"',
  '  tunnel_id: '+JSON.stringify(options.tunnelId),
  '  api_key: '+JSON.stringify('file:'+join(data,'tunnel-runtime-api-key')),
  'health:',
  '  listen_addr: '+JSON.stringify('127.0.0.1:'+options.healthPort),
  'admin_ui:','  open_browser: false',
  'log:','  level: info','  format: json',
  'mcp:','  oauth_discovery: disabled',
  '  server_urls:','    - channel: main',
  '      url: '+JSON.stringify('http://127.0.0.1:'+options.port+'/mcp/tilda'),
  '      unix_socket: '+JSON.stringify(join(data,'t.sock')),''
 ].join('\n');
}
async function writePrivate(p,contents){
 const handle=await open(p,'wx',0o600);
 try{await handle.writeFile(contents);await handle.sync();}finally{await handle.close();}
 await chmod(p,0o600);
}
async function buildStage(stage,root,o,apiKey){
 await mkdir(stage,{mode:0o700});
 await copyProject(stage);
 const data=join(stage,'data'),config=join(stage,'config');
 await mkdir(data,{mode:0o700});await mkdir(config,{mode:0o700});
 await writePrivate(join(data,'oauth-signing-secret'),randomBytes(32).toString('hex')+'\n');
 const ownerPassword=randomBytes(24).toString('base64url');
 await writePrivate(join(data,'admin-password'),ownerPassword+'\n');
 await writePrivate(join(data,'tunnel-runtime-api-key'),apiKey+'\n');
 await writePrivate(join(config,'tunnel-profile.yaml'),profile(o,root));
 const labels=['gateway','bridge','tunnel'].map(x=>labelBase+'.'+o.instance+'.'+x);
 const env={HOME:home,PATH:process.env.PATH||'/usr/bin:/bin',TILDA_LOCAL_DATA_DIR:join(root,'data'),TILDA_LOCAL_PORT:String(o.port),TILDA_LOCAL_SOCKET_NAME:'t.sock',TILDA_LOCAL_PUBLIC_BASE_URL:'https://tilda-local.invalid'};
 const app=join(root,'server');
 const agents=[
  [labels[0],[process.execPath,join(app,'scripts','run-local.mjs')]],
  [labels[1],[process.execPath,join(app,'scripts','tunnel-mcp-bridge.mjs')]],
  [labels[2],[o.tunnelClient,'run','--profile-file',join(root,'config','tunnel-profile.yaml')]]
 ];
 for(const [label,args]of agents)await writePrivate(join(config,label+'.plist'),plist(label,args,env));
 shell(process.execPath,['--check',join(stage,'server','scripts','run-local.mjs')]);
 shell(process.execPath,['--check',join(stage,'server','scripts','tunnel-mcp-bridge.mjs')]);
 shell('npm',['ci','--omit=dev','--ignore-scripts','--no-audit','--no-fund'],{cwd:join(stage,'server')});
 return {ownerPassword,labels};
}
async function waitHealth(url){
 for(let i=0;i<40;i++){
  try{const r=await fetch(url,{signal:AbortSignal.timeout(850)});if(r.ok)return;}
  catch{}
  await new Promise(r=>setTimeout(r,250));
 }
 fail('Started process did not reach its health endpoint');
}
async function main(){
 const o=parse(process.argv.slice(2));
 if(o.mode==='help'){console.log(usage);return;}
 if(platform()!=='darwin')fail('Installer requires macOS');
 if(process.getuid()===0)fail('Do not run this installer as root');
 if(Number(process.versions.node.split('.')[0])<24)fail('Node.js 24+ required');
 await access(o.tunnelClient,constants.X_OK);
 await requirePrivateFile(o.apiKeyFile);
 const apiKey=(await readFile(o.apiKeyFile,'utf8')).trim();
 if(!/^sk-[A-Za-z0-9_-]{20,}$/.test(apiKey))fail('Tunnel runtime key has invalid format');
 await rejectReusedTunnel(o.tunnelId,apiKey);
 const root=o.targetDir||join(home,'Library','Application Support','TildaMCP Local Instances',o.instance);
 if(Buffer.byteLength(join(root,'data','t.sock'),'utf8')>102)fail('Unix socket path too long; choose a shorter --instance name');
 await checkEmptyPath(root);
 const agentsDir=join(home,'Library','LaunchAgents');
 const labels=['gateway','bridge','tunnel'].map(x=>labelBase+'.'+o.instance+'.'+x);
 for(const label of labels)await checkEmptyPath(join(agentsDir,label+'.plist'));
 await freePort(o.port);await freePort(o.healthPort);
 if(o.mode==='plan'){console.log('PLAN_OK instance='+o.instance+' port='+o.port+' tunnel_health_port='+o.healthPort+' target='+root+' no_changes=true');return;}
 if(o.mode==='install' && o.targetDir)fail('Cannot customize install root');
 await mkdir(dirname(root),{recursive:true,mode:0o700});
 const stage=join(dirname(root),'.'+basename(root)+'.stage-'+randomBytes(7).toString('hex'));
 let finalCreated=false;const agentsWritten=[];const agentsLoaded=[];
 try{
  const {ownerPassword}=await buildStage(stage,root,o,apiKey);
  await checkEmptyPath(root);
  await rename(stage,root);finalCreated=true;
  if(o.mode==='prepare'){
   console.log('PREPARED_OK instance='+o.instance+' target='+root+' launch_agents_not_installed=true secrets_private=true');
   return;
  }
  await mkdir(agentsDir,{recursive:true});
  const launchctl='/bin/launchctl';
  for(const label of labels){
   const target=join(agentsDir,label+'.plist');
   const file=await readFile(join(root,'config',label+'.plist'));
   await writePrivate(target,file);
   agentsWritten.push(target);
  }
  const domain='gui/'+process.getuid();
  for(const label of labels){
   shell(launchctl,['bootstrap',domain,join(agentsDir,label+'.plist')]);
   agentsLoaded.push(label);
  }
  await waitHealth('http://127.0.0.1:'+o.port+'/healthz');
  await waitHealth('http://127.0.0.1:'+o.healthPort+'/readyz');
  const clipboard=spawnSync('/usr/bin/pbcopy',[],{input:ownerPassword,encoding:'utf8',timeout:3000});
  console.log('INSTALLED_OK instance='+o.instance+' settings=http://localhost:'+o.port+'/settings tunnel_ready=true owner_password_copied_to_clipboard='+(clipboard.status===0));
 }catch(e){
  for(const label of agentsLoaded.reverse())spawnSync('/bin/launchctl',['bootout','gui/'+process.getuid()+'/'+label],{timeout:5000});
  for(const p of agentsWritten)await unlink(p).catch(()=>{});
  if(finalCreated)await rm(root,{recursive:true,force:true});
  else await rm(stage,{recursive:true,force:true});
  throw e;
 }
}
main().catch(e=>{console.error('INSTALL_FAILED '+e.message);process.exitCode=1;});
