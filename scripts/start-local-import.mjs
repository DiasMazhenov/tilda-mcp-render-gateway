import {spawn,spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {mkdir,open,chmod} from 'node:fs/promises';
import {openSync,closeSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {homedir} from 'node:os';

const port=18946;
const dataDir=process.env.TILDA_IMPORT_DATA_DIR||join(homedir(),'Library','Application Support','TildaMCP Local','data');
const dryRun=process.env.TILDA_IMPORT_TEST==='1';
const url='http://127.0.0.1:'+port+'/';
const pass=randomBytes(24).toString('base64url');
try {
 const existing=await fetch(url,{signal:AbortSignal.timeout(800)});
 if(existing.status)throw Error('An HTTP service already occupies the import port. Refusing a second instance.');
}catch(e){if(e.message?.includes('occupies'))throw e;}
await mkdir(dataDir,{recursive:true,mode:0o700});
await chmod(dataDir,0o700);
const file=join(dataDir,'importer.log');
const fd=openSync(file,'a',0o600);
let child;
try {
 child=spawn(process.execPath,[resolve('scripts/local-import-ui.mjs')],{
  cwd:process.cwd(),detached:true,
  env:{PATH:process.env.PATH||'/usr/bin:/bin',HOME:homedir(),DATA_DIR:dataDir,IMPORT_ADMIN_PASSWORD:pass,IMPORT_PORT:String(port)},
  stdio:['ignore',fd,fd]
 });
 child.unref();
}finally{closeSync(fd);}
let reachable=false;
for(let i=0;i<60;i++){
 try {const res=await fetch(url,{signal:AbortSignal.timeout(500)});if(res.status===200){reachable=true;break;}}
 catch{}
 await new Promise(r=>setTimeout(r,100));
}
if(!reachable)throw Error('Local import page did not become ready');
if(!dryRun){
 const clipboard=spawnSync('/usr/bin/pbcopy',[],{input:pass,encoding:'utf8',timeout:3000});
 if(clipboard.status!==0)throw Error('Cannot copy one-time password to clipboard');
 const browser=spawnSync('/usr/bin/open',[url],{timeout:5000});
 if(browser.status!==0)throw Error('Local page is running, but opening the browser failed');
}
console.log('LOCAL_IMPORT_READY '+url+' DATA_DIR='+dataDir+' PASSWORD_COPIED='+(!dryRun)+' PID='+child.pid);
