import {spawnSync} from 'node:child_process';
import {open,chmod} from 'node:fs/promises';
import {join} from 'node:path';
import {homedir} from 'node:os';
const dir=process.env.TILDA_LOCAL_DATA_DIR||join(homedir(),'Library','Application Support','TildaMCP Local','data');
const path=join(dir,'tunnel-runtime-api-key');
const result=spawnSync('/usr/bin/pbpaste',[],{encoding:'utf8',timeout:4000,maxBuffer:20000});
if(result.status!==0)throw Error('Clipboard unavailable');
const key=result.stdout.trim();
if(!/^sk-[A-Za-z0-9_-]{20,}$/.test(key))throw Error('Clipboard does not contain a supported OpenAI API key');
let file;
try{
 file=await open(path,'wx',0o600);
 await file.writeFile(key+'\n',{encoding:'utf8'});
 await file.sync();
 await chmod(path,0o600);
 console.log('OPENAI_TUNNEL_RUNTIME_KEY_STORED_0600');
}catch(e){
 if(e.code==='EEXIST')throw Error('Key file already exists; refusing overwrite');
 throw Error('Could not securely store runtime key');
}finally{await file?.close();}
