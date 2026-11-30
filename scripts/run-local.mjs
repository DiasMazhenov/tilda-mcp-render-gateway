import {readFile,stat} from 'node:fs/promises';
import {join} from 'node:path';
import {homedir} from 'node:os';
const dir=process.env.TILDA_LOCAL_DATA_DIR||join(homedir(),'Library','Application Support','TildaMCP Local','data');
const keyPath=join(dir,'oauth-signing-secret'),passPath=join(dir,'admin-password');
for(const path of [keyPath,passPath]){
 const s=await stat(path);
 if(!s.isFile()||(s.mode&0o077)!==0)throw Error('Private credential file permissions must be 0600');
}
const secret=(await readFile(keyPath,'utf8')).trim();
const pass=(await readFile(passPath,'utf8')).trim();
if(!/^[a-f0-9]{64}$/i.test(secret)||pass.length<10)throw Error('Local credentials are not valid');
process.env.OAUTH_SIGNING_SECRET=secret;
process.env.ADMIN_PASSWORD=pass;
process.env.LOCAL_OWNER_PASSWORD_FILE=passPath;
process.env.DATA_DIR=dir;
delete process.env.DATABASE_URL;
process.env.PUBLIC_BASE_URL=process.env.TILDA_LOCAL_PUBLIC_BASE_URL||'https://tilda-local.invalid';
const localPort=Number(process.env.TILDA_LOCAL_PORT||18945);
if(!Number.isInteger(localPort)||localPort<1024||localPort>65535)throw Error('Invalid TILDA_LOCAL_PORT');
process.env.LOCAL_MANAGEMENT_ORIGIN='http://localhost:'+localPort;
process.env.BIND_HOST='127.0.0.1';
process.env.PORT=String(localPort);
await import('../src/server.mjs');
