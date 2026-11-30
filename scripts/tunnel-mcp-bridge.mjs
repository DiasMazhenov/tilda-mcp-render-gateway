import {createServer} from 'node:http';
import {readFile,stat,lstat,unlink,chmod} from 'node:fs/promises';
import {join} from 'node:path';
import {homedir} from 'node:os';
import {authUtils} from '../src/auth.mjs';

const dir=process.env.TILDA_LOCAL_DATA_DIR||join(homedir(),'Library','Application Support','TildaMCP Local','data');
const socketName=process.env.TILDA_LOCAL_SOCKET_NAME||'tilda-tunnel-bridge.sock';
if(!/^[a-zA-Z0-9_-]{1,30}\.sock$/.test(socketName))throw Error('Invalid Unix socket basename');
const socket=join(dir,socketName);
const origin=process.env.TILDA_LOCAL_PUBLIC_BASE_URL||'https://tilda-local.invalid';
const localPort=Number(process.env.TILDA_LOCAL_PORT||18945);
if(!Number.isInteger(localPort)||localPort<1024||localPort>65535)throw Error('Invalid TILDA_LOCAL_PORT');
const upstream='http://127.0.0.1:'+localPort+'/mcp/tilda';
const secretFile=join(dir,'oauth-signing-secret');
const mode=(await stat(dir)).mode;
if((mode&0o077)!==0)throw Error('Private data directory permissions invalid');
const secretStat=await stat(secretFile);
if((secretStat.mode&0o077)!==0)throw Error('Original key permissions invalid');
const secret=(await readFile(secretFile,'utf8')).trim();
const auth=authUtils(secret);
const resource=origin+'/mcp/tilda';
try{
 const st=await lstat(socket);
 if(!st.isSocket())throw Error('Bridge socket path occupied by non-socket file');
 await unlink(socket);
}catch(e){if(e.code!=='ENOENT')throw e;}
const server=createServer(async(req,res)=>{
 const headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
 const answer=(status,body)=>{res.writeHead(status,{'content-type':'application/json',...headers});res.end(JSON.stringify(body));};
 if(req.method!=='POST'||req.url!=='/mcp/tilda')return answer(404,{error:'not_found'});
 if((req.headers['content-type']||'').split(';')[0].trim().toLowerCase()!=='application/json')return answer(415,{error:'unsupported_media_type'});
 if(req.headers.origin||req.headers.referer||req.headers['sec-fetch-site'])return answer(403,{error:'browser_request_denied'});
 const chunks=[];let size=0;
 try{
  for await(const chunk of req){size+=chunk.length;if(size>2*1024*1024)throw Error('too_large');chunks.push(chunk);}
  const payload=Buffer.concat(chunks);
  const message=JSON.parse(payload.toString('utf8'));
  if(!message||typeof message!=='object'||Array.isArray(message))return answer(400,{error:'invalid_json_rpc'});
  const now=Math.floor(Date.now()/1000);
  const access=auth.encrypt({typ:'access',iss:origin,aud:resource,scope:'tilda:read tilda:write',registry:true,exp:now+120,jti:auth.random()});
  const response=await fetch(upstream,{method:'POST',headers:{'content-type':'application/json','accept':'application/json, text/event-stream','authorization':'Bearer '+access},body:payload,signal:AbortSignal.timeout(120000)});
  const data=Buffer.from(await response.arrayBuffer());
  if(data.length>8*1024*1024)throw Error('too_large_response');
  res.writeHead(response.status,{'content-type':response.headers.get('content-type')||'application/json',...headers});
  res.end(data);
 }catch{return answer(502,{error:'bridge_error'});}
});
server.on('close',()=>unlink(socket).catch(()=>{}));
server.listen(socket,async()=>{
 await chmod(socket,0o600);
 console.log('Tilda Unix MCP bridge ready');
});
