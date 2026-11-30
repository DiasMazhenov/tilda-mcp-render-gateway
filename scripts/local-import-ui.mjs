import {createServer} from 'node:http';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {join,isAbsolute} from 'node:path';
import {writeFile,unlink,stat} from 'node:fs/promises';
import {readNeonRows,importEncryptedRows} from '../src/local-import.mjs';

const PORT=Number(process.env.IMPORT_PORT||18946);
const DIR=process.env.DATA_DIR||'';
const PASSWORD=process.env.IMPORT_ADMIN_PASSWORD||'';
if(!isAbsolute(DIR)||PASSWORD.length<12||!Number.isInteger(PORT)||PORT<1024||PORT>65535){
 console.error('Set absolute DATA_DIR and IMPORT_ADMIN_PASSWORD (12+ chars) before launching');
 process.exit(1);
}
const CSRF=randomBytes(32).toString('hex');
const digest=s=>createHash('sha256').update(s).digest();
const expected=digest(PASSWORD);
const local='http://127.0.0.1:'+PORT;
let busy=false,completed=false;
const security={
 'cache-control':'no-store, max-age=0',
 'content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
 'x-content-type-options':'nosniff',
 'x-frame-options':'DENY',
 'referrer-policy':'no-referrer'
};
const page=(message='')=>`<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Импорт TildaMCP</title><style>body{font:16px system-ui;max-width:520px;margin:50px auto;padding:0 20px;line-height:1.5}label{display:block;margin:14px 0}input{display:block;width:100%;box-sizing:border-box;padding:10px}button{padding:12px 20px}small{color:#555}</style><h1>Локальный импорт Neon → SQLite</h1><p>Только на этом Mac. Данные из Neon читаются без изменений. Целевая SQLite должна быть пустой.</p><p role="status">${message}</p><form method="POST" action="/import" autocomplete="off"><input type="hidden" name="csrf" value="${CSRF}"><label>Пароль импорта<input type="password" name="password" required></label><label>Neon DATABASE_URL<input type="password" name="database_url" required autocomplete="off"></label><label>Исходный OAUTH_SIGNING_SECRET<input type="password" name="secret" required minlength="64" maxlength="64" autocomplete="off"></label><button type="submit">Импортировать один раз</button></form><small>Секрет шифрования будет сохранён локально с правами 0600. Ни один токен не выводится на экран.</small></html>`;
const reply=(res,status,body)=>{res.writeHead(status,{'content-type':'text/html; charset=utf-8',...security});res.end(body);};
const server=createServer(async(req,res)=>{
 const ip=req.socket.remoteAddress;
 if(!['127.0.0.1','::1','::ffff:127.0.0.1'].includes(ip)||req.headers.host!=='127.0.0.1:'+PORT){reply(res,403,'Forbidden');return;}
 if(req.method==='GET'&&req.url==='/'){reply(res,200,page());return;}
 if(req.method!=='POST'||req.url!=='/import'){reply(res,404,'Not found');return;}
 // Loopback browsers and privacy extensions may send Origin: null or a synthetic origin.
 // Origin is not used for authentication: only an exact loopback Host and peer are accepted,
 // then an unpredictable CSRF nonce AND owner password are required before any read/import.
 // A foreign page cannot obtain the nonce due to browser same-origin protections.
 const contentType=req.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
 if(contentType!=='application/x-www-form-urlencoded'){reply(res,415,'Unsupported form encoding');return;}
 if(busy||completed){reply(res,409,'Already processing');return;}
 busy=true;
 try{
  const parts=[];let size=0;
  for await (const part of req){size+=part.length;if(size>16000)throw Error('Request too large');parts.push(part);}
  const body=new URLSearchParams(Buffer.concat(parts).toString('utf8'));
  const csrf=body.get('csrf')||'',password=body.get('password')||'';
  if(csrf!==CSRF||!timingSafeEqual(digest(password),expected))throw Error('Invalid authorization');
  const url=body.get('database_url')||'',secret=body.get('secret')||'';
  if(!/^[a-f0-9]{64}$/i.test(secret))throw Error('Invalid encryption key');
  const secretFile=join(DIR,'oauth-signing-secret');
  try{await stat(secretFile);throw Error('Encryption key file exists, refusing overwrite');}
  catch(e){if(e.code!=='ENOENT')throw e;}
  const rows=await readNeonRows(url);
  if(!rows.length)throw Error('Source has no connections; no import performed');
  // Write the key before committing SQLite so committed records are never missing their key.
  // Only this operation creates the file. Never replace an existing key.
  await writeFile(secretFile,secret+'\n',{flag:'wx',mode:0o600});
  let result;
  try {
   result=await importEncryptedRows({rows,secret,dataDir:DIR});
  } catch (importError) {
   await unlink(secretFile);
   throw importError;
  }
  completed=true;
  reply(res,200,`<h1>Импорт завершён</h1><p>Подключений: ${result.count}. Закрой эту вкладку.</p>`);
  server.close();
 }catch(e){
  // Never reflect upstream errors, URL or supplied credentials.
  reply(res,400,page('Импорт не выполнен. Проверь пароль, URL, ключ и пустую целевую базу. Диагностика доступна только в локальном коде.'));
 }finally{busy=false;}
});
server.listen(PORT,'127.0.0.1',()=>console.log('Local importer ready at '+local));
