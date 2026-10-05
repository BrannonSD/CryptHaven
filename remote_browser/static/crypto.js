const utf8 = new TextEncoder();
export const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export function header(e) {
  return {kdf:e.kdf,magic:e.magic,memory_cost:e.memory_cost,parallelism:e.parallelism,salt:e.salt,time_cost:e.time_cost,version:e.version};
}
export function derive(password,e,signal) {
  const bytes=utf8.encode(password);
  return new Promise((resolve,reject)=>{
    const worker=new Worker('/kdf-worker.js');
    const abort=()=>{worker.terminate();reject(new Error('Locked'));};
    signal?.addEventListener('abort',abort,{once:true});
    worker.onmessage=({data})=>{worker.terminate();signal?.removeEventListener('abort',abort);data.error?reject(new Error(data.error)):resolve(new Uint8Array(data.result));};
    worker.onerror=()=>{worker.terminate();signal?.removeEventListener('abort',abort);reject(new Error('Argon2 failed'));};
    worker.postMessage({password:bytes.buffer,envelope:e},[bytes.buffer]);
  });
}
export async function unwrap(password,e,signal) {
  if(e.magic!=='CryptHaven-KeyEnvelope'||e.version!==1||e.kdf!=='argon2id')throw new Error('Unsupported envelope');
  if(!Number.isInteger(e.time_cost)||e.time_cost<1||e.time_cost>10||!Number.isInteger(e.memory_cost)||e.memory_cost<8192||e.memory_cost>1048576||!Number.isInteger(e.parallelism)||e.parallelism<1||e.parallelism>16||from64(e.salt).length!==32)throw new Error('Invalid KDF parameters');
  const kek=await derive(password,e,signal);
  let raw;
  try {
    const key=await crypto.subtle.importKey('raw',kek,'AES-GCM',false,['decrypt']);
    const wrapped=from64(e.wrapped_dek);
    if(wrapped.length!==60)throw new Error('Invalid envelope');
    raw=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:wrapped.subarray(0,12),additionalData:utf8.encode(JSON.stringify(header(e))),tagLength:128},key,wrapped.subarray(12)));
    if(raw.length!==32)throw new Error('Invalid key');
    return await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
  } finally {kek.fill(0);raw?.fill(0);}
}
export async function decrypt(bytes,key,context) {
  const b=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);
  if(b.length<29||b[0]!==3)throw new Error('Expected v3 ciphertext');
  return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:b.subarray(1,13),additionalData:utf8.encode('CryptHaven:v3:'+context),tagLength:128},key,b.subarray(13)));
}
