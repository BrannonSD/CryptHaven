importScripts('/argon2.js');
onmessage=async ({data})=>{
  const password=new Uint8Array(data.password),e=data.envelope;
  try {
    const salt=Uint8Array.from(atob(e.salt),c=>c.charCodeAt(0));
    const result=await hashwasm.argon2id({password,salt,iterations:e.time_cost,memorySize:e.memory_cost,parallelism:e.parallelism,hashLength:32,outputType:'binary'});
    password.fill(0);postMessage({result:result.buffer},[result.buffer]);
  } catch {password.fill(0);postMessage({error:'Argon2 failed'});}
};
