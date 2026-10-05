import {derive,unwrap,decrypt,from64} from '/crypto.js';
document.getElementById('run').onclick=async()=>{
const out=document.getElementById('results');out.textContent='Running…';
try{
const v=await (await fetch('/vectors.json',{cache:'no-store'})).json();
const result=[];const kek=await derive(v.password,v.envelope);const hex=Array.from(kek,b=>b.toString(16).padStart(2,'0')).join('');if(hex!==v.kek)throw new Error('Argon2id mismatch');kek.fill(0);result.push('PASS Argon2id Python/browser: UTF-8, 65536 KiB, t=3, p=4, 32 bytes');
const key=await unwrap(v.password,v.envelope);result.push('PASS wrapped DEK and canonical envelope AAD');
for(const test of v.vectors){const bytes=await decrypt(from64(test.ciphertext),key,test.context);const expected=from64(test.plaintext);if(bytes.length!==expected.length||!bytes.every((b,i)=>b===expected[i]))throw new Error('Plaintext mismatch');bytes.fill(0);expected.fill(0);result.push('PASS '+test.context);}
let rejected=false;const bad=from64(v.vectors[0].ciphertext);bad[bad.length-1]^=1;try{await decrypt(bad,key,v.vectors[0].context);}catch{rejected=true;}if(!rejected)throw new Error('Tamper accepted');result.push('PASS tampered ciphertext rejected');
rejected=false;try{await decrypt(from64(v.vectors[0].ciphertext),key,'media:wrong.enc');}catch{rejected=true;}if(!rejected)throw new Error('Wrong context accepted');result.push('PASS wrong AAD rejected');
rejected=false;try{await unwrap('Wrong synthetic password',v.envelope);}catch{rejected=true;}if(!rejected)throw new Error('Wrong password accepted');result.push('PASS wrong password rejected');out.textContent=result.join('\n')+'\nALL CRYPTO TESTS PASSED';
}catch(e){out.textContent='FAIL '+e.message;}
};
