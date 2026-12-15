// SPDX-License-Identifier: Apache-2.0
const fs=require('fs'), crypto=require('crypto');
const wasm=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2])),{}).exports;
function call(obj){const b=Buffer.from(JSON.stringify(obj));const p=wasm.tnwg_alloc(b.length);new Uint8Array(wasm.memory.buffer,p,b.length).set(b);
 const r=wasm.tnwg_call(p,b.length);wasm.tnwg_free(p,b.length);const n=new DataView(wasm.memory.buffer).getUint32(r,true);
 const out=Buffer.from(new Uint8Array(wasm.memory.buffer,r+4,n)).toString();wasm.tnwg_free(r,n+4);return JSON.parse(out);}
const one=(req)=>{if(req.op==='new'&&!req.coef){req.coef=crypto.randomBytes(32*(req.need-1)).toString('hex');}return call(req);};
const req=JSON.parse(fs.readFileSync(0,'utf8'));
console.log(JSON.stringify(Array.isArray(req)?req.map(one):one(req)));   // an array of requests runs as a batch
