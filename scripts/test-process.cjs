const fs = require('node:fs/promises');
const path = require('node:path');
const http = require('node:http');
const assert = require('node:assert/strict');
const {once} = require('node:events');
const {setTimeout:delay} = require('node:timers/promises');
const {generateKeyPairSync}=require('node:crypto');
const {withServer}=require('./test-server.cjs');
const checks=[];
const exe=process.argv[2] || 'filecrypt.exe';
const {publicKey}=generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}});
async function verify(name,test) {
  try {checks.push({name,status:'PASS',...await test()});}
  catch(e){checks.push({name,status:'FAIL',error:e.message});throw e;}
}
async function sessionDirectory(root){
  const items=await fs.readdir(root);
  const folders=items.filter(n=>n.startsWith('lab09-session-'));assert.equal(folders.length,1);
  return path.join(root,folders[0]);
}
async function prepare(url){
  const form=new FormData();
  form.set('file',new Blob([Buffer.alloc(20*1024*1024,0x31)]),'training.bin');
  form.set('key',new Blob([publicKey]),'training.pem');
  const req=new Request(url+'/api/encrypt',{method:'POST',body:form});
  const bytes=Buffer.from(await req.arrayBuffer());
  return {bytes,headers:{'Content-Type':req.headers.get('content-type'),'Content-Length':bytes.length,'X-Lab-Request':'1'}};
}
async function pendingFile(url, root) {
  const {bytes,headers}=await prepare(url);
  const request=http.request(url+'/api/encrypt',{method:'POST',headers,agent:false});
  const response=once(request,'response',{signal:AbortSignal.timeout(10000)});request.end(bytes);
  const [res]=await response;res.on('error',()=>{});assert.equal(res.statusCode,200);
  res.pause();
  const dir=await sessionDirectory(root);const entries=await fs.readdir(dir);
  assert.equal(entries.length,1);assert.match(entries[0],/^lab09-result-/);
  return {dir,res,request};
}
async function main(){
 await verify('Read timeout on an isolated local process',async()=>{
  return withServer(exe,{read_timeout_seconds:1,write_timeout_seconds:5},async url=>{
   // One synthetic request, with a finite completion deadline.
   const req=http.request(url+'/api/keys',{method:'POST',headers:{'Content-Length':2,'X-Lab-Request':'1'},agent:false});
   const start=performance.now();
   try{
    const result=new Promise((resolve,reject)=>{
      req.once('response',res=>{res.resume();resolve({httpStatus:res.statusCode});});
      req.once('error',err=>resolve({socketError:err.code}));req.setTimeout(4000,()=>reject(Error('client deadline before observed server termination')));
    });
    req.write('x');
    const observed=await result;const elapsedMs=Math.round(performance.now()-start);
    assert.equal(observed.httpStatus,408,'read timeout must be distinguishable from size refusal');
    assert.ok(elapsedMs>=750&&elapsedMs<3800,'unexpected duration '+elapsedMs);
    assert.ok((await fetch(url,{signal:AbortSignal.timeout(2000)})).ok);
    return {configuredReadSeconds:1,elapsedMs,...observed};
   }finally{req.destroy();}
  });
 });
 await verify('Write timeout releases a real temporary output',async()=>{
  return withServer(exe,{write_timeout_seconds:2},async(url,root)=>{
   const t=await pendingFile(url,root);
   try {
    const start=performance.now();
    while ((await fs.readdir(t.dir)).length && performance.now()-start<6000) await delay(50);
    const elapsedMs=Math.round(performance.now()-start);
    assert.equal((await fs.readdir(t.dir)).length,0,'temporary file remained');
    let received=0;try{for await(const buf of t.res)received+=buf.length;}catch(e){if(e.code!=='ECONNRESET' && e.code!=='ERR_STREAM_PREMATURE_CLOSE')throw e;}
    const advertised=Number(t.res.headers['content-length']);assert.ok(received<advertised,'the entire response fit the socket; timeout was not demonstrated');
    assert.ok((await fetch(url,{signal:AbortSignal.timeout(2000)})).ok);
    return {configuredWriteSeconds:2,elapsedSinceHeadersMs:elapsedMs,receivedBytes:received,advertisedBytes:advertised};
   }finally{t.res.destroy();t.request.destroy();}
  });
 });
 await verify('Crash during delivery, manual cleanup of this run only',async()=>{
  return withServer(exe,{},async(url,root,child)=>{
   const t=await pendingFile(url,root);
   try{
    const stopped=once(child,'close');child.kill('SIGKILL');await stopped;
    const leftovers=await fs.readdir(t.dir);assert.equal(leftovers.length,1);
    assert.equal(path.dirname(t.dir),root);assert.match(path.basename(t.dir),/^lab09-session-/);
    await fs.rm(t.dir,{recursive:true});
    assert.equal((await fs.readdir(root)).includes(path.basename(t.dir)),false);
    return {temporaryResultsAfterStop:leftovers.length,remainingSessionDirectories:0};
   }finally{t.res.destroy();t.request.destroy();}
  });
 });
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(async()=>{await fs.writeFile('evidence/process.json',JSON.stringify(checks,null,2));console.log(checks);});
