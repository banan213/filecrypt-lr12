const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const {generateKeyPairSync} = require('node:crypto');
const {withServer} = require('./test-server.cjs');

async function run() {
  const exe = process.argv[2] || 'filecrypt.exe';
  const log = {os:process.platform, cases:[]};
  const fileLimit = 1024, pemLimit = 2048;
  const keys = generateKeyPairSync('rsa', {modulusLength:2048,publicKeyEncoding:{format:'pem',type:'spki'},privateKeyEncoding:{format:'pem',type:'pkcs8'}});
  async function submit(url, mode, bytes, key, expected, label) {
    const data = new FormData();
    data.set('file', new Blob([bytes]), 'example.bin');
    data.set('key', new Blob([key]), 'example.pem');
    const res = await fetch(url + '/api/' + mode, {method:'POST', headers:{'X-Lab-Request':'1'}, body:data,signal:AbortSignal.timeout(10000)});
    log.cases.push({label, expected, actual:res.status});
    assert.equal(res.status, expected, label);
    if (expected !== 200) assert.equal(res.headers.get('Content-Disposition'), null);
    return Buffer.from(await res.arrayBuffer());
  }
  try {
    await withServer(exe, {max_file_bytes:fileLimit,max_key_bytes:pemLimit}, async url=>{
      const input=Buffer.alloc(fileLimit,0xa5);
      await submit(url,'encrypt',Buffer.alloc(fileLimit+1),keys.publicKey,413,'file limit + 1');
      const encrypted=await submit(url,'encrypt',input,keys.publicKey.padEnd(pemLimit,' '),200,'file and public PEM at limit');
      assert.equal(encrypted.length,fileLimit+36+256);
      const result=await submit(url,'decrypt',encrypted,keys.privateKey.padEnd(pemLimit,' '),200,'RSA-2048 container and private PEM at limit');
      assert.deepEqual(result,input);
      await submit(url,'encrypt',input,keys.publicKey.padEnd(pemLimit+1,' '),413,'public PEM + 1');
      await submit(url,'decrypt',encrypted,keys.privateKey.padEnd(pemLimit+1,' '),413,'private PEM + 1');
      await submit(url,'decrypt',Buffer.concat([encrypted,Buffer.from([0])]),keys.privateKey,413,'container + 1 with short RSA field');
    });
    log.status='PASS';
  } catch(e) {log.status='FAIL';log.error=e.message;throw e;}
  finally {await fs.writeFile(process.argv[3] || 'evidence/config.json', JSON.stringify(log,null,2));}
}
run().catch(e=>{console.error(e.message);process.exitCode=1;});
