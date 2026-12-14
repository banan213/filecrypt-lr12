const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const {chromium} = require('playwright');
const {withServer} = require('./test-server.cjs');

const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const report = {platform:process.platform, node:process.version, cases:[]};
async function check(name, test) {
  try { const data = await test(); report.cases.push({name,status:'PASS',...data}); }
  catch(error) { report.cases.push({name,status:'FAIL',error:error.message}); throw error; }
}
async function waitText(locator, fragment) {
  await locator.filter({hasText:fragment}).waitFor({state:'visible'});
}
async function download(page, button, name) {
  const [event] = await Promise.all([page.waitForEvent('download'),button.click()]);
  assert.equal(event.suggestedFilename(),name);
  return fs.readFile(await event.path());
}
function jsCoverage(entry) {
  const ranges = entry.functions.flatMap(f=>f.ranges);
  const cuts = [...new Set(ranges.flatMap(r=>[r.startOffset,r.endOffset]).concat([0,entry.source.length]))].sort((a,b)=>a-b);
  let covered=0; const missed=[];
  for(let i=1;i<cuts.length;i++) {
    const start=cuts[i-1],end=cuts[i];
    const owners=ranges.filter(r=>r.startOffset<=start && r.endOffset>=end)
      .sort((a,b)=>(a.endOffset-a.startOffset)-(b.endOffset-b.startOffset));
    if(owners[0]?.count>0) covered+=end-start; else missed.push([start,end]);
  }
  return {unit:'UTF-16 source offsets',covered,total:entry.source.length,percent:100*covered/entry.source.length,missed};
}
async function suite() {
  const exe=process.argv[2] || 'filecrypt.exe';
  const browserChannel = process.env.LR10_BROWSER === 'bundled' ? undefined : (process.env.LR10_BROWSER || 'chrome');
  const browser=await chromium.launch({...(browserChannel ? {channel: browserChannel} : {}), headless:true});
  try {
    report.browser=browser.version();
    report.playwright=require('playwright/package.json').version;
    report.exeSha256=hash(await fs.readFile(exe));
    await withServer(exe,{},async url=>{
      const page=await browser.newPage({acceptDownloads:true,viewport:{width:1280,height:900}});
      page.setDefaultTimeout(30000);
      const errors=[]; const events=[];
      page.on('pageerror',e=>errors.push(e.message));page.on('download',d=>events.push(d.suggestedFilename()));
      await page.coverage.startJSCoverage({resetOnNavigation:false});
      await page.goto(url);
      const keyStatus=page.locator('#key-status');
      const generate=page.locator('#generate');
      let pub,priv;
      await check('RSA-3072: pending, success, two matching PEM downloads',async()=>{
        let release, notify;
        const gate=new Promise(r=>{release=r}), sent=new Promise(r=>{notify=r});
        await page.route('**/api/keys',async route=>{notify();await gate;await route.continue();},{times:1});
        await generate.click();
        try {
          await Promise.race([sent,new Promise((_,reject)=>{const t=setTimeout(()=>reject(Error('key request timeout')),10000);t.unref();})]);
          await waitText(keyStatus,'Генерація');
          assert.equal(await generate.isDisabled(),true);
        } finally {release();}
        await waitText(keyStatus,'ключі готові');
        pub=await download(page,page.locator('#public-save'),'public.pem');
        priv=await download(page,page.locator('#private-save'),'private.pem');
        const key=crypto.createPublicKey(pub);
        assert.match(pub.toString(),/^-----BEGIN PUBLIC KEY-----/);assert.match(priv.toString(),/^-----BEGIN PRIVATE KEY-----/);
        assert.equal(key.asymmetricKeyDetails.modulusLength,3072);
        assert.equal(key.asymmetricKeyDetails.publicExponent,65537n);
        const format={type:'spki',format:'der'};
        assert.deepEqual(key.export(format),crypto.createPublicKey(crypto.createPrivateKey(priv)).export(format));
      });
      await check('Repeated generation: simulated refusal, old links hidden, retry succeeds',async()=>{
        const previous=events.length;
        await page.route('**/api/keys',r=>r.fulfill({status:500,json:{error:'Навчальна відмова генерації'}}),{times:1});
        await generate.click();await waitText(keyStatus,'Навчальна відмова');
        assert.equal(await page.locator('#downloads').isVisible(),false);
        assert.equal(await generate.isEnabled(),true);
        assert.equal(events.length,previous);
        await generate.click();await waitText(keyStatus,'ключі готові');
        assert.equal(await page.locator('#public-save').isVisible(),true);
      });
      await check('UI displays a server message literally and handles a non-JSON failure',async()=>{
        const literal='Тестове повідомлення <b>помилка</b>';
        await page.route('**/api/keys',r=>r.fulfill({status:503,json:{error:literal}}),{times:1});
        await generate.click();await waitText(keyStatus,literal);
        assert.equal(await keyStatus.locator('b').count(),0);
        await page.route('**/api/keys',r=>r.fulfill({status:503,contentType:'text/plain',body:'fixture'}),{times:1});
        await generate.click();await waitText(keyStatus,'Помилка сервера');
        assert.equal(await generate.isEnabled(),true);
      });
      async function fill(mode,data,key){
        const form=page.locator('#'+mode);
        await form.locator('[name=file]').setInputFiles({name:'test.bin',mimeType:'application/octet-stream',buffer:data});
        await form.locator('[name=key]').setInputFiles({name:'key.pem',mimeType:'text/plain',buffer:key});
        return form;
      }
      let small;
      for(const [label,input] of [['empty',Buffer.alloc(0)],['text',Buffer.from('Навчальний файл\n')],['binary',Buffer.from([0,255,127,0,1])],['20 MiB',Buffer.alloc(20*1024*1024,0xa5)]]){
        await check('Windows browser roundtrip: '+label,async()=>{
          const encForm=await fill('encrypt',input,pub);
          const enc=await download(page,encForm.locator('button'),'encrypted.l09f');
          assert.equal(enc.length,input.length+36+384);
          await waitText(encForm.locator('[role=status]'),enc.length+' байт');
          await waitText(encForm.locator('[role=status]'),'AES-256-GCM');
          const decForm=await fill('decrypt',enc,priv);
          const out=await download(page,decForm.locator('button'),'restored.bin');
          assert.deepEqual(out,input);
          await waitText(decForm.locator('[role=status]'),out.length+' байт');
          if(label==='binary')small=enc;
          return {inputBytes:input.length,containerBytes:enc.length,byteEqual:true,sha256:hash(input)};
        });
      }
      await check('Modified tag: real HTTP 400, no file',async()=>{
        const before=events.length;
        const changed=Buffer.from(small);changed[changed.length-1]^=1;
        const form=await fill('decrypt',changed,priv);
        const response=page.waitForResponse(r=>r.url().endsWith('/api/decrypt'));
        await form.locator('button').click();
        const res=await response;assert.equal(res.status(),400);assert.equal(res.headers()['content-disposition'],undefined);
        await waitText(form.locator('[role=status]'),'пошкоджений');
        assert.equal(events.length,before);
      });
      await check('UI refuses source file at 20 MiB + 1',async()=>{
        let requests=0;
        page.on('request',r=>{if(r.url().endsWith('/api/encrypt'))requests++;});
        const form=await fill('encrypt',Buffer.alloc(20*1024*1024+1),pub);
        await form.locator('button').click();await waitText(form.locator('[role=status]'),'Перевищено');
        assert.equal(requests,0);
      });
      await page.waitForTimeout(1100); // app revokes download object URLs after one second
      const entries=await page.coverage.stopJSCoverage();
      const own=entries.find(e=>e.url===url+'/app.js');
      assert.ok(own?.source && own.functions.length);
      report.javascript=jsCoverage(own);
      await fs.writeFile('evidence/js-v8.json',JSON.stringify({file:'internal/web/app.js',sourceSha256:hash(own.source),functions:own.functions,summary:report.javascript},null,2));
      assert.deepEqual(errors,[]);await page.close();
    });
    await withServer(exe,{max_file_bytes:8,max_key_bytes:2048},async url=>{
      await check('UI reads reduced limits from running server',async()=>{
        const page=await browser.newPage();await page.goto(url);
        let calls=0;page.on('request',r=>{if(r.url().endsWith('/api/encrypt'))calls++;});
        const form=page.locator('#encrypt');
        await form.locator('[name=file]').setInputFiles({name:'9.bin',mimeType:'application/octet-stream',buffer:Buffer.alloc(9)});
        await form.locator('[name=key]').setInputFiles({name:'key.pem',mimeType:'text/plain',buffer:Buffer.from('fixture')});
        await form.locator('button').click();await waitText(form.locator('[role=status]'),'Перевищено');
        assert.equal(calls,0);
        const pair=crypto.generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}});
        const input=Buffer.alloc(8,7);
        const upload=(name,buffer)=>({name,mimeType:'application/octet-stream',buffer});
        await form.locator('[name=file]').setInputFiles(upload('8.bin',input));
        await form.locator('[name=key]').setInputFiles(upload('key.pem',Buffer.from(pair.publicKey.padEnd(2049,' '))));
        await form.locator('button').click();await waitText(form.locator('[role=status]'),'Перевищено');assert.equal(calls,0);
        await form.locator('[name=key]').setInputFiles(upload('key.pem',Buffer.from(pair.publicKey.padEnd(2048,' '))));
        const enc=await download(page,form.locator('button'),'encrypted.l09f');assert.equal(enc.length,8+36+256);
        assert.equal(calls,1);
        const dec=page.locator('#decrypt');let decCalls=0;
        page.on('request',r=>{if(r.url().endsWith('/api/decrypt'))decCalls++;});
        await dec.locator('[name=file]').setInputFiles(upload('over.l09f',Buffer.concat([enc,Buffer.alloc(1)])));
        await dec.locator('[name=key]').setInputFiles(upload('key.pem',Buffer.from(pair.privateKey)));
        await dec.locator('button').click();await waitText(dec.locator('[role=status]'),'Перевищено');assert.equal(decCalls,0);
        await dec.locator('[name=file]').setInputFiles(upload('correct.l09f',enc));
        await dec.locator('[name=key]').setInputFiles(upload('key.pem',Buffer.from(pair.privateKey.padEnd(2048,' '))));
        const output=await download(page,dec.locator('button'),'restored.bin');assert.deepEqual(output,input);assert.equal(decCalls,1);
        await page.close();
      });
    });
  } finally {await browser.close();}
}
suite().then(()=>report.status='PASS').catch(e=>{report.status='FAIL';report.error=e.message;process.exitCode=1;})
.finally(async()=>{await fs.writeFile('evidence/browser.json',JSON.stringify(report,null,2));console.log(report.status,report.cases.length,report.error||'');});

