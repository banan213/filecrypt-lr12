const fs = require('node:fs/promises');
const path = require('node:path');
const net = require('node:net');
const os = require('node:os');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {setTimeout: delay} = require('node:timers/promises');

async function withServer(executable, configChanges, test) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'lr10-test-'));
  let proc, stopped;
  try {
    const socket = net.createServer();
    socket.listen(0, '127.0.0.1');
    await once(socket, 'listening');
    const addr = '127.0.0.1:' + socket.address().port;
    await new Promise(resolve => socket.close(resolve));
    const config = {...JSON.parse(await fs.readFile('config.json', 'utf8')), ...configChanges, addr};
    const configPath = path.join(root, 'config.json');
    await fs.writeFile(configPath, JSON.stringify(config));
    proc = spawn(path.resolve(executable), ['-config', configPath], {
      windowsHide: true, env: {...process.env, TEMP: root, TMP: root, TMPDIR: root}, stdio: ['ignore','pipe','pipe']
    });
    stopped = once(proc, 'close');
    let output = '';
    proc.stdout.on('data', data => { output += data; });
    proc.stderr.on('data', data => { output += data; });
    const url = 'http://' + addr;
    for (let tries = 0; tries < 100; tries++) {
      if (proc.exitCode !== null) throw Error('Server stopped: ' + output);
      if (output.includes('Open ' + url)) {
        const ready = await fetch(url, {signal: AbortSignal.timeout(500)}).then(r => r.ok, () => false);
        if (ready) return await test(url, root, proc);
      }
      await delay(50);
    }
    throw Error('Server readiness timeout: ' + output);
  } finally {
    if (proc && proc.exitCode === null && proc.signalCode === null) proc.kill();
    if (stopped) await stopped;
    await fs.rm(root, {recursive:true, force:true, maxRetries:3});
  }
}
module.exports = {withServer};
