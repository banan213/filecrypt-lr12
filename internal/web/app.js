'use strict';
let keys = null;
function download(data, name, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data], {type}));
  const a = document.createElement('a'); a.href = url; a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function post(path, body) {
  const response = await fetch(path, {method: 'POST', headers: {'X-Lab-Request': '1'}, body});
  if (!response.ok) {
    let message = 'Помилка сервера';
    try { message = (await response.json()).error || message; } catch (_) { /* generic fallback */ }
    throw new Error(message);
  }
  return response;
}
document.querySelector('#generate').addEventListener('click', async (event) => {
  const button = event.target, status = document.querySelector('#key-status');
  button.disabled = true; keys = null; document.querySelector('#downloads').hidden = true;
  status.textContent = 'Генерація ключів…';
  try {
    keys = await (await post('/api/keys')).json();
    document.querySelector('#downloads').hidden = false;
    status.textContent = 'RSA-3072: ключі готові. Завантажте обидва файли.';
  } catch (e) { status.textContent = e.message; }
  finally { button.disabled = false; }
});
document.querySelector('#public-save').onclick = () => { if (keys) download(keys.public, 'public.pem', 'text/plain'); };
document.querySelector('#private-save').onclick = () => { if (keys) download(keys.private, 'private.pem', 'text/plain'); };
for (const mode of ['encrypt', 'decrypt']) {
  document.querySelector('#' + mode).addEventListener('submit', async (event) => {
    event.preventDefault();
    const form = event.target, status = form.querySelector('[role=status]'), button = form.querySelector('button');
    const body = new FormData(form), file = body.get('file'), key = body.get('key');
    const limit = mode === 'encrypt' ? 20971520 : 20972068;
    if (file.size > limit || key.size > 16384) { status.textContent = 'Перевищено ліміт файла або ключа.'; return; }
    button.disabled = true; status.textContent = 'Обробка…';
    try {
      const response = await post('/api/' + mode, body), result = await response.arrayBuffer();
      download(result, mode === 'encrypt' ? 'encrypted.l09f' : 'restored.bin');
      status.textContent = `Готово. ${result.byteLength} байт. ${response.headers.get('X-Crypto-Scheme')}`;
    } catch (e) { status.textContent = e.message; }
    finally { button.disabled = false; form.elements.key.value = ''; }
  });
}
window.addEventListener('pagehide', () => { keys = null; });
