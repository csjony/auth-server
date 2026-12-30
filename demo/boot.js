// Starts the server (sw.js) and resolves when it answers this page's requests.
const sw = navigator.serviceWorker;
export const ready = (async () => {
  if (!sw) throw new Error('This browser does not allow service workers here, for example in a private window.');
  await sw.register(new URL('sw.js', import.meta.url), { scope: new URL('./', import.meta.url).pathname });
  const { active } = await sw.ready;
  if (!sw.controller) {
    await Promise.race([new Promise((ok) => sw.addEventListener('controllerchange', ok, { once: true })), new Promise((ok) => setTimeout(ok, 1500))]);
    // A forced reload keeps the page away from its service worker; an ordinary one brings it back.
    if (!sw.controller) { location.reload(); await new Promise(() => {}); }
  }
  await new Promise((ok, no) => {
    sw.addEventListener('message', (e) => { if (e.data.ready) ok(); if (e.data.failed) no(new Error(e.data.failed)); });
    (sw.controller ?? active).postMessage('ready?');
  });
})();
