// Starts the server (sw.js) and asks it whether it is up. It answers with what the page needs to know about it.
const sw = navigator.serviceWorker;
const running = (async () => {
  if (!sw) throw new Error('This browser does not allow service workers here, for example in a private window.');
  await sw.register(new URL('sw.js', import.meta.url), { scope: new URL('./', import.meta.url).pathname });
  await sw.ready;
  if (!sw.controller) {
    await Promise.race([new Promise((ok) => sw.addEventListener('controllerchange', ok, { once: true })), new Promise((ok) => setTimeout(ok, 1500))]);
    // A forced reload keeps the page away from its service worker; an ordinary one brings it back.
    if (!sw.controller) { location.reload(); await new Promise(() => {}); }
  }
})();
export async function askServer() {
  await running;
  const { active } = await sw.ready;
  return new Promise((ok, no) => {
    const heard = ({ data }) => {
      if (!data.ready && !data.failed) return;
      sw.removeEventListener('message', heard);
      if (data.ready) ok(data); else no(new Error(data.failed));
    };
    sw.addEventListener('message', heard);
    (sw.controller ?? active).postMessage('ready?');
  });
}
export const ready = askServer();
