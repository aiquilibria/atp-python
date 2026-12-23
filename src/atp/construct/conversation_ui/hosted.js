// The page a hosted Construct serves for its conversations (hosted.html;
// HOSTED.md): the desktop's interface (app.js) with the transport of the
// Construct's conversation API (transport-http.js) in place of the app's
// bound actions. app.js does not start itself on this page: the document
// names its transport in <meta name="aiquilibria-transport" content="http">.
import { start } from './app.js';
import { httpTransport } from './transport-http.js';

const boot = () => {
  const root = document.getElementById('app');
  if (root) window.__aiqConversation = start(root, httpTransport({ window }));
};
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
