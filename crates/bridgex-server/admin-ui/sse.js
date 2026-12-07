// EventSource wrapper with its own reconnect (exponential backoff + jitter). The browser's native
// retry is not used: it never retries after an HTTP error. After an outage a synthetic `resync`
// event tells every page to refetch its snapshot.
const EVENTS = ['hello', 'stats', 'tunnel', 'request', 'anomaly', 'rule', 'resync', 'bye'];

export function createStream(topics, onStatus) {
  const handlers = new Map();
  let es = null;
  let timer = 0;
  let backoff = 1000;
  let stopped = false;
  let everConnected = false;

  const emit = (name, data) => (handlers.get(name) || []).forEach((fn) => { try { fn(data); } catch (e) { /* page bug must not kill the stream */ } });

  function connect() {
    if (stopped || !topics.length) return;
    onStatus('connecting');
    es = new EventSource('/admin/api/stream?topics=' + topics.join(','));
    es.onopen = () => {
      backoff = 1000;
      onStatus('live');
      if (everConnected) emit('resync', { topic: '*' });
      everConnected = true;
    };
    for (const name of EVENTS) {
      es.addEventListener(name, (ev) => {
        let data = {};
        try { data = JSON.parse(ev.data); } catch (e) { /* ignore malformed frame */ }
        if (name === 'bye') {
          // Only a dead session is final; a server shutdown keeps the reconnect loop (backoff).
          if (data.reason === 'session') { stop(); onStatus('session'); }
          else { onStatus('reconnecting'); }
        }
        emit(name, data);
      });
    }
    es.onerror = () => {
      if (es) es.close();
      es = null;
      if (stopped) return;
      onStatus('reconnecting');
      timer = setTimeout(connect, backoff + Math.random() * 500);
      backoff = Math.min(backoff * 2, 30000);
    };
  }

  function stop() {
    stopped = true;
    clearTimeout(timer);
    if (es) es.close();
    es = null;
  }

  connect();
  return {
    stop,
    on(name, fn) {
      if (!handlers.has(name)) handlers.set(name, []);
      handlers.get(name).push(fn);
      return () => handlers.set(name, handlers.get(name).filter((f) => f !== fn));
    },
  };
}
