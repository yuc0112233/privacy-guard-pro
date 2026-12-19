'use strict';

const CACHE = 'privacy-guard-pro-v031';
const BASE_URL = new URL('./', self.registration.scope);
const BASE_PATH = BASE_URL.pathname;
const STATIC_FILES = [
  'index.html',
  'style.css',
  'manifest.webmanifest',
  'icon.svg',
  'guard-core.js',
  'threat-intel.js',
  'guard.js',
  'app.js'
];
const STATIC_URLS = STATIC_FILES.map(file => new URL(file, BASE_URL).href);
const STATIC_PATHS = new Set(STATIC_URLS.map(url => new URL(url).pathname));
const INDEX_URL = new URL('index.html', BASE_URL).href;

function isCacheable(response) {
  if (!response || !response.ok || response.type !== 'basic') return false;
  const directives = (response.headers.get('Cache-Control') || '')
    .toLowerCase()
    .split(',')
    .map(value => value.trim());
  if (directives.some(value => ['no-store', 'no-cache', 'private', 'must-revalidate', 'proxy-revalidate'].includes(value.split('=')[0]))) return false;
  if (directives.includes('max-age=0')) return false;
  const vary = (response.headers.get('Vary') || '').split(',').map(value => value.trim());
  if (vary.includes('*')) return false;
  try {
    if (new URL(response.url).origin !== BASE_URL.origin) return false;
  } catch (_) {
    return false;
  }
  return true;
}

async function storeIfCacheable(url, response) {
  if (!isCacheable(response)) return;
  try {
    const cache = await caches.open(CACHE);
    await cache.put(url, response.clone());
  } catch (_) {
    // Cache failure must never turn a successful network response into a failure.
  }
}

self.addEventListener('install', event => {
  event.waitUntil(
    Promise.all(STATIC_URLS.map(async url => {
      const response = await fetch(url, { cache: 'reload' });
      if (!response || !response.ok) throw new Error('Unable to precache required app asset: ' + url);
      await storeIfCacheable(url, response);
    })).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys
        .filter(key => key.startsWith('privacy-guard-pro-') && key !== CACHE)
        .map(key => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== BASE_URL.origin || !url.pathname.startsWith(BASE_PATH)) return;

  if (request.mode === 'navigate' &&
      (url.pathname === BASE_PATH || url.pathname === INDEX_URL.replace(BASE_URL.origin, ''))) {
    event.respondWith((async () => {
      try {
        const response = await fetch(request);
        if (response && response.ok &&
            (response.headers.get('Content-Type') || '').toLowerCase().includes('text/html')) {
          await storeIfCacheable(INDEX_URL, response);
        }
        return response;
      } catch (_) {
        const cache = await caches.open(CACHE);
        const cached = await cache.match(INDEX_URL);
        if (cached) return cached;
        return new Response('目前離線，且尚無可用的離線首頁。', {
          status: 503,
          headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
        });
      }
    })());
    return;
  }

  if (!url.search && !url.hash && STATIC_PATHS.has(url.pathname)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE);
      const cached = await cache.match(url.href);
      if (cached) return cached;
      const response = await fetch(request);
      await storeIfCacheable(url.href, response);
      return response;
    })());
  }
});
