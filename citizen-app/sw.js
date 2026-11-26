// caches only the static app shell; never caches API responses (they contain personal data)
const C='sadat-shell-v2';
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(C).then(c=>c.addAll(['./','manifest.webmanifest','icon-192.png'])))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x))))));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin||u.pathname.includes('/citizen/')||u.pathname.includes('/auth/'))return;e.respondWith(fetch(e.request).then(r=>{const c=r.clone();caches.open(C).then(x=>x.put(e.request,c));return r}).catch(()=>caches.match(e.request)))});
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch{}
e.waitUntil(self.registration.showNotification('بوابة المواطن – السادات (نموذج تجريبي)',{body:d.body||'لديك تحديث جديد',icon:'icon-192.png',badge:'icon-192.png',dir:'rtl',lang:'ar',data:{rid:d.request_id||''}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const rid=e.notification.data&&e.notification.data.rid;const url=new URL(rid?'./#/r/'+rid:'./',self.registration.scope).href;
e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>{for(const c of l){if('focus' in c){c.navigate(url);return c.focus()}}return clients.openWindow(url)}))});
