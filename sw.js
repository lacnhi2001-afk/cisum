/* Chỉ lo thông báo. Không lưu đệm trang, nên app luôn lấy bản mới nhất. */
addEventListener('install',()=>skipWaiting());
addEventListener('activate',e=>e.waitUntil(clients.claim()));
addEventListener('push',e=>{let m={};try{m=e.data.json()}catch{}
  e.waitUntil((async()=>{await registration.showNotification(m.title||'Cisum',{body:m.body||'Có lịch mới chờ duyệt.',tag:m.tag||'cisum',icon:'icon-192.png',lang:'vi',silent:false,renotify:true,requireInteraction:m.tag!='thu',vibrate:[200,100,200,100,300],data:{t:m.tag}});
    if(m.tag!='thu'){try{await navigator.setAppBadge?.()}catch{}}
    for(const c of await clients.matchAll({type:'window',includeUncontrolled:true}))c.postMessage({cisum:'moi'})})())});
addEventListener('notificationclick',e=>{e.notification.close();
  e.waitUntil((async()=>{const l=await clients.matchAll({type:'window',includeUncontrolled:true}),c=l.find(x=>x.url.includes('#quan-ly'))||l.find(x=>x.url.startsWith(registration.scope));
    if(c){c.postMessage({cisum:'mo'});return c.focus()}return clients.openWindow('./?cho#quan-ly')})())});
