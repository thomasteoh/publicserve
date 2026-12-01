function log(k, v) { var li = document.createElement('li'); li.id = k; li.textContent = k + ': ' + v; document.getElementById('out').appendChild(li); }
log('script_file', 'loaded');
log('stylesheet', getComputedStyle(document.querySelector('h1')).color === 'rgb(1, 2, 3)' ? 'applied' : 'MISSING');
var img = document.getElementById('img');
function imgState() { log('image', img.naturalWidth > 0 ? 'loaded' : 'MISSING'); }
if (img.complete) imgState(); else { img.onload = imgState; img.onerror = imgState; }
fetch('search.json').then(function (r) { return r.json(); }).then(function (j) { log('fetch_json', j.ok === true ? 'ok' : 'BAD'); }).catch(function (e) { log('fetch_json', 'FAILED ' + e.name); });
try { document.cookie; log('cookie', 'READABLE'); } catch (e) { log('cookie', 'blocked'); }
