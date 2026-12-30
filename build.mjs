import {mkdir,copyFile,readFile,writeFile,rm} from 'node:fs/promises';
await rm('dist',{recursive:true,force:true});await mkdir('dist');
const files=['comision_actualizada.js'];
for(const file of files)await copyFile(file,'dist/'+file);
try{await copyFile('estado.json','dist/estado.json')}catch(e){if(e.code!=='ENOENT')throw e}
const html=await readFile('index.html','utf8');
if(!/<\/body>/i.test(html))throw Error('missing body');
await writeFile('dist/index.html',html.replace(/<\/body>/i,'<form action="/logout" method="post" style="position:fixed;bottom:16px;right:16px;z-index:100"><button type="submit" style="background:#0f172a;color:#e2e8f0;border:1px solid #475569;border-radius:8px;padding:10px 14px;cursor:pointer">Cerrar sesión</button></form></body>'));
