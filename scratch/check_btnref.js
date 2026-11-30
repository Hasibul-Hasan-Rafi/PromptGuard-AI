const fs = require('fs');

let raw = fs.readFileSync('backend/templates/index.html', 'utf8');
let idx = raw.indexOf('btnRefThreats');
console.log('Context of btnRefThreats:');
console.log(raw.substring(idx - 100, idx + 400));

