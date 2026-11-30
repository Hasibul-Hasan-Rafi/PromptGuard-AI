const fs = require('fs');
const content = fs.readFileSync('backend/templates/index.html', 'utf8');

const regex = /document\.get[a-zA-Z]+/g;
let match;
const found = new Set();
while ((match = regex.exec(content)) !== null) {
  found.add(match[0]);
}
console.log('DOM get methods used:', Array.from(found));

