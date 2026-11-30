const fs = require('fs');
const vm = require('vm');

let raw = fs.readFileSync('backend/templates/index.html', 'utf8');
const scriptStart = raw.indexOf('<script>');
const scriptEnd = raw.lastIndexOf('</script>');
let js = raw.substring(scriptStart + 8, scriptEnd);

try {
  new vm.Script(js);
  console.log('SUCCESS! ALL JAVASCRIPT IN backend/templates/index.html PARSES 100% CLEANLY!');
} catch (err) {
  console.log('Error still present:', err.message);
  console.log(err.stack);
}
