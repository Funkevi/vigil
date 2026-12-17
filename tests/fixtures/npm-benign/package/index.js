const https = require('https');
function getJSON(url) {
  return new Promise((resolve, reject) => {
    https.get(url, res => { let b = ''; res.on('data', c => b += c); res.on('end', () => resolve(JSON.parse(b))); }).on('error', reject);
  });
}
const token = process.env.MY_API_TOKEN;
module.exports = { getJSON, hasToken: () => Boolean(token) };
