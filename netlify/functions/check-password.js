const crypto = require('crypto');
const zxcvbn = require('zxcvbn');

function sha1Hex(input) {
  return crypto.createHash('sha1').update(input, 'utf8').digest('hex').toUpperCase();
}
async function hibpCheck(password) {
  const sha1 = sha1Hex(password);
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  const text = await resp.text();
  const hit = text.split('\n').find(l => l.split(':')[0].toUpperCase() === suffix);
  if (!hit) return { pwned: false, count: 0 };
  const count = parseInt(hit.split(':')[1], 10) || 0;
  return { pwned: true, count };
}
function generatePassword(length = 16) {
  const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', lower = 'abcdefghijklmnopqrstuvwxyz', digits = '0123456789', symbols = '!@#$%^&*()-_=+[]{}<>?';
  const all = upper + lower + digits + symbols;
  let pw = upper[Math.random()*26|0] + lower[Math.random()*26|0] + digits[Math.random()*10|0] + symbols[Math.random()*symbols.length|0];
  while (pw.length < length) pw += all[Math.random()*all.length|0];
  if (pw.length > length) pw = pw.slice(0,length);
  return pw;
}
exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') return { statusCode: 405, body: JSON.stringify({ error: 'method_not_allowed' }) };
  try {
    const { password, length } = JSON.parse(event.body || '{}');
    const len = Math.max(8, Math.min(parseInt(length)||16, 64));
    const hibp = await hibpCheck(password);
    const z = zxcvbn(password);
    let suggestion = null;
    if (z.score < 4 || hibp.pwned) {
      for (let i = 0; i < 5; i++) {
        const cand = generatePassword(len);
        const chk = await hibpCheck(cand);
        if (!chk.pwned) { suggestion = cand; break; }
      }
    }
    return { statusCode: 200, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pwned: hibp.pwned,
        pwned_count: hibp.count,
        strength_score: z.score,
        strength_feedback: z.feedback,
        suggested_password: suggestion
      })
    };
  } catch (e) {
    return { statusCode: 500, body: JSON.stringify({ error: 'internal_error', details: e.message }) };
  }
};