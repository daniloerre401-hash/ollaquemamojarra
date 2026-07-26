const https = require('https');
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const qs = require('querystring');

// ─── CONFIG ──────────────────────────────────────────────────
const API = 'app.nuevaeps.com.co';
const API_PATH = '/neps/api/v1';
const KEYCLOAK_HOST = 'backendapp.nuevaeps.com.co';
const KEYCLOAK_PATH = '/auth/realms/master/protocol/openid-connect/token';
const X_NEPS_KEY = '4db64e7d-be28-4749-bb3c-487aae84bbad';
const CLIENT_SECRET = 'cd3271e7-e603-4c68-b650-cedd6600cfa0';
const TOKEN_FILE = path.join(__dirname, '.token_cache.json');
const AES_KEY = Buffer.from('52744c40354d2f386c57365962443930', 'hex');
const AES_IV  = Buffer.from('c74c21a8a89abf086c4a63d50de79cc5', 'hex');
const BOT_TOKEN = process.env.BOT_TOKEN || (() => { try { return fs.readFileSync('.bot_token', 'utf8').trim(); } catch { return null; } })();

const DOC_TYPES = {
  CC: { code: 3, shortName: 'CC', name: 'Cedula de Ciudadania' },
  CE: { code: 1, shortName: 'CE', name: 'Cedula de Extranjeria' },
  TI: { code: 2, shortName: 'TI', name: 'Tarjeta de Identidad' },
  PA: { code: 6, shortName: 'PA', name: 'Pasaporte' },
  RC: { code: 5, shortName: 'RC', name: 'Registro Civil' },
  NIT:{ code: 4, shortName: 'NT', name: 'NIT' },
  NU: { code: 8, shortName: 'NU', name: 'Numero Unico de Identificacion' },
  AS: { code: 9, shortName: 'AS', name: 'Adulto Sin Identificacion' },
  MS: { code: 7, shortName: 'MS', name: 'Menor Sin Identificacion' },
  CD: { code: 10, shortName: 'CD', name: 'Carne Diplomatico' },
  SC: { code: 12, shortName: 'SC', name: 'Salvoconducto' },
  PE: { code: 13, shortName: 'PE', name: 'Permiso Especial' },
  PT: { code: 15, shortName: 'PT', name: 'Permiso por Proteccion Temporal' },
};

// ─── CRYPTO ──────────────────────────────────────────────────
function encryptData(plaintext) {
  const c = crypto.createCipheriv('aes-128-cbc', AES_KEY, AES_IV);
  return c.update(plaintext, 'utf8', 'base64') + c.final('base64');
}

// ─── HTTP HELPERS ────────────────────────────────────────────
function http(method, path, body, params, token) {
  return new Promise((resolve) => {
    const bodyStr = body ? JSON.stringify(body) : null;
    const qsStr = params ? '?' + qs.stringify(params) : '';
    const headers = { 'X-neps': X_NEPS_KEY, 'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json' };
    if (token) headers.Authorization = 'Bearer ' + token;
    if (bodyStr) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = Buffer.byteLength(bodyStr); }
    const req = https.request({ hostname: API, path: API_PATH + path + qsStr, method, headers }, (res) => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => {
        try { resolve({ s: res.statusCode, d: JSON.parse(data) }); }
        catch { resolve({ s: res.statusCode, raw: data }); }
      });
    });
    req.on('error', e => resolve({ error: e.message }));
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

function keycloakAuth(docCode, username, password) {
  return new Promise((resolve) => {
    const body = qs.stringify({ grant_type: 'password', client_id: 'neps-app', client_secret: CLIENT_SECRET, username: `${docCode}-${username}`, password });
    https.request({ hostname: KEYCLOAK_HOST, path: KEYCLOAK_PATH, method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) } }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => resolve({ s: res.statusCode, d: JSON.parse(d) }));
    }).on('error', e => resolve({ error: e.message })).end(body);
  });
}

function keycloakRefresh(refreshToken) {
  return new Promise((resolve, reject) => {
    const body = qs.stringify({ grant_type: 'refresh_token', client_id: 'neps-app', client_secret: CLIENT_SECRET, refresh_token: refreshToken });
    https.request({ hostname: KEYCLOAK_HOST, path: KEYCLOAK_PATH, method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) } }, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        const j = JSON.parse(d);
        res.statusCode === 200 ? resolve(j) : reject(j);
      });
    }).on('error', reject).end(body);
  });
}

function loadTokenCache() {
  try { return JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8')); }
  catch { return null; }
}

function saveTokenCache(data) {
  try { fs.writeFileSync(TOKEN_FILE, JSON.stringify(data, null, 2)); }
  catch (e) { console.error('No se pudo guardar token cache:', e.message); }
}

async function getToken(docCode, username) {
  const cached = loadTokenCache();
  const now = Math.floor(Date.now() / 1000);
  if (cached && cached.refresh_token && cached.refresh_expires_at > now) {
    if (cached.access_token && cached.expires_at > now) return cached.access_token;
    try {
      const r = await keycloakRefresh(cached.refresh_token);
      if (r.access_token) {
        saveTokenCache({ access_token: r.access_token, refresh_token: r.refresh_token || cached.refresh_token, expires_at: now + r.expires_in, refresh_expires_at: now + (r.refresh_expires_in || 0) });
        return r.access_token;
      }
    } catch {}
  }
  const t = await keycloakAuth(docCode, username, '');
  if (t.s === 200 && t.d && t.d.access_token) {
    saveTokenCache({ access_token: t.d.access_token, refresh_token: t.d.refresh_token, expires_at: now + t.d.expires_in, refresh_expires_at: now + t.d.refresh_expires_in });
    return t.d.access_token;
  }
  return null;
}

// ─── TELEGRAM BOT API ────────────────────────────────────────
const TG_API = `https://api.telegram.org/bot${BOT_TOKEN}`;

function tgApi(method, data) {
  return new Promise((resolve) => {
    const body = data ? JSON.stringify(data) : null;
    const url = new URL(TG_API + '/' + method);
    const opts = { hostname: url.hostname, path: url.pathname, method: 'POST', headers: { 'Content-Type': 'application/json' } };
    if (body) opts.headers['Content-Length'] = Buffer.byteLength(body);
    const req = https.request(opts, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => { try { resolve(JSON.parse(d)); } catch { resolve({ ok: false }); } });
    });
    req.on('error', () => resolve({ ok: false }));
    if (body) req.write(body);
    req.end();
  });
}

function sendMsg(chatId, text) {
  return tgApi('sendMessage', { chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: true });
}

function sendError(chatId, msg) {
  return sendMsg(chatId, '⚠️ ' + msg);
}

// ─── TELEGRAM COMMAND HANDLERS ───────────────────────────────

async function cmdStart(chatId) {
  await sendMsg(chatId, `
<b>🏥 NEPS Checker Bot</b>

Bot para consultar afiliados de Nueva EPS sin necesidad de contraseña.

<b>Comandos:</b>
/afiliado CC 123456789  - Datos completos del afiliado
/oficinas 11001          - Oficinas de atencion
/farmacias 11001         - Farmacias
/ips 11001               - IPS Primaria
/regiones                - Departamentos
/municipios 76           - Municipios de un dpto
/tipos                   - Tipos de IPS
/buscar 11001 6          - Buscar tipo de IPS

<b>Codigos DANE:</b> 11001 = Bogota, 76001 = Cali, 5001 = Medellin
`);
}

async function cmdAfiliado(chatId, args) {
  if (args.length < 2) return sendError(chatId, 'Usa: /afiliado CC 123456789');
  const tipo = args[0].toUpperCase();
  const numero = args[1].trim();
  if (!DOC_TYPES[tipo]) return sendError(chatId, 'Tipo de documento invalido. Usa: CC, CE, TI, PA, RC, etc.');
  if (!/^\d+$/.test(numero)) return sendError(chatId, 'Solo digitos en el numero.');

  const docInfo = DOC_TYPES[tipo];
  let msg = `<b>🏥 NUEVA EPS</b>\n<b>${docInfo.shortName} ${numero}</b>\n\n`;

  // login-v2 bypass
  const login = await http('POST', '/account/login-v2', {
    password: encryptData(''), username: encryptData(numero),
    device: { deviceId: '0', so: 'web', idPush: 'UNDEFINED', simNumber: '401' },
    docType: { code: docInfo.code, shortName: docInfo.shortName, name: docInfo.name },
    userType: { id: 1 }, appVersion: '401'
  });

  const hasFull = login.s === 200 && login.d && login.d.name;

  if (hasFull) {
    const d = login.d;
    msg += `✅ <b>${d.name}</b>\n`;
    msg += `Estado: ${d.state || 'N/A'}\n`;
    msg += `Regimen: ${d.government || 'N/A'} | Cat: ${d.category || 'N/A'}\n`;
    msg += `Email: ${d.email || 'N/A'}\n`;
    msg += `Tel: ${d.telefonoResidencia || 'N/A'}\n`;
    if (d.isPAC) msg += 'PAC: SI\n';
  } else {
    const val = await http('POST', '/account/validacion-afiliado', { docType: { code: docInfo.code, shortName: docInfo.shortName }, username: numero });
    if (val.s === 200 && val.d && val.d.exitoso && val.d.afiliado) {
      msg += `✅ Afiliado a Nueva EPS\n`;
    } else {
      msg += '❌ No afiliado\n';
      if (val.d && val.d.mensajeValidacion && val.d.mensajeValidacion !== 'Exito') msg += val.d.mensajeValidacion + '\n';
      return sendMsg(chatId, msg);
    }

    const cont = await http('GET', '/account/DatosContAfil', null, { username: numero, docType: docInfo.shortName, device: 'APP' });
    if (cont.s === 200 && cont.d) {
      if (cont.d.correo_electronico) msg += `Email: ${cont.d.correo_electronico}\n`;
      if (cont.d.telefono_movil) msg += `Cel: ${cont.d.telefono_movil}\n`;
      if (cont.d.telefono_residencia) msg += `Tel: ${cont.d.telefono_residencia}\n`;
    }
  }

  // IPS
  const ips = await http('GET', '/account/consultar-ips', null, { username: numero, docType: docInfo.shortName });
  if (ips.s === 200 && ips.d && ips.d.name) {
    msg += `\n<b>🏥 IPS Asignada:</b>\n${ips.d.name}\n${ips.d.address || ''}\n`;
    if (ips.d.phone) msg += `Tel: ${ips.d.phone}\n`;
    if (ips.d.city?.name) msg += `${ips.d.city.name}, ${ips.d.region?.name || ''}\n`;
    if (ips.d.location && ips.d.location.latitude && ips.d.location.longitude)
      msg += `📍 https://maps.google.com/maps?q=${ips.d.location.latitude},${ips.d.location.longitude}\n`;
  }

  // Familiares
  const token = await getToken(docInfo.code, numero);
  if (token) {
    const fam = await http('GET', `/account/beneficiariesSubsidiary/${numero}/${docInfo.code}`, null, null, token);
    if (fam.s === 200 && Array.isArray(fam.d) && fam.d.length > 0) {
      msg += `\n<b>👨‍👩‍👧‍👦 Grupo Familiar (${fam.d.length}):</b>\n`;
      for (const m of fam.d) {
        msg += `- ${m.name} (${m.docType?.shortName || ''} ${m.username})\n`;
        if (m.government) msg += `  ${m.government} | ${m.state || ''}\n`;
      }
    }
  }

  sendMsg(chatId, msg);
}

async function cmdPlaces(chatId, cityCode, typeId, title) {
  const p = await http('GET', '/carenetwork/place', null, { city: cityCode, idPlaceCategory: 3, idPlaceType: typeId, docType: 3, user: 'Anonimo' });
  if (p.s !== 200 || !Array.isArray(p.d) || p.d.length === 0) return sendError(chatId, `No se encontraron ${title.toLowerCase()} en esa ciudad.`);

  const items = typeId == 6 ? p.d.slice(0, 20) : p.d.slice(0, 30);
  let msg = `<b>${title}</b>\n\n`;
  for (const x of items) {
    msg += `<b>${x.name}</b>\n`;
    if (x.address) msg += `${x.address}\n`;
    if (x.phone) msg += `📞 ${x.phone}\n`;
    if (x.location && x.location.latitude)
      msg += `📍 https://maps.google.com/maps?q=${x.location.latitude},${x.location.longitude}\n`;
    msg += '\n';
    if (msg.length > 3500) { msg += '...\n'; break; }
  }
  msg += `Total: ${p.d.length}`;
  sendMsg(chatId, msg);
}

async function cmdRegiones(chatId) {
  const r = await http('GET', '/carenetwork/region');
  if (r.s !== 200 || !Array.isArray(r.d)) return sendError(chatId, 'Error obteniendo departamentos.');
  let msg = '<b>📍 Departamentos:</b>\n\n';
  for (const reg of r.d.filter(x => x.name !== '-' && x.name !== '---'))
    msg += `${reg.id} - ${reg.name}\n`;
  msg += '\nUsa: /municipios CODIGO';
  sendMsg(chatId, msg);
}

async function cmdMunicipios(chatId, regionId) {
  const r = await http('GET', '/carenetwork/region');
  const region = (r.s === 200 && Array.isArray(r.d)) ? r.d.find(x => x.id == regionId) : null;
  const c = await http('GET', `/carenetwork/city/${regionId}`);
  if (c.s !== 200 || !Array.isArray(c.d)) return sendError(chatId, 'Error obteniendo municipios.');
  let msg = `<b>📍 Municipios - ${region ? region.name : regionId}:</b>\n\n`;
  for (const city of c.d) msg += `${city.id} - ${city.name}\n`;
  msg += `\nTotal: ${c.d.length}`;
  sendMsg(chatId, msg);
}

async function cmdTipos(chatId) {
  const cat = await http('GET', '/carenetwork/placeCategory');
  if (cat.s !== 200 || !Array.isArray(cat.d)) return sendError(chatId, 'Error obteniendo tipos.');
  let msg = '<b>📋 Tipos de IPS:</b>\n\n';
  for (const c of cat.d) {
    msg += `<b>${c.name}</b>\n`;
    const tipos = await http('GET', `/carenetwork/placeType/1/ANONIMO/3/${c.id}`);
    if (tipos.s === 200 && Array.isArray(tipos.d))
      for (const t of tipos.d) msg += `  ${t.id} - ${t.name}\n`;
    msg += '\n';
  }
  msg += 'Usa: /buscar CIUDAD ID_TIPO';
  sendMsg(chatId, msg);
}

// ─── MAIN BOT LOOP ───────────────────────────────────────────

async function handleUpdate(update) {
  if (!update.message || !update.message.text) return;
  const chatId = update.message.chat.id;
  const text = update.message.text.trim();
  const parts = text.split(/\s+/);
  const cmd = parts[0].toLowerCase();

  try {
    if (cmd === '/start' || cmd === '/help') return cmdStart(chatId);

    if (cmd === '/regiones') return cmdRegiones(chatId);
    if (cmd === '/tipos') return cmdTipos(chatId);

    if (cmd === '/municipios') {
      if (!parts[1]) return sendError(chatId, 'Usa: /municipios CODIGO (ej: 76)');
      return cmdMunicipios(chatId, parts[1]);
    }

    if (cmd === '/oficinas' || cmd === '/farmacias' || cmd === '/ips' || cmd === '/buscar') {
      if (!parts[1]) return sendError(chatId, `Usa: ${cmd} CODIGO_CIUDAD [ID_TIPO]`);
      const placeMap = { '/oficinas': [9, 'OFICINAS'], '/farmacias': [8, 'FARMACIAS'], '/ips': [6, 'IPS PRIMARIA'], '/buscar': [parts[2], 'BUSQUEDA'] };
      const p = placeMap[cmd];
      return cmdPlaces(chatId, parts[1], p[0], p[1]);
    }

    if (cmd === '/afiliado') return cmdAfiliado(chatId, parts.slice(1));

    sendMsg(chatId, 'Comando no reconocido. Usa /help');
  } catch (e) {
    sendError(chatId, 'Error: ' + e.message);
  }
}

async function main() {
  const PORT = process.env.PORT || 3000;
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('Bot is running');
  });
  server.listen(PORT, () => console.log(`Listening on port ${PORT}`));

  if (!BOT_TOKEN) {
    console.error('ERROR: BOT_TOKEN no encontrado.');
    console.error('Define la variable de entorno BOT_TOKEN en Railway');
    return;
  }

  console.log('🏥 NEPS Bot iniciado. Esperando mensajes...');
  let lastUpdateId = 0;

  while (true) {
    try {
      const result = await tgApi('getUpdates', { offset: lastUpdateId + 1, timeout: 30 });
      if (result.ok && result.result) {
        for (const update of result.result) {
          if (update.update_id >= lastUpdateId) lastUpdateId = update.update_id;
          handleUpdate(update);
        }
      }
    } catch (e) {
      console.error('Error polling:', e.message);
    }
    await new Promise(r => setTimeout(r, 1000));
  }
}

process.on('unhandledRejection', (err) => {
  console.error('Unhandled rejection:', err);
});
process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err);
});

console.log('Bot starting...');
main();
