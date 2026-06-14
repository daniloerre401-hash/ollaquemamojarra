const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const qs = require('querystring');

const API = 'app.nuevaeps.com.co';
const API_PATH = '/neps/api/v1';
const KEYCLOAK_HOST = 'backendapp.nuevaeps.com.co';
const KEYCLOAK_PATH = '/auth/realms/master/protocol/openid-connect/token';
const X_NEPS_KEY = '4db64e7d-be28-4749-bb3c-487aae84bbad';
const CLIENT_SECRET = 'cd3271e7-e603-4c68-b650-cedd6600cfa0';
const TOKEN_FILE = path.join(__dirname, '.token_cache.json');

const AES_KEY = Buffer.from('52744c40354d2f386c57365962443930', 'hex');
const AES_IV  = Buffer.from('c74c21a8a89abf086c4a63d50de79cc5', 'hex');

function encryptData(plaintext) {
  const cipher = crypto.createCipheriv('aes-128-cbc', AES_KEY, AES_IV);
  let encrypted = cipher.update(plaintext, 'utf8', 'base64');
  encrypted += cipher.final('base64');
  return encrypted;
}

function loadTokenCache() {
  try { return JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8')); }
  catch { return null; }
}

function saveTokenCache(data) {
  try { fs.writeFileSync(TOKEN_FILE, JSON.stringify(data, null, 2)); }
  catch {}
}

async function getToken(docCode, username) {
  const cached = loadTokenCache();
  const now = Math.floor(Date.now() / 1000);

  if (cached && cached.refresh_token && cached.refresh_expires_at > now) {
    if (cached.access_token && cached.expires_at > now) {
      return cached.access_token;
    }
    try {
      const r = await keycloakRefresh(cached.refresh_token);
      if (r.access_token) {
        saveTokenCache({
          access_token: r.access_token,
          refresh_token: r.refresh_token || cached.refresh_token,
          expires_at: now + r.expires_in,
          refresh_expires_at: now + (r.refresh_expires_in || 0)
        });
        return r.access_token;
      }
    } catch {}
  }

  const t = await keycloakAuth(docCode, username, '');
  if (t.s === 200 && t.d && t.d.access_token) {
    saveTokenCache({
      access_token: t.d.access_token,
      refresh_token: t.d.refresh_token,
      expires_at: now + t.d.expires_in,
      refresh_expires_at: now + t.d.refresh_expires_in
    });
    return t.d.access_token;
  }
  return null;
}

const DOC_TYPES = {
  'CC':  { code: 3,  name: 'Cedula de Ciudadania', shortName: 'CC' },
  'CE':  { code: 1,  name: 'Cedula de Extranjeria', shortName: 'CE' },
  'TI':  { code: 2,  name: 'Tarjeta de Identidad', shortName: 'TI' },
  'PA':  { code: 6,  name: 'Pasaporte', shortName: 'PA' },
  'RC':  { code: 5,  name: 'Registro Civil', shortName: 'RC' },
  'NIT': { code: 4,  name: 'NIT', shortName: 'NT' },
  'NU':  { code: 8,  name: 'Numero Unico de Identificacion', shortName: 'NU' },
  'AS':  { code: 9,  name: 'Adulto Sin Identificacion', shortName: 'AS' },
  'MS':  { code: 7,  name: 'Menor Sin Identificacion', shortName: 'MS' },
  'CD':  { code: 10, name: 'Carne Diplomatico', shortName: 'CD' },
  'SC':  { code: 12, name: 'Salvoconducto', shortName: 'SC' },
  'PE':  { code: 13, name: 'Permiso Especial', shortName: 'PE' },
  'PT':  { code: 15, name: 'Permiso por Proteccion Temporal', shortName: 'PT' },
};

const PLACE_TYPE_NAMES = {
  6: 'IPS Primaria',
  8: 'Farmacias',
  9: 'Oficina de Atencion al Afiliado',
  107: 'Puntos Vive Digital',
  115: 'Puntos de Atencion',
  124: 'Puntos de Atencion Nueva EPS',
  1: 'IPS Especializada',
};

function http(method, path, body, params, token) {
  return new Promise((resolve) => {
    const bodyStr = body ? JSON.stringify(body) : null;
    const qsStr = params ? '?' + qs.stringify(params) : '';
    const headers = {
      'X-neps': X_NEPS_KEY,
      'User-Agent': 'Mozilla/5.0',
      'Accept': 'application/json',
    };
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
    const body = qs.stringify({
      grant_type: 'password',
      client_id: 'neps-app',
      client_secret: CLIENT_SECRET,
      username: `${docCode}-${username}`,
      password
    });
    const req = https.request({
      hostname: KEYCLOAK_HOST, path: KEYCLOAK_PATH, method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }
    }, (res) => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => resolve({ s: res.statusCode, d: JSON.parse(d) }));
    });
    req.on('error', e => resolve({ error: e.message }));
    req.write(body);
    req.end();
  });
}

function keycloakRefresh(refreshToken) {
  return new Promise((resolve, reject) => {
    const body = qs.stringify({
      grant_type: 'refresh_token',
      client_id: 'neps-app',
      client_secret: CLIENT_SECRET,
      refresh_token: refreshToken
    });
    const req = https.request({
      hostname: KEYCLOAK_HOST, path: KEYCLOAK_PATH, method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }
    }, (res) => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => {
        const j = JSON.parse(d);
        if (res.statusCode === 200) resolve(j);
        else reject(j);
      });
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

function printLugar(p) {
  const name = (p.name || '').trim();
  const addr = (p.address || '').trim();
  const phone = (p.phone || '').trim();
  const city = p.city?.name || '';
  const loc = p.location ? `${p.location.latitude},${p.location.longitude}` : '';
  console.log(`  ${name}`);
  if (addr) console.log(`    Direccion: ${addr}`);
  if (phone) console.log(`    Telefono:  ${phone}`);
  if (city) console.log(`    Ciudad:    ${city}`);
  if (loc) console.log(`    Maps: https://www.google.com/maps?q=${loc}`);
  console.log('');
}

async function cmdAfiliado(numero, docInfo) {
  console.log('');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('              NUEVA EPS - CONSULTA DE AFILIACION');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('');
  console.log(`  Documento: ${docInfo.name}`);
  console.log(`  Numero:    ${numero}`);
  console.log('');

  // 1. Get Keycloak token (cached)
  const token = await getToken(docInfo.code, numero);

  // 2. Try login-v2 for personal data
  const login = await http('POST', '/account/login-v2', {
    password: encryptData(''),
    username: encryptData(numero),
    device: { deviceId: '0', so: 'web', idPush: 'UNDEFINED', simNumber: '401' },
    docType: { code: docInfo.code, shortName: docInfo.shortName, name: docInfo.name },
    userType: { id: 1 },
    appVersion: '401'
  });

  const hasFullData = login.s === 200 && login.d && login.d.name;

  if (hasFullData) {
    const d = login.d;
    console.log(`  [+] ${d.name}`);
    console.log(`  ${d.docType.shortName} ${d.username}`);
    console.log('');
    console.log(`  Estado:        ${d.state || 'N/A'}`);
    console.log(`  Regimen:       ${d.government || 'N/A'}`);
    console.log(`  Categoria:     ${d.category || 'N/A'}`);
    console.log(`  Email:         ${d.email || 'N/A'}`);
    console.log(`  Telefono:      ${d.telefonoResidencia || 'N/A'}`);
    if (d.isPAC) console.log(`  PAC:           SI`);
    if (d.isSubsidiary) console.log(`  Subsidiado:    SI`);
    if (d.isContributor) console.log(`  Contributivo:  SI`);
  } else {
    const val = await http('POST', '/account/validacion-afiliado', {
      docType: { code: docInfo.code, shortName: docInfo.shortName },
      username: numero
    });
    const isAff = val.s === 200 && val.d && val.d.exitoso && val.d.afiliado === true;
    if (isAff) {
      console.log('  [+] AFILIADO A NUEVA EPS');
    } else {
      console.log('  [-] NO AFILIADO');
      if (val.d && val.d.mensajeValidacion && val.d.mensajeValidacion !== 'Exito')
        console.log('  ' + val.d.mensajeValidacion);
      if (val.d && val.d.afiliadoRegistro)
        console.log('  (Registrado pero no afiliado activo)');
      console.log(''); return;
    }

    const cont = await http('GET', '/account/DatosContAfil', null, { username: numero, docType: docInfo.shortName, device: 'APP' });
    if (cont.s === 200 && cont.d) {
      console.log(''); console.log('  ─── DATOS DE CONTACTO ───');
      const c = cont.d;
      if (c.correo_electronico) console.log(`  Email:       ${c.correo_electronico}`);
      if (c.telefono_movil) console.log(`  Celular:     ${c.telefono_movil}`);
      if (c.telefono_residencia) console.log(`  Telefono:    ${c.telefono_residencia}`);
    }
  }

  // 3. Assigned IPS
  const ips = await http('GET', '/account/consultar-ips', null, { username: numero, docType: docInfo.shortName });
  if (ips.s === 200 && ips.d && ips.d.name) {
    console.log('');
    console.log('  ─── IPS ASIGNADA ───');
    console.log(`  ${ips.d.name}`);
    if (ips.d.address) console.log(`  ${ips.d.address}`);
    if (ips.d.phone) console.log(`  Tel: ${ips.d.phone}`);
    if (ips.d.city?.name) console.log(`  ${ips.d.city.name}, ${ips.d.region?.name || ''}`);
    if (ips.d.openingHours) console.log(`  Horario: ${ips.d.openingHours}`);
  }

  // 4. Family group (authed)
  if (token) {
    const fam = await http('GET', `/account/beneficiariesSubsidiary/${numero}/${docInfo.code}`, null, null, token);
    if (fam.s === 200 && Array.isArray(fam.d) && fam.d.length > 0) {
      console.log('');
      console.log(`  ─── GRUPO FAMILIAR (${fam.d.length}) ───`);
      for (const m of fam.d) {
        console.log(`  ${m.name}`);
        console.log(`    Doc: ${m.docType?.shortName || ''} ${m.username}`);
        console.log(`    Estado: ${m.state || 'N/A'} | Regimen: ${m.government || 'N/A'} | Cat: ${m.category || 'N/A'}`);
        if (m.email) console.log(`    Email: ${m.email}`);
        if (m.gender) console.log(`    Sexo: ${m.gender === 'M' ? 'Masculino' : m.gender === 'F' ? 'Femenino' : m.gender}`);
        if (m.primaryIpsPlace?.name) console.log(`    IPS: ${m.primaryIpsPlace.name}`);
        console.log('');
      }
    }
  }

  // 5. Last login info (authed)
  if (token) {
    const state = await http('GET', `/account/initialStateUser/${numero}/${docInfo.code}/web`, null, null, token);
    if (state.s === 200 && state.d) {
      console.log('  ─── SESION ───');
      if (state.d.lastLogin?.date) console.log(`  Ultimo ingreso: ${state.d.lastLogin.date}`);
      console.log(`  ${state.d.changePassword ? 'Requiere cambio de clave' : 'Clave OK'}`);
      console.log('');
    }
  }

  // 6. Available service network
  const cat = await http('GET', '/carenetwork/placeCategory', null, { docType: docInfo.code, user: numero });
  if (cat.s === 200 && Array.isArray(cat.d)) {
    console.log('  ─── RED DE SERVICIOS ───');
    for (const c of cat.d) {
      const tipos = await http('GET', `/carenetwork/placeType/1/${numero}/${docInfo.code}/${c.id}`);
      if (tipos.s === 200 && Array.isArray(tipos.d))
        console.log(`  ${c.name}: ${tipos.d.map(t => t.name).join(', ')}`);
    }
  }
  console.log('');

  // 7. Certificación (authed) - try different params
  if (token) {
    const cert = await http('GET', '/certification/certified', null, { docType: docInfo.code, userNumber: numero }, token);
    if (cert.s === 200 && cert.d && !cert.d.parameterViolations) {
      console.log('  ─── CERTIFICACION ───');
      console.log(JSON.stringify(cert.d, null, 2).substring(0, 500));
      console.log('');
    }
  }
}

async function cmdRegiones() {
  console.log(''); console.log('══════════════════════════════════════');
  console.log('    DEPARTAMENTOS DISPONIBLES');
  console.log('══════════════════════════════════════'); console.log('');
  const r = await http('GET', '/carenetwork/region');
  if (r.s === 200 && Array.isArray(r.d)) {
    for (const reg of r.d.filter(x => x.name !== '-' && x.name !== '---'))
      console.log(`  ${String(reg.id).padStart(3)}  ${reg.name}`);
  }
  console.log(''); console.log('  Para ver municipios: node check.js municipios <COD>'); console.log('');
}

async function cmdMunicipios(regionId) {
  console.log(''); console.log('══════════════════════════════════════');
  const r = await http('GET', '/carenetwork/region');
  const region = (r.s === 200 && Array.isArray(r.d)) ? r.d.find(x => x.id == regionId) : null;
  console.log(`    MUNICIPIOS - ${region ? region.name : regionId}`);
  console.log('══════════════════════════════════════'); console.log('');
  const c = await http('GET', `/carenetwork/city/${regionId}`);
  if (c.s === 200 && Array.isArray(c.d)) {
    for (const city of c.d) console.log(`  ${city.id}  ${city.name}`);
    console.log(''); console.log(`  Total: ${c.d.length} municipios`);
  }
  console.log('');
}

async function cmdPlaces(cityCode, catId, typeId, title) {
  console.log(''); console.log('══════════════════════════════════════════════════');
  console.log(`    ${title}`); console.log('══════════════════════════════════════════════════');
  console.log('');
  const p = await http('GET', '/carenetwork/place', null, { city: cityCode, idPlaceCategory: catId, idPlaceType: typeId, docType: 3, user: 'Anonimo' });
  if (p.s === 200 && Array.isArray(p.d) && p.d.length > 0) {
    const items = typeId === 6 ? p.d.slice(0, 30) : p.d;
    for (const x of items) printLugar(x);
    if (typeId === 6 && p.d.length > 30) console.log(`  ... y ${p.d.length - 30} mas`);
    console.log(`  Total: ${p.d.length}`);
  } else {
    console.log('  No se encontraron resultados.');
  }
  console.log('');
}

async function cmdTipos() {
  console.log(''); console.log('══════════════════════════════════════════════════');
  console.log('    TIPOS DE IPS DISPONIBLES');
  console.log('══════════════════════════════════════════════════'); console.log('');
  const cat = await http('GET', '/carenetwork/placeCategory');
  if (cat.s === 200 && Array.isArray(cat.d)) {
    for (const c of cat.d) {
      console.log(`  Categoria: ${c.name}`);
      const tipos = await http('GET', `/carenetwork/placeType/1/ANONIMO/3/${c.id}`);
      if (tipos.s === 200 && Array.isArray(tipos.d)) {
        for (const t of tipos.d) {
          const cod = PLACE_TYPE_NAMES[t.id] ? '' : ' (cod:' + t.id + ')';
          console.log(`    ${t.id}. ${t.name}${cod}`);
        }
      }
      console.log('');
    }
    console.log('  Para buscar un tipo: node check.js buscar <COD_CIUDAD> <ID_TIPO>');
  }
  console.log('');
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
    console.log(`
  Uso: node check.js <COMANDO> [args...]

  COMANDOS:
    afiliado <TIPO> <NUM>     Consulta completa: datos, IPS, grupo familiar
    oficinas <COD>            Oficinas de atencion al afiliado
    farmacias <COD>           Farmacias
    ips <COD>                 IPS Primaria
    tipos                     Listar tipos de IPS disponibles
    regiones                  Departamentos
    municipios <COD>          Municipios de un dpto
    buscar <CIUDAD> <TIPO>    Buscar tipo de IPS especifico

  TIPOS DOCUMENTO: CC, CE, TI, PA, RC, NIT, NU, AS, MS, CD, SC, PE, PT
  COD: Codigo DANE (ej: 11001 = Bogota)

  Ejemplos:
    node check.js afiliado CC 1102715156
    node check.js regiones
    node check.js municipios 11
    node check.js oficinas 11001
    node check.js farmacias 11001
    node check.js buscar 11001 6
`);
    process.exit(0);
  }

  const cmd = args[0].toLowerCase();
  if (cmd === 'regiones') { await cmdRegiones(); return; }
  if (cmd === 'municipios') { if (!args[1]) { console.error('Usa: node check.js municipios <COD>'); process.exit(1); } await cmdMunicipios(args[1]); return; }
  if (cmd === 'tipos') { await cmdTipos(); return; }

  const placeCommands = { oficinas: [3, 9, 'OFICINAS DE ATENCION'], farmacias: [3, 8, 'FARMACIAS'], ips: [3, 6, 'IPS PRIMARIA'] };
  const pc = placeCommands[cmd];
  if (pc) {
    if (!args[1]) { console.error(`Usa: node check.js ${cmd} <COD_CIUDAD>`); process.exit(1); }
    await cmdPlaces(args[1], ...pc); return;
  }

  if (cmd === 'buscar') {
    if (!args[1] || !args[2]) { console.error('Usa: node check.js buscar <COD_CIUDAD> <ID_TIPO>'); process.exit(1); }
    const typeName = PLACE_TYPE_NAMES[args[2]] || `Tipo ${args[2]}`;
    await cmdPlaces(args[1], 3, args[2], typeName); return;
  }

  if (cmd === 'afiliado') {
    if (args.length < 3) { console.error('Usa: node check.js afiliado CC 123456789'); process.exit(1); }
    const tipo = args[1].toUpperCase(); const numero = args[2].trim();
    if (!DOC_TYPES[tipo]) { console.error('Error: Tipo invalido.'); process.exit(1); }
    if (!/^\d+$/.test(numero)) { console.error('Error: Solo digitos.'); process.exit(1); }
    await cmdAfiliado(numero, DOC_TYPES[tipo]); return;
  }

  console.error('Comando no reconocido. Usa --help');
  process.exit(1);
}

main();
