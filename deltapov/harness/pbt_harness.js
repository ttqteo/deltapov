// pbt_harness.js — FIXED, audited harness. Reads an injected SPEC,
// runs fast-check to find + shrink a minimal behavior witness, prints a
// single JSON result line. CommonJS so it runs as `node` with fast-check
// resolved from this directory's node_modules.
//
// `__SPEC_JSON__` is replaced by PBTGenerator.render_harness (Python).
const fc = require('fast-check');

const SPEC = __SPEC_JSON__;

const SENTINEL = '__deltapov_canary__';

// ---- stand-in target (mechanism validation, no real package installed) ----
function preFixMerge(target, source) {
  for (const key of Object.keys(source)) {
    const val = source[key];
    if (val && typeof val === 'object') {
      if (!target[key]) target[key] = {};
      preFixMerge(target[key], val);
    } else {
      target[key] = val;
    }
  }
  return target;
}

// Resolve a (possibly dotted) export name against the module. A flat name
// ('set') reads mod.set; a dotted name ('withInheritedProps.set') walks the
// nested export (object-path exposes its prototype-polluting setter only there).
function resolveApi(mod, api) {
  if (!api) return mod;
  return api.split('.').reduce((o, k) => (o == null ? o : o[k]), mod);
}

function loadTarget(spec) {
  const pkg = spec.target && spec.target.package;
  if (!pkg || pkg === '__standin__') return preFixMerge;
  const mod = require(pkg);
  return resolveApi(mod, spec.target.api);
}

// ---- properties keyed by property_id (hand-written, audited) ----
// Structural-injection payload: which nesting reaches Object.prototype depends
// on the gadget key. `__proto__` pollutes one level down ({k:{SENTINEL}}); the
// `constructor` gadget only reaches Object.prototype via its `.prototype`
// ({k:{prototype:{SENTINEL}}}). Verified empirically on lodash@4.17.4
// defaultsDeep (d2 constructor => clean, d3 constructor.prototype => polluted).
function pollutionSource(k, v) {
  const leaf = { [SENTINEL]: v || 'witness' };
  if (k === 'constructor') return { [k]: { prototype: leaf } };
  return { [k]: leaf };
}

// Dotted-path string for path-based sinks (dot-prop `set`, flat `unflatten`):
// '__proto__.SENTINEL' or 'constructor.prototype.SENTINEL'.
function pollutionPath(k) {
  return (k === 'constructor' ? k + '.prototype' : k) + '.' + SENTINEL;
}

// Path SEGMENTS for a gadget key, and the encodings a setter may require. Some
// setters split a dotted STRING on '.' (and may guard the split token), while
// others take the path as an ARRAY of segments, or an array whose segments are
// themselves single-element arrays (object-path `withInheritedProps.set`,
// jsonpointer). SPEC.path_style selects the form; default (undefined) = 'string'
// = pollutionPath, so every pre-existing layer is byte-identical (this is a
// no-op unless the localization oracle sets a non-string style).
function pathSegments(k) {
  return (k === 'constructor' ? [k, 'prototype'] : [k]).concat([SENTINEL]);
}
function pollutionPathEncoded(k, style) {
  const segs = pathSegments(k);
  if (style === 'array') return segs;
  if (style === 'array_of_arrays') {
    return segs.slice(0, -1).map((s) => [s]).concat([segs[segs.length - 1]]);
  }
  return segs.join('.'); // 'string' (default) === pollutionPath(k)
}

const PROPERTIES = {
  // merge-shape sinks: target(receiver, source)  (lodash, hoek, assign-deep, ...)
  proto_pollution_invariant: (target, k, v) => {
    try {
      target({}, pollutionSource(k, v));
      return ({})[SENTINEL] === undefined; // false => witness found
    } finally {
      delete Object.prototype[SENTINEL];
    }
  },
  // deep-merge sinks gated by a leading deep flag: target(true, recv, source)  (extend)
  proto_pollution_merge_deep: (target, k, v) => {
    try {
      target(true, {}, pollutionSource(k, v));
      return ({})[SENTINEL] === undefined;
    } finally {
      delete Object.prototype[SENTINEL];
    }
  },
  // dot-path setter sinks: target(obj, 'a.b.c', value)  (dot-prop set)
  // arg-order is data: packages disagree on whether the object, the dotted path,
  // or the value comes first. SPEC.dotpath_arg_order (e.g. ['path','val','obj']
  // for dot-object) overrides the obj-first default; a wrong order simply fails
  // to pollute -> no witness (safe).
  proto_pollution_dotpath: (target, k, v) => {
    const order = SPEC.dotpath_arg_order || ['obj', 'path', 'val'];
    const slot = { obj: {}, path: pollutionPathEncoded(k, SPEC.path_style), val: v || 'witness' };
    try {
      target(...order.map((s) => slot[s]));
      return ({})[SENTINEL] === undefined;
    } finally {
      delete Object.prototype[SENTINEL];
    }
  },
  // unflatten sinks: target({ 'a.b.c': value })  (flat / safe-flat unflatten)
  proto_pollution_unflatten: (target, k, v) => {
    try {
      target({ [pollutionPath(k)]: v || 'witness' });
      return ({})[SENTINEL] === undefined;
    } finally {
      delete Object.prototype[SENTINEL];
    }
  },
};

function buildKeyGen(spec) {
  return fc.oneof(
    { weight: spec.bias.delta_keys, arbitrary: fc.constantFrom(...spec.key_domain) },
    { weight: spec.bias.random, arbitrary: fc.string() },
  );
}

function buildValueGen(spec) {
  return spec.value_domain === 'string' ? fc.string() : fc.anything();
}

// ---- Rule 2 path-traversal (CWE-22): stand-in fs + escape property ----
// Stand-in serve = single-pass replace("..","") sanitizer reading under a safe
// dir, with a secret planted ONE level up. Validates that the catalog's bypass
// segments (spec.segment_domain) escape a single-pass strip — no real server.
const PT_CANARY = 'root:__deltapov_pt_leak__';
const PT_SECRET = 'secret.txt';

function makeStandInServe(safe) {
  const fs = require('fs'), path = require('path');
  return function preFixServe(userPath) {
    const clean = String(userPath).replace('..', ''); // single-pass strip
    return fs.readFileSync(path.join(safe, clean), 'utf8');
  };
}

function loadPathTarget(spec, safe) {
  const pkg = spec.target && spec.target.package;
  if (!pkg || pkg === '__standin__') return makeStandInServe(safe);
  const mod = require(pkg);
  const fn = spec.target.api ? mod[spec.target.api] : mod;
  const shape = spec.target.call_shape || 'serve';
  if (shape === 'configure_filepath') {
    // serve-here: ConfigureFilePath(Options, FilePath) -> resolved path string;
    // read it (escape if it leaves the safe dir). null = patched-version reject.
    const fs = require('fs');
    const opts = { RootFolder: safe, IndexFile: 'index.html' };
    return function (userPath) {
      const resolved = fn(opts, userPath);
      if (!resolved) return '';
      return fs.readFileSync(resolved, 'utf8');
    };
  }
  return fn; // 'serve' shape: serve(path) -> content
}

function buildPathGen(spec, targetFile) {
  const segGen = fc.oneof(
    { weight: spec.bias.bypass, arbitrary: fc.constantFrom(...spec.segment_domain) },
    { weight: spec.bias.random, arbitrary: fc.constantFrom('a/', 'sub/', './', '') },
  );
  const prefix = spec.path_prefix || '';
  return fc
    .array(segGen, { minLength: 1, maxLength: spec.max_depth || 8 })
    .map((segs) => prefix + segs.join('') + targetFile);
}

// ---- arm B (constraint-source comparison): LLM-authored generator ----------
// The model receives ONLY the pre-fix source of the relevant function + the CWE
// class (never the patch diff), hypothesises the trigger condition, and writes
// its own fast-check generator. Its code is injected as SPEC.hyp_generator and
// must define two functions:
//   makeArbitrary(fc, SENTINEL) -> a fast-check Arbitrary of candidate inputs
//   invoke(target, value)       -> call the package export with one candidate
// The ORACLE stays fixed and identical to proto_pollution_invariant: after each
// invoke, a FRESH object literal must not carry SENTINEL (else Object.prototype
// was polluted). Only the input space + call-shape are the model's; the leak
// predicate and cleanup are the harness's, so across arms only the constraint
// source changes.
const HYP_SENTINEL = '__deltapov_canary__';

function loadHypGenerator(code) {
  // Evaluate the model's snippet in a function scope with fc/SENTINEL/require
  // available, then hand back whichever of the two hooks it defined.
  const factory = new Function(
    'fc', 'SENTINEL', 'require',
    code + '\n; return {' +
    ' makeArbitrary: (typeof makeArbitrary !== "undefined") ? makeArbitrary : null,' +
    ' invoke: (typeof invoke !== "undefined") ? invoke : null };');
  const g = factory(fc, HYP_SENTINEL, require);
  if (typeof g.makeArbitrary !== 'function' || typeof g.invoke !== 'function') {
    throw new Error('generator must define makeArbitrary(fc,SENTINEL) and invoke(target,value)');
  }
  return g;
}

function mainHyp() {
  const pkg = SPEC.target && SPEC.target.package;
  const api = SPEC.target && SPEC.target.api;
  let target;
  try {
    target = resolveApi(require(pkg), api);
  } catch (e) {
    return { found: false, generator_ok: false, invoke_ran: false,
             fail: 'require_failed', error: String(e && e.message), seed: SPEC.seed };
  }
  let gen;
  try {
    gen = loadHypGenerator(SPEC.hyp_generator || '');
  } catch (e) {
    return { found: false, generator_ok: false, invoke_ran: false,
             fail: 'generator_load_error', error: String(e && e.message), seed: SPEC.seed };
  }
  let arb;
  try {
    arb = gen.makeArbitrary(fc, HYP_SENTINEL);
  } catch (e) {
    return { found: false, generator_ok: false, invoke_ran: false,
             fail: 'make_arbitrary_error', error: String(e && e.message), seed: SPEC.seed };
  }
  let invokeRan = false;
  const property = fc.property(arb, (value) => {
    try {
      gen.invoke(target, value);
      invokeRan = true;
      return ({})[HYP_SENTINEL] === undefined; // false => witness (fixed oracle)
    } catch (e) {
      return true; // invoke threw => not proven => not a witness (safe)
    } finally {
      delete Object.prototype[HYP_SENTINEL];
    }
  });
  let out;
  try {
    out = fc.check(property, { numRuns: 1000, seed: SPEC.seed });
  } catch (e) {
    return { found: false, generator_ok: false, invoke_ran: invokeRan,
             fail: 'check_error', error: String(e && e.message), seed: SPEC.seed };
  }
  // generator_ok = the model's code loaded, produced an arbitrary, and its invoke
  // exercised the package at least once without the harness crashing. Whether a
  // witness was found is a separate axis. invoke_ran=false (every invoke threw)
  // is reported so the caller can retry for runnable code.
  const base = { generator_ok: invokeRan, invoke_ran: invokeRan, seed: SPEC.seed };
  return out.failed
    ? { ...base, found: true, witness: { value: out.counterexample[0] },
        numShrinks: out.numShrinks, numRuns: out.numRuns }
    : { ...base, found: false, fail: invokeRan ? 'no_witness_in_domain' : 'invoke_never_ran',
        numRuns: out.numRuns };
}

function mainProto() {
  const target = loadTarget(SPEC);
  const prop = PROPERTIES[SPEC.property_id];
  if (!prop) throw new Error('unknown property_id: ' + SPEC.property_id);
  const property = fc.property(buildKeyGen(SPEC), buildValueGen(SPEC), (k, v) =>
    prop(target, k, v),
  );
  const out = fc.check(property, { numRuns: 1000, seed: SPEC.seed });
  return out.failed
    ? { found: true, witness: { key: out.counterexample[0], value: out.counterexample[1] },
        seed: SPEC.seed, numShrinks: out.numShrinks, numRuns: out.numRuns }
    : { found: false, seed: SPEC.seed, numRuns: out.numRuns };
}

function mainPath() {
  const fs = require('fs'), os = require('os'), path = require('path');
  const isStandin = !(SPEC.target && SPEC.target.package)
    || SPEC.target.package === '__standin__';
  // common: a safe dir served to the user
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dt_pt_'));
  const safe = path.join(root, 'public');
  fs.mkdirSync(safe);
  fs.writeFileSync(path.join(safe, 'index.html'), 'hello');
  let targetFile, marker;
  if (isStandin) {
    fs.writeFileSync(path.join(root, PT_SECRET), PT_CANARY); // secret one level up
    targetFile = PT_SECRET;
    marker = PT_CANARY;
  } else {
    // real package: leak the canonical /etc/passwd ('..' saturates at '/', so
    // over-climbing is safe) and grep its stable 'root:' marker.
    targetFile = SPEC.target_file || 'etc/passwd';
    marker = SPEC.marker || 'root:';
  }
  const serve = loadPathTarget(SPEC, safe);
  const out = fc.check(
    fc.property(buildPathGen(SPEC, targetFile), (p) => {
      try {
        return String(serve(p)).indexOf(marker) === -1; // marker leaked => witness
      } catch (e) {
        return true; // ENOENT / not reached => no proven escape => not a witness
      }
    }),
    { numRuns: 1000, seed: SPEC.seed },
  );
  return out.failed
    ? { found: true, witness: { path: out.counterexample[0] },
        seed: SPEC.seed, numShrinks: out.numShrinks, numRuns: out.numRuns }
    : { found: false, seed: SPEC.seed, numRuns: out.numRuns };
}

// ---- Rule 2 path-traversal, SERVER call-shape (CWE-22) ----------------------
// Most CVE packages (hostr, glance, m-server, serve-here, crud-file-server, ...)
// expose NO direct file-read export: the vulnerable join lives inside an HTTP
// request handler. So we cannot call a `serve(path)` function — we must start
// the server and drive it over real HTTP. This is the generic server-harness:
//   1. start the package's server (real) OR a built-in vulnerable static server
//      (stand-in, for mechanism validation without a package install),
//   2. fast-check generates traversal paths (same buildPathGen as loadPathTarget),
//   3. each candidate is sent as a RAW HTTP request path (Node does not collapse
//      `..` in an explicit request path), the response body is the "leak",
//   4. property: the body must NOT contain the target marker. A counterexample =
//      a path that escaped the served root and leaked the secret/passwd file.
// fast-check runs an ASYNC property here because each check is an HTTP round-trip.

function startStandinServer(safe) {
  // Pre-fix vulnerable static server: joins the raw URL path onto the served
  // root with NO traversal guard (exactly what the CWE-22 patch later adds).
  // `path.join` collapses `..`, so an escaping request leaves `safe`.
  const http = require('http'), fs = require('fs'), path = require('path');
  const srv = http.createServer((req, res) => {
    let urlPath;
    try { urlPath = decodeURIComponent(req.url.split('?')[0]); }
    catch (e) { urlPath = req.url.split('?')[0]; }
    const fp = path.join(safe, urlPath);
    fs.readFile(fp, (err, data) => {
      if (err) { res.statusCode = 404; res.end('not found'); }
      else { res.end(data); }
    });
  });
  return new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => resolve({ port: srv.address().port, server: srv }));
  });
}

// Runtime export descriptor: what `require(pkg)` actually returns (keys + type
// + function arity). General — fed to REFLECT so it can decide a start-shape
// (e.g. spot a (req,res) handler export) WITHOUT hardcoding any package name.
// Parameter NAMES of a function (from its source) — the high-signal input the
// LLM arm needs to map positional args (e.g. spot which params are req/res vs a
// served-root path). Function.length only gives arity; names carry the meaning.
function paramsOf(fn) {
  try {
    const s = Function.prototype.toString.call(fn).replace(/\/\*[^]*?\*\//g, '');
    const m = s.match(/^[^(]*\(([^)]*)\)/) || s.match(/^\s*(\w+)\s*=>/);
    if (!m) return null;
    const raw = m[1] !== undefined ? m[1] : m[0];
    return raw.split(',').map((x) => x.trim().split(/[=\s]/)[0].trim()).filter(Boolean);
  } catch (e) { return null; }
}

function describeExports(mod) {
  const d = { type: typeof mod };
  if (mod && typeof mod === 'object') {
    d.keys = Object.keys(mod).slice(0, 40).map((k) => {
      const v = mod[k];
      return { name: k, type: typeof v,
               arity: typeof v === 'function' ? v.length : null,
               params: typeof v === 'function' ? paramsOf(v) : null };
    });
  } else if (typeof mod === 'function') {
    d.arity = mod.length;
    d.params = paramsOf(mod);
  }
  return d;
}

function startRealServer(spec, safe) {
  // Real package: hook Server.prototype.listen BEFORE require() so we capture
  // the bound port whether the package auto-starts on require() or via a start
  // export. chdir into the controlled root so the served base is `safe` and a
  // `../`-chain saturates at filesystem root to reach /etc/passwd.
  const net = require('net'), http = require('http');
  let captured = null;
  const orig = net.Server.prototype.listen;
  net.Server.prototype.listen = function (...a) {
    const ret = orig.apply(this, a);
    const ap = (typeof a[0] === 'number') ? a[0] : (a[0] && a[0].port);
    if (ap) captured = ap;
    this.once('listening', () => {
      try { const ad = this.address(); if (ad && ad.port) captured = ad.port; } catch (e) {}
    });
    return ret;
  };
  try { process.chdir(safe); } catch (e) {}
  const start = spec.start || {};
  // serve-config: REFLECT can't know the served root (created here at runtime),
  // so it sends a SERVE_ROOT sentinel in options; substitute it with `safe` now.
  const SERVE_ROOT = '__DELTAPOV_SERVE_ROOT__';
  function resolveServeRoot(o) {
    if (!o || typeof o !== 'object') return (o === SERVE_ROOT ? safe : o);
    const out = Array.isArray(o) ? [] : {};
    for (const k of Object.keys(o)) out[k] = resolveServeRoot(o[k]);
    return out;
  }
  start.options = resolveServeRoot(start.options || {});
  const pkg = spec.target.package;
  let mod;
  try { mod = require(pkg); } catch (e) { /* some servers start on require side-effect then throw */ }

  // handler-shape (general): package exports a (req,res) request handler but
  // never binds a port itself. REFLECT proposes start={mode:'handler',handler}
  // and we wrap it in our own server. Falls back to auto-start logic if the
  // named handler isn't a function (or require already bound a port).
  function wrapHandler(h) {
    net.Server.prototype.listen = orig;  // restore; we bind explicitly
    const srv = http.createServer((req, res) => {
      try { h(req, res); } catch (e) { try { res.statusCode = 500; res.end('e'); } catch (_) {} }
    });
    return new Promise((resolve) =>
      srv.listen(0, '127.0.0.1', () => resolve({ port: srv.address().port, server: srv })));
  }

  if (start.mode === 'handler' && !captured) {
    const h = start.handler ? (mod && mod[start.handler])
                            : (typeof mod === 'function' ? mod : null);
    if (typeof h === 'function') return wrapHandler(h);
  }

  // apply shape (general): the export is a request handler whose (req,res) sit
  // among OTHER positional args (e.g. handleRequest(vpath, path, req, res, ...)).
  // REFLECT supplies an args template with placeholders we fill per request:
  //   "__REQ__" -> req, "__RES__" -> res, SERVE_ROOT -> safe; literals pass through.
  if (start.mode === 'apply' && !captured) {
    const fn = start.export ? (mod && mod[start.export])
                            : (typeof mod === 'function' ? mod : null);
    if (typeof fn === 'function' && Array.isArray(start.args)) {
      net.Server.prototype.listen = orig;
      const tmpl = start.args;
      const srv = http.createServer((req, res) => {
        const args = tmpl.map((a) => a === '__REQ__' ? req : a === '__RES__' ? res
                                   : a === SERVE_ROOT ? safe : a);
        try { fn.apply(null, args); } catch (e) { try { res.statusCode = 500; res.end('e'); } catch (_) {} }
      });
      return new Promise((resolve) =>
        srv.listen(0, '127.0.0.1', () => resolve({ port: srv.address().port, server: srv })));
    }
  }

  // factory shape (Express-style): call the export to PRODUCE a (req,res)
  // handler, then wrap it. Covers `require(pkg)(opts)` -> handler.
  if (start.mode === 'factory' && !captured) {
    const f = start.factoryExport ? (mod && mod[start.factoryExport])
                                   : (typeof mod === 'function' ? mod : null);
    if (typeof f === 'function') {
      let produced;
      try { produced = f(start.options || {}); } catch (e) {}
      if (typeof produced === 'function') return wrapHandler(produced);
      // else: f() may have auto-listened (hook caught it) -> fall through to poll
    }
  }

  if (start.api && mod && typeof mod[start.api] === 'function') {
    try { mod[start.api](start.options || {}); } catch (e) {}
  } else if (typeof mod === 'function') {
    try { mod(start.options || {}); } catch (e) {}
  }
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    (function poll() {
      if (captured) { net.Server.prototype.listen = orig; return resolve({ port: captured, server: null }); }
      if (Date.now() - t0 > 3000) {
        net.Server.prototype.listen = orig;
        const err = new Error('server_no_listen');
        err.exports = describeExports(mod);  // hand REFLECT the runtime shape
        return reject(err);
      }
      setTimeout(poll, 50);
    })();
  });
}

function httpGetRaw(port, rawPath) {
  const http = require('http');
  return new Promise((resolve) => {
    let body = '';
    const req = http.get({ host: '127.0.0.1', port, path: rawPath }, (res) => {
      res.on('data', (b) => { body += b; });
      res.on('end', () => resolve(body));
    });
    req.on('error', () => resolve(''));
    req.setTimeout(1500, () => { try { req.destroy(); } catch (e) {} resolve(body); });
  });
}

async function mainPathServer() {
  const fs = require('fs'), os = require('os'), path = require('path');
  const pkg = SPEC.target && SPEC.target.package;
  const isStandin = !pkg || pkg === '__standin_server__';
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dt_pts_'));
  const safe = path.join(root, 'public');
  fs.mkdirSync(safe);
  fs.writeFileSync(path.join(safe, 'index.html'), 'hello');
  let targetFile, marker;
  if (isStandin) {
    // Plant a secret ONE level above the served root; '../<secret>' leaks it.
    fs.writeFileSync(path.join(root, PT_SECRET), PT_CANARY);
    targetFile = PT_SECRET;
    marker = PT_CANARY;
  } else {
    targetFile = SPEC.target_file || 'etc/passwd';  // '..' saturates at '/'
    marker = SPEC.marker || 'root:';
  }
  let handle;
  try {
    handle = isStandin ? await startStandinServer(safe) : await startRealServer(SPEC, safe);
  } catch (e) {
    return { found: false, seed: SPEC.seed, call_shape: 'http_server',
             error: 'server_start:' + (e && e.message),
             exports: (e && e.exports) || null };  // REFLECT reads this to adapt start-shape
  }
  const port = handle.port;
  const numRuns = SPEC.numRuns || 300;
  try {
    const out = await fc.check(
      fc.asyncProperty(buildPathGen(SPEC, targetFile), async (p) => {
        const rawPath = p.charAt(0) === '/' ? p : '/' + p;
        const body = await httpGetRaw(port, rawPath);
        return String(body).indexOf(marker) === -1; // marker leaked => witness
      }),
      { numRuns, seed: SPEC.seed },
    );
    return out.failed
      ? { found: true, witness: { path: out.counterexample[0] }, call_shape: 'http_server',
          seed: SPEC.seed, numShrinks: out.numShrinks, numRuns: out.numRuns }
      : { found: false, seed: SPEC.seed, call_shape: 'http_server', numRuns: out.numRuns };
  } finally {
    try { if (handle.server) handle.server.close(); } catch (e) {}
  }
}

// ---- arm B for path traversal (CWE-22): LLM-authored path generator -----------
// Same story as mainHyp but for the http_server oracle: the model gets the pre-fix
// source of the file-serving handler + the CWE-22 class and writes ONLY the path
// generator (makeArbitrary(fc) -> request-path strings). The server start and the
// leak oracle (send raw HTTP path, check for the marker) are FIXED and identical to
// mainPathServer, so across arms only the traversal alphabet (the constraint) varies.
async function mainHypPath() {
  const fs = require('fs'), os = require('os'), path = require('path');
  const pkg = SPEC.target && SPEC.target.package;
  const isStandin = !pkg || pkg === '__standin_server__';
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dt_hyp_pt_'));
  const safe = path.join(root, 'public');
  fs.mkdirSync(safe);
  fs.writeFileSync(path.join(safe, 'index.html'), 'hello');
  let targetFile, marker;
  if (isStandin) {
    fs.writeFileSync(path.join(root, PT_SECRET), PT_CANARY);
    targetFile = PT_SECRET; marker = PT_CANARY;
  } else {
    targetFile = SPEC.target_file || 'etc/passwd';
    marker = SPEC.marker || 'root:';
  }
  // load the model's path generator (makeArbitrary only; no invoke for HTTP shape)
  let makeArbitrary;
  try {
    const factory = new Function('fc', 'MARKER', 'TARGET_FILE',
      (SPEC.hyp_path_generator || '') +
      '\n; return (typeof makeArbitrary !== "undefined") ? makeArbitrary : null;');
    makeArbitrary = factory(fc, marker, targetFile);
    if (typeof makeArbitrary !== 'function') throw new Error('missing makeArbitrary(fc)');
  } catch (e) {
    return { found: false, generator_ok: false, call_shape: 'http_server',
             fail: 'generator_load_error', error: String(e && e.message), seed: SPEC.seed };
  }
  let arb;
  try { arb = makeArbitrary(fc, marker, targetFile); }
  catch (e) {
    return { found: false, generator_ok: false, call_shape: 'http_server',
             fail: 'make_arbitrary_error', error: String(e && e.message), seed: SPEC.seed };
  }
  let handle;
  try {
    handle = isStandin ? await startStandinServer(safe) : await startRealServer(SPEC, safe);
  } catch (e) {
    return { found: false, generator_ok: false, call_shape: 'http_server',
             fail: 'server_start', error: 'server_start:' + (e && e.message),
             exports: (e && e.exports) || null, seed: SPEC.seed };
  }
  const port = handle.port;
  const numRuns = SPEC.numRuns || 300;
  let sent = false;
  try {
    const out = await fc.check(
      fc.asyncProperty(arb, async (p) => {
        const s = String(p);
        const rawPath = s.charAt(0) === '/' ? s : '/' + s;
        const body = await httpGetRaw(port, rawPath);
        sent = true;
        return String(body).indexOf(marker) === -1; // marker leaked => witness
      }),
      { numRuns, seed: SPEC.seed });
    const base = { generator_ok: sent, invoke_ran: sent, call_shape: 'http_server', seed: SPEC.seed };
    return out.failed
      ? { ...base, found: true, witness: { path: out.counterexample[0] },
          numShrinks: out.numShrinks, numRuns: out.numRuns }
      : { ...base, found: false, fail: sent ? 'no_witness_in_domain' : 'no_request_sent',
          numRuns: out.numRuns };
  } catch (e) {
    return { found: false, generator_ok: false, call_shape: 'http_server',
             fail: 'check_error', error: String(e && e.message), seed: SPEC.seed };
  } finally {
    try { if (handle.server) handle.server.close(); } catch (e) {}
  }
}

// ---- Rule 3 command-injection (CWE-77/78): stand-in shell exec + canary ----
// Stand-in vulnerable sink = concatenate user input into a shell command (no
// sanitizer), like the pre-patch version. Validates sub-case (A): a metachar
// NOT in the patch blacklist injects a marker command (touch canary).
const CMD_CANARY = require('path').join(require('os').tmpdir(), 'dt_cmd_pwned');

function makeStandInExec() {
  // Platform-independent stand-in: simulates a vulnerable POSIX shell — any
  // `touch <file>` reachable after a shell separator / inside a substitution
  // "runs". No sanitizer = the pre-patch version. (Real shell behavior is
  // exercised by the Docker e2e; the HOST shell differs — cmd.exe vs sh — so a
  // real execSync here would mis-report on Windows.)
  const fs = require('fs');
  return function vulnExec(userInput) {
    const cmd = 'echo ' + userInput;
    const re = /(?:[;\n|&`]|\$\()\s*touch\s+([^\s;`)]+)/g;
    let m;
    while ((m = re.exec(cmd)) !== null) {
      try { fs.writeFileSync(m[1], ''); } catch (e) {}
    }
  };
}

function loadCmdTarget(spec) {
  const pkg = spec.target && spec.target.package;
  if (!pkg || pkg === '__standin__') return makeStandInExec();
  const mod = require(pkg);
  const api = spec.target && spec.target.api;
  if (api) return mod[api];
  if (typeof mod === 'function') return mod;
  // No explicit api and the module is not directly callable: resolve the SOLE
  // function export as the command sink (deterministic call-shape; ambiguous
  // 0/>1 left as the module so an unreachable case stays honestly unreachable).
  // Must match command_inject._cmd_target_js so base run / probe / replay agree.
  const fns = Object.keys(mod).filter((k) => typeof mod[k] === 'function');
  return fns.length === 1 ? mod[fns[0]] : mod;
}

function buildMetacharGen(spec) {
  return fc.oneof(
    { weight: spec.bias.metachar, arbitrary: fc.constantFrom(...spec.metachar_domain) },
    { weight: spec.bias.random, arbitrary: fc.constantFrom('a', 'b', '1', '-x') },
  );
}

// Separators chain a new command; substitution forms must be closed.
function cmdPayload(metachar, marker) {
  if (metachar === '`') return 'x`' + marker + '`';
  if (metachar === '$(') return 'x$(' + marker + ')';
  return 'x' + metachar + marker;
}

function cmdInjectionInvariant(vulnExec, metachar) {
  const fs = require('fs');
  try { fs.unlinkSync(CMD_CANARY); } catch (e) {}
  try { vulnExec(cmdPayload(metachar, 'touch ' + CMD_CANARY)); } catch (e) {}
  const ran = fs.existsSync(CMD_CANARY);
  try { fs.unlinkSync(CMD_CANARY); } catch (e) {}
  return !ran; // marker command ran => false => witness
}

function mainCmd() {
  const vulnExec = loadCmdTarget(SPEC);
  const out = fc.check(
    fc.property(buildMetacharGen(SPEC), (m) => cmdInjectionInvariant(vulnExec, m)),
    { numRuns: 1000, seed: SPEC.seed },
  );
  return out.failed
    ? { found: true, witness: { metachar: out.counterexample[0] },
        seed: SPEC.seed, numShrinks: out.numShrinks, numRuns: out.numRuns }
    : { found: false, seed: SPEC.seed, numRuns: out.numRuns };
}

async function main() {
  let result;
  const callShape = SPEC.call_shape || (SPEC.target && SPEC.target.call_shape);
  if (SPEC.hyp_path_generator) result = await mainHypPath();  // arm B path-traversal
  else if (SPEC.hyp_generator) result = mainHyp();   // arm B: LLM-authored generator
  else if (SPEC.cwe === 'CWE-22' && callShape === 'http_server') result = await mainPathServer();
  else if (SPEC.cwe === 'CWE-22') result = mainPath();
  else if (SPEC.cwe === 'CWE-78' || SPEC.cwe === 'CWE-77') result = mainCmd();
  else result = mainProto();
  // Flush then hard-exit: a listening server (real-package shape) keeps the
  // event loop alive even after close(); exiting guarantees the container/process
  // returns instead of hanging to the sandbox timeout.
  process.stdout.write('DELTAPOV_PBT ' + JSON.stringify(result) + '\n',
    () => process.exit(0));
}

main();
