# Bullseye on the prototype-pollution advisories

Records behind the Bullseye comparison in the paper. We ran Bullseye on 2 October 2026, on the
vulnerable and on the fixed version of each package, in containers without network access.

| File | Content |
|---|---|
| `bullseye_differential_setA.json` | verdict per advisory on the 52 prototype-pollution advisories of the development set |
| `bullseye_differential_setB.json` | the same on all 73 prototype-pollution advisories, development and held-out |
| `replay_summary.json` | replay of the PoVs of the 36 advisories through our oracle, on both versions |
| `replay_results/` | the inputs and outcomes of each replay |
| `cases_pp.tsv` | the package versions used |

The paper counts an advisory as confirmed when Bullseye reports a PoV on the vulnerable version
that no longer appears on the fixed one: `m_signature == "success"`, 36 of 52. `m_native` ignores
the fixed version (39 of 52), and `m_package` asks that nothing at all is reported on the fixed
version (26 of 52).

For four of the 52 advisories the benchmark records no usable fixed version, so 36 is a lower
bound.

Bullseye itself is not shipped here. It is available from its authors at
https://github.com/Madiba-Research/bullseye_implementation. The paths in `replay_results/` were
shortened to be relative; nothing else was changed.
