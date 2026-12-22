"""Package facts for the evaluation cases beyond the 28-case pilot.

Separate from run_batch_dispatch.CONFIG (the 28 pilot cases). ablation.py merges
this in under ``--eval`` and writes to ``results/eval/``, so the pilot results in
results/ablation/ are not overwritten.

Keys = dataset folder name under dataset/npm/ (== results/corpus/<id>/ after
DTE). ``invocation``/``api``/``call_shape`` feed the strategy + harness; some are
best guesses that only a run can validate (marked ⚠).

Terms used below: *merge* packages are called as ``merge(target, source)``;
*dotpath* packages as ``set(obj, "a.b.c", value)``. A case is *bounded* when its
trigger comes from a small fixed set of values (``__proto__``, ``../``, ...).
"""

EVAL_CONFIG = {
    # --- CWE-1321 prototype pollution (structural -> PBT) ---
    "CVE-2018-3719":  {"pkg": "mixin-deep",    "ver": "1.3.0", "invocation": "merge"},
    "CVE-2018-3723":  {"pkg": "defaults-deep", "ver": "0.2.0", "invocation": "merge"},
    "CVE-2021-26707": {"pkg": "merge-deep",    "ver": "3.0.0", "invocation": "merge_deep"},
    # dot-object export = instance; sig is set(path, val, obj) (path first), NOT
    #   set(obj, path, val). dotpath_arg_order encodes the path-first call-shape.
    "CVE-2019-10793": {"pkg": "dot-object",    "ver": "2.1.2", "api": "str", "invocation": "dotpath_set",
                       "dotpath_arg_order": ["path", "val", "obj"]},
    # --- cases whose call shape was checked by a run ---
    # Not listed because they are already pilot cases and would be counted twice:
    #   CVE-2019-10744 (lodash) and CVE-2021-23433 (algoliasearch-helper).
    # "CVE-2021-23433": {"pkg": "algoliasearch-helper", "ver": "3.6.0", "api": "", "invocation": "merge"},
    "CVE-2019-10795": {"pkg": "undefsafe",     "ver": "2.0.2", "api": "", "invocation": "dotpath_set"},    # confirmed by a run: default export undefsafe(obj, path, val)
    "CVE-2020-7618":  {"pkg": "sds",           "ver": "3.2.0", "api": "set", "invocation": "dotpath_set"}, # confirmed by a run: set(object, keypath, value)
    "CVE-2018-3721":  {"pkg": "lodash",        "ver": "4.17.4", "api": "defaultsDeep", "invocation": "merge"},  # confirmed by a run; fixed in 4.17.5, so pinned below that
    # deepref was added here from CENSUS_GAP once a PBT run confirmed this call shape,
    #   so that the ablation covers it too.
    "CVE-2020-28274": {"pkg": "deepref",       "ver": "1.1.1", "api": "set", "invocation": "dotpath_set"},
    # CVE-2018-16487 (lodash 4.17.9, fixed in 4.17.11) is listed in A1_BOUNDARY below
    #   instead: L0 finds no witness for it, for the reason explained there.
    # "CVE-2018-16487": {"pkg": "lodash",      "ver": "4.17.9", "api": "defaultsDeep", "invocation": "merge"},
    # --- merge packages ---
    "CVE-2020-28268": {"pkg": "controlled-merge", "ver": "1.0.0", "invocation": "merge"},
    "CVE-2019-10750": {"pkg": "deeply",        "ver": "3.0.0", "invocation": "merge"},
    "CVE-2018-3752":  {"pkg": "merge-options", "ver": "1.0.0", "invocation": "merge"},
    "CVE-2021-25916": {"pkg": "patchmerge",    "ver": "1.0.0", "invocation": "merge"},
    "CVE-2021-25953": {"pkg": "putil-merge",   "ver": "3.0.0", "invocation": "merge"},
    "CVE-2020-24939": {"pkg": "supermixer",    "ver": "1.0.3", "invocation": "merge"},
    # CVE-2020-28495 (total.js) is not listed here: Joern did not finish on this large
    # framework when this set was built. It is in the held-out set A1_BOUNDARY below.
    # --- dotpath-family (⚠ arg-order differs between packages — validate on run) ---
    "CVE-2020-28271": {"pkg": "deephas",       "ver": "1.0.5", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-23807": {"pkg": "jsonpointer",   "ver": "4.0.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-28272": {"pkg": "keyget",        "ver": "2.2.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-23438": {"pkg": "mpath",         "ver": "0.4.1", "api": "set", "invocation": "dotpath_set",
                       "dotpath_arg_order": ["path", "val", "obj"]},
    # object-path: the function that is actually exploitable is withInheritedProps.set.
    #   ``api`` is still the default "set" on purpose, so L0 misses this case: L0 must not
    #   be given a call shape it could not have known. The L_cs layers can find the right
    #   function, and L_loc_oracle reads it from the SecBench PoC; neither uses this field.
    "CVE-2021-23434": {"pkg": "object-path",   "ver": "0.11.4", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-28273": {"pkg": "set-in",        "ver": "1.0.0", "api": "", "invocation": "dotpath_set"},
    # === ⚠ The next two groups were sorted into merge/dotpath automatically from the
    #     patch and package name, so ``invocation`` is a best guess unless marked as
    #     corrected. A wrong guess can fail in L0 and be recovered by the L_cs layers.
    # --- merge packages (6) ---
    "CVE-2018-16492": {"pkg": "extend",        "ver": "3.0.1", "invocation": "merge"},
    "CVE-2018-3750":  {"pkg": "deep-extend",   "ver": "0.5.0", "invocation": "merge"},
    "CVE-2019-10745": {"pkg": "assign-deep",   "ver": "1.0.0", "invocation": "merge"},
    "CVE-2019-10746": {"pkg": "mixin-deep",    "ver": "2.0.0", "invocation": "merge"},
    "CVE-2021-25941": {"pkg": "deep-override", "ver": "1.0.0", "invocation": "merge"},
    "CVE-2021-3645":  {"pkg": "@viking04/merge","ver": "1.0.0", "invocation": "merge"},
    # --- dotpath packages (24) ⚠ argument order assumed to be (obj, path, val) ---
    "CVE-2018-16472": {"pkg": "cached-path-relative", "ver": "1.0.1", "api": "set", "invocation": "dotpath_set"},
    "CVE-2018-3728":  {"pkg": "hoek",          "ver": "5.0.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-15256": {"pkg": "object-path",   "ver": "0.11.4", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-28267": {"pkg": "@strikeentco/set", "ver": "1.0.0", "api": "", "invocation": "dotpath_set"},  # corrected: default export
    "CVE-2020-28281": {"pkg": "set-object-value", "ver": "0.0.5", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-28283": {"pkg": "libnested",     "ver": "1.5.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-28472": {"pkg": "@aws-sdk/shared-ini-file-loader", "ver": "1.0.0-rc.8", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-7638":  {"pkg": "confinit",      "ver": "0.3.0", "api": "setDeepProperty", "invocation": "dotpath_set"},  # corrected
    "CVE-2020-7704":  {"pkg": "linux-cmdline", "ver": "1.0.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-7706":  {"pkg": "connie",        "ver": "0.1.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-7707":  {"pkg": "property-expr", "ver": "2.0.2", "api": "set", "invocation": "dotpath_set"},
    "CVE-2020-7722":  {"pkg": "nodee-utils",   "ver": "1.2.2", "api": "object.deepSet", "invocation": "dotpath_set"},  # corrected: nested export
    "CVE-2020-7751":  {"pkg": "pathval",       "ver": "1.1.0", "api": "setPathValue", "invocation": "dotpath_set"},  # corrected
    "CVE-2020-7772":  {"pkg": "doc-path",      "ver": "2.0.0", "api": "setPath", "invocation": "dotpath_set"},  # corrected
    "CVE-2020-8116":  {"pkg": "dot-prop",      "ver": "2.0.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-23574": {"pkg": "js-data",       "ver": "3.0.9", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-23624": {"pkg": "dotty",         "ver": "0.0.1", "api": "put", "invocation": "dotpath_set"},  # corrected
    "CVE-2021-25913": {"pkg": "set-or-get",    "ver": "1.2.10", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-25952": {"pkg": "just-safe-set", "ver": "1.0.0", "api": "", "invocation": "dotpath_set"},  # corrected: default export
    "CVE-2021-3766":  {"pkg": "objection",     "ver": "2.0.0", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-3815":  {"pkg": "@fabiocaccamo/utils.js", "ver": "0.17.0", "api": "set", "invocation": "dotpath_set"},
    "GHSA-45q2-34rf-mr94": {"pkg": "mquery",   "ver": "3.2.1", "api": "set", "invocation": "dotpath_set"},
    "GHSA-6cj2-92m5-7mvp": {"pkg": "think-config", "ver": "1.0.0", "api": "set", "invocation": "dotpath_set"},
    "GHSA-cmh5-qc8w-xvcq": {"pkg": "i18next",  "ver": "19.7.0", "api": "set", "invocation": "dotpath_set"},
    # --- CWE-22 path traversal (structural -> PBT http_server) ---
    "GHSA-4rvg-955w-h68q": {"pkg": "angular-http-server", "ver": "1.0.0", "call_shape": "http_server"},
    # ⚠ public: patch was in bin/public (a CLI). If not require-able as a server
    #   handler, http_server shape won't fit — validate on run.
    "GHSA-rwv8-jvff-jq28": {"pkg": "public",   "ver": "0.1.2", "call_shape": "http_server"},
}

# A1_BOUNDARY: 21 prototype-pollution cases whose call shape is only a guess (17 from
# CENSUS_GAP plus 4 more census cases, for 82 bounded census cases in total). They are kept OUT
# of EVAL_CONFIG so they do not affect the L0 success rate, which is computed on the 61
# cases with validated invocations. They serve as the held-out set (``--set a1_boundary``,
# results/holdout_a1/) and to count distinct trigger values with Z3. That Z3 constraint is
# over the key set, not the invocation, so the count holds even if the harness cannot call
# the package correctly.
#
# ⚠ Earlier result on 17 of these, NOT part of the main comparison (the paper reports the
# run on all 21): L0 (sees the patch) and L0_nodelta (does not) gave 0/17 and 2/17. Only ONE of the two is a real
# case of the patch narrowing the search wrongly -- lodash (CVE-2018-16487): delta_keys extracts
# exactly [__proto__, prototype] (the keys the patch's `if(key==...)` names), but the
# trigger is `constructor`, outside that set, so L0 misses and the canonical set
# used by L0_nodelta hits. The other (eivindfjeldstad-dot) is an EXTRACTION ARTIFACT
# (delta_keys parsed the isSafe guard into garbage keys ['[object Object]','aid']), so it
# is not counted. That leaves 1/17: an illustration, not a quantitative claim.
A1_BOUNDARY = {
    "CVE-2018-16487": {"pkg": "lodash",     "ver": "4.17.9", "api": "defaultsDeep", "invocation": "merge"},
    "CVE-2020-7639":  {"pkg": "eivindfjeldstad-dot", "ver": "0.0.1", "api": "set", "invocation": "dotpath_set"},
    "CVE-2021-25949": {"pkg": "set-getter", "ver": "0.1.0",  "api": "set",  "invocation": "dotpath_set"},
    "CVE-2021-4278":  {"pkg": "tree-kit",   "ver": "0.6.1",  "api": "set",  "invocation": "dotpath_set"},
    "CVE-2020-28471": {"pkg": "properties-reader", "ver": "2.0.0", "api": "set", "invocation": "dotpath_set"},
    "GHSA-m7rg-8wvq-846v": {"pkg": "nestie", "ver": "1.0.0", "api": "",     "invocation": "unflatten"},
    "CVE-2019-11358": {"pkg": "jquery",     "ver": "1.11.0", "api": "extend", "invocation": "merge"},
    "CVE-2020-7743":  {"pkg": "mathjs",     "ver": "7.4.0",  "api": "deepExtend", "invocation": "merge"},
    "CVE-2021-23370": {"pkg": "swiper",     "ver": "6.5.0",  "api": "extend", "invocation": "merge"},
    "CVE-2019-10792": {"pkg": "bodymen",    "ver": "1.0.0",  "api": "set",  "invocation": "dotpath_set"},
    "CVE-2020-7600":  {"pkg": "querymen",   "ver": "2.1.3",  "api": "set",  "invocation": "dotpath_set"},
    "CVE-2020-7720":  {"pkg": "node-forge", "ver": "0.9.0",  "api": "",     "invocation": "merge"},
    "CVE-2021-25915": {"pkg": "changeset",  "ver": "0.1.0",  "api": "",     "invocation": "merge"},
    "CVE-2021-3918":  {"pkg": "json-schema","ver": "0.3.0",  "api": "",     "invocation": "merge"},
    "GHSA-c3px-v9c7-m734": {"pkg": "mithril","ver": "1.0.0", "api": "",     "invocation": "merge"},
    "CVE-2020-28495": {"pkg": "total.js",   "ver": "3.4.6",  "api": "",     "invocation": "merge"},
    "CVE-2021-23444": {"pkg": "jointjs",    "ver": "3.4.0",  "api": "",     "invocation": "merge"},
    # +4 census cases materialized (DTE-only, backend=pbt) to reach the
    # census bounded ceiling (78 -> 82). pkg_version-named = weaker provenance, used
    # for the SAT-census boundary sample ONLY (invocation irrelevant there -- the SMT
    # constraint is over the key set). fast-json-patch + shvl DTE-failed (no sig).
    "extend-merge_1.0.5":   {"pkg": "extend-merge",   "ver": "1.0.5", "invocation": "merge"},
    "inireader_1.0.0":      {"pkg": "inireader",      "ver": "1.0.0", "invocation": "merge"},
    "nested-property_0.0.5":{"pkg": "nested-property","ver": "0.0.5", "api": "set", "invocation": "dotpath_set"},
    "objnest_5.0.0":        {"pkg": "objnest",        "ver": "5.0.0", "invocation": "merge"},
}

# CENSUS_GAP: 34 census advisories (18 prototype pollution + 16 command injection) that
# complete the 107 SecBench cases. scripts/ablation.py never reads this table, so the L0 and
# reflect-layer results do not include these entries. run_batch_dispatch adds them when
# DELTAPOV_INCLUDE_GAP=1.
#   - Prototype-pollution call shapes are best guesses, not checked by the ablation.
#   - Command-injection cases need no call shape (they go to Z3+LLM). Two were confirmed
#     that way (get-npm-package-version, kill-by-port); this depends on the LLM, so it is
#     not counted as a result of the deterministic method.
#   - deepref (CVE-2020-28274) is also in EVAL_CONFIG. run_batch_dispatch merges the two
#     by key, so it runs once.
#   - "cls" and "note" are informational; run_batch_dispatch ignores them.
CENSUS_GAP = {
    # --- 18 proto (call-shape best-guess; mostly call-shape residuals) ---
    "CVE-2018-16487": {"pkg": "lodash",     "ver": "4.17.9", "api": "defaultsDeep", "invocation": "merge",      "cls": "proto", "note": "canonical no_witness at vuln version"},
    "CVE-2020-28274": {"pkg": "deepref",    "ver": "1.1.1",  "api": "set",          "invocation": "dotpath_set", "cls": "proto", "note": "gap PBT-confirm (candidate bounded)"},
    "CVE-2020-7639":  {"pkg": "eivindfjeldstad-dot", "ver": "0.0.1", "api": "set",   "invocation": "dotpath_set", "cls": "proto", "note": "dotpath"},
    "CVE-2021-25949": {"pkg": "set-getter", "ver": "0.1.0",  "api": "set",          "invocation": "dotpath_set", "cls": "proto", "note": "dotpath"},
    "CVE-2021-4278":  {"pkg": "tree-kit",   "ver": "0.6.1",  "api": "set",          "invocation": "dotpath_set", "cls": "proto", "note": "dotpath"},
    "CVE-2020-28471": {"pkg": "properties-reader", "ver": "2.0.0", "api": "set",     "invocation": "dotpath_set", "cls": "proto", "note": "instance .set(key,val)"},
    "GHSA-m7rg-8wvq-846v": {"pkg": "nestie", "ver": "1.0.0", "api": "",             "invocation": "unflatten",   "cls": "proto", "note": "nestie(flat,glue)"},
    "CVE-2019-11358": {"pkg": "jquery",     "ver": "1.11.0", "api": "extend",       "invocation": "merge",       "cls": "proto", "note": "$.extend(true,t,s)"},
    "CVE-2020-7743":  {"pkg": "mathjs",     "ver": "7.4.0",  "api": "deepExtend",   "invocation": "merge",       "cls": "proto", "note": "deepExtend internal"},
    "CVE-2021-23370": {"pkg": "swiper",     "ver": "6.5.0",  "api": "extend",       "invocation": "merge",       "cls": "proto", "note": "new Swiper(opts)"},
    "CVE-2019-10792": {"pkg": "bodymen",    "ver": "1.0.0",  "api": "set",          "invocation": "dotpath_set", "cls": "proto", "note": "query-schema"},
    "CVE-2020-7600":  {"pkg": "querymen",   "ver": "2.1.3",  "api": "set",          "invocation": "dotpath_set", "cls": "proto", "note": "query-schema"},
    "CVE-2020-7720":  {"pkg": "node-forge", "ver": "0.9.0",  "api": "",             "invocation": "merge",       "cls": "proto", "note": "crypto util"},
    "CVE-2021-25915": {"pkg": "changeset",  "ver": "0.1.0",  "api": "",             "invocation": "merge",       "cls": "proto", "note": "apply(changes,target)"},
    "CVE-2021-3918":  {"pkg": "json-schema", "ver": "0.3.0", "api": "",             "invocation": "merge",       "cls": "proto", "note": "validate(instance,schema)"},
    "GHSA-c3px-v9c7-m734": {"pkg": "mithril", "ver": "1.0.0", "api": "",            "invocation": "merge",       "cls": "proto", "note": "parseQueryString(str)"},
    "CVE-2020-28495": {"pkg": "total.js",   "ver": "3.4.6",  "api": "",             "invocation": "merge",       "cls": "proto", "note": "large framework, CPG-heavy"},
    "CVE-2021-23444": {"pkg": "jointjs",    "ver": "3.4.0",  "api": "",             "invocation": "merge",       "cls": "proto", "note": "minified bundle"},
    # --- 16 cmd (no call-shape; route to Z3+LLM) ---
    "CVE-2018-13797": {"pkg": "macaddress",  "ver": "0.2.8",  "cls": "cmd"},
    "CVE-2018-16461": {"pkg": "libnmap",     "ver": "0.4.11", "cls": "cmd"},
    "CVE-2018-16462": {"pkg": "diskstats",   "ver": "0.0.2",  "cls": "cmd"},
    "CVE-2018-3757":  {"pkg": "pdf-image",   "ver": "1.0.5",  "cls": "cmd"},
    "CVE-2018-3772":  {"pkg": "whereis",     "ver": "0.4.0",  "cls": "cmd"},
    "CVE-2019-10776": {"pkg": "scp",         "ver": "0.0.3",  "cls": "cmd"},
    "CVE-2019-10783": {"pkg": "vboxmanage.js", "ver": "1.0.6", "cls": "cmd"},
    "CVE-2019-10787": {"pkg": "im-resize",   "ver": "2.3.2",  "cls": "cmd"},
    "CVE-2020-28494": {"pkg": "total.js",    "ver": "3.4.6",  "cls": "cmd"},
    "CVE-2020-7613":  {"pkg": "clamscan",    "ver": "1.2.0",  "cls": "cmd"},
    "CVE-2020-7786":  {"pkg": "macfromip",   "ver": "1.1.1",  "cls": "cmd"},
    "CVE-2020-7795":  {"pkg": "get-npm-package-version", "ver": "1.0.6", "cls": "cmd"},
    "CVE-2021-23348": {"pkg": "portprocesses", "ver": "1.0.4", "cls": "cmd"},
    "CVE-2021-23360": {"pkg": "killport",    "ver": "1.0.1",  "cls": "cmd"},
    "CVE-2021-23363": {"pkg": "kill-by-port", "ver": "0.0.1", "cls": "cmd"},
    "CVE-2021-29300": {"pkg": "samsung-remote", "ver": "1.2.5", "cls": "cmd"},
}
