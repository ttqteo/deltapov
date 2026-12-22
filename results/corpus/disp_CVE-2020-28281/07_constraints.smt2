(set-logic ALL)
; --- strategy-specific constraints ---
(declare-const key String)
(assert (or (= key "__proto__") (= key "constructor") (= key "prototype")))
(check-sat)
(get-model)
