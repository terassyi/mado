---- MODULE SmokeCounter ----
\* spec: docs/development/testing.md §3.5
EXTENDS Naturals

CONSTANT MaxCount

VARIABLE count

Init ==
    count = 0

\* Stutter at the upper bound so TLC terminates without `-deadlock`.
Next ==
    IF count < MaxCount
        THEN count' = count + 1
        ELSE count' = count

TypeInvariant == count \in 0..MaxCount
WithinUpperBound == count <= MaxCount
IntentionalViolation == count < MaxCount
====
