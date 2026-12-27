# BLOREX Intelligence Engine

Local deterministic analysis over observed events only: process/user
grouping, behaviour chains (failed-login burst -> suspicious process
-> watched-file change), baseline anomaly detection, repetition,
trust-weighted risk (unverified/AI-only capped at 59), and
explainable output (hypothesis, evidence refs, reasoning, source
trust, limitations, policy version). Duplicates are ignored, not
counted as repetition. Confidence is evidence quality, not proof.
Lab FP/FN evaluation exists (`evaluate()`); synthetic results are
not production rates. Unobserved data is never reported as monitored;
polling can miss short-lived processes.
