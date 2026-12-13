# Provenance ledger for images, AI results, signed reports and consent
RadSentinel v3.0.0 adds **tile B, a provenance ledger**, and the experiments behind the v3.0 journal paper.

- **What is recorded:** salted SHA-256 commitments to the image file and its canonical pixels (rs-px-1), the AI result with its five artefact versions, the radiologist-signed report (content and FHIR, with versions and corrections), and consent, access, withdrawal and erasure events. Never images, report text or names.
- **Rules every node applies:** 2-of-3 endorsement; consent by purpose, recipient, scope and expiry; only approved, non-retired artefact versions (no silent rollback); reports signed with the radiologist's own certificate, separate from node endorsements; replay protection; governance by two organisations.
- **Erasure:** crypto-shredding of the study key; the chain still verifies, the study's commitments can no longer be checked.
- **Honest scope:** in the browser the three organisations are simulated in one tab. `tools/ledger_node.js` runs them as separate processes over HTTP on one machine for the experiments. Times are locally asserted; 3 nodes detect but do not prevent one double-signing node, and do not prevent two colluding nodes.
- **Experiments** (`tools/ledger_experiments.js`, `tools/ledger_browser_checks.py`, results in `data/ledger/experiment_results.json`): image integrity on 1,026 alterations, report verification, model provenance, consent cases and races, node faults, performance up to 100,000 records, privacy, and baselines (central log, hash chain, anchored hash chain, signed manifest).
- Tests: `npm install && npm test` (97 new ledger checks). Updated guided tour (6 min), user guide section 4, Colab part B and six new feedback questions.

Research and teaching prototype; not a medical device.
