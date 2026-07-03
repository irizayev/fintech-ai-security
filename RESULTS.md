# Extended experiment — reproduction results (fresh run, not copied from the draft)

Run with the pinned `requirements.txt`, Python 3.12.3, random_state=42.
Raw output: `experiments/results.json`, `experiments/results_model_comparison.json`.

## Matches the draft (same qualitative behavior, similar order of magnitude)

- Table 6 growth ratios: IF x3.3 (draft: x3.6), OCSVM x26.7 (draft: x31), LOF x102.8 (draft: x101).
- Table 10: standard brute force triggers the rule; distributed (3 IPs x 3 attempts) does NOT
  trigger the rule but IS caught by ML on all 3 IPs — matches the draft's core claim.
- Table 9: slow BOLA evades ML (score above threshold) while standard BOLA is caught —
  matches the draft's qualitative claim. Exact rpm differs (6.1 vs 7.2 in the draft).
- BFLA role-check fix verified: legitimate admin bulk-audit traffic no longer triggers
  the BFLA rule after the fix (it did before — see commit message).

## Does NOT match — needs your decision before submission

1. **Table 5 (model comparison).** My run: IF P=0.581 R=0.900 F1=0.706 FPR=0.325, vs
   draft's IF P=0.769 R=1.000 F1=0.870 FPR=0.150. OCSVM/LOF matched each other in my
   run (P=0.741 F1=0.851) which equals the draft's OCSVM row — but not its IF row.
   Likely cause: the draft's augmentation scheme (how exactly Gaussian noise is applied
   to the 3 real attack profiles to get 20 test attack profiles) isn't fully specified in
   the text, so my implementation is a best-effort guess, not a reproduction of your
   original script. If you have the original augmentation code, send it — that's the
   fastest fix.

2. **Table 7 SD.** My run gives SD = 0 (score_samples turned out to be completely
   insensitive to the timing jitter I added — 1e-16 numerically). The draft reports
   SD = 0.006-0.021. This means the draft's non-zero SD has to come from a real source
   of run-to-run variation (actual repeated live HTTP calls with real network timing,
   not synthetic jitter after the fact). If Table 7 was produced by literally running
   `attacks/simulator.py` against the live FastAPI server 10 times, that's the missing
   piece — this script never did that; it computed features analytically.

3. **Table 9 f6.** The draft lists f6=5.45 (standard) vs f6=4.55 (slow) for the same
   6 sequential account IDs. Per the stated formula (f6 = |accessed_ids| / (avg_gap+0.1)),
   f6 depends only on which IDs were hit and their spacing — not on how fast they were
   hit. Same 6 IDs => same avg_gap => f6 should be identical for both rows, which is what
   my run produces (5.45 for both). Worth double-checking this cell in the draft.

## Not implemented in this pass

- n=5000 profile generation for the *live* end-to-end pipeline (only done at the
  feature-vector level for Table 6, per the augmentation note above).
- Window-size sensitivity sweep (draft's window table) — same feature-vector-level
  approach would apply; not built yet, flagging so it doesn't look silently dropped.
