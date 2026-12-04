# Continuation note — you are taking over a slice mid-way

The first reviewer of your slice was cut off by an API usage limit (not by anything in its work) after ~30–45 minutes.
It worked under exactly the same brief (`BRIEF-COMMON.md`, read it first) and the same slice prompt you received.

1. **Its partial work is yours to reuse.** Your slice prompt names its scratch dir and deliverable dir. Read its notes
   first (`COLD-CANDIDATES.md` / `NOTES-*.md` / `cold_candidates.txt` / similar, if present), skim its scripts, and keep
   what holds up. It wrote these files in its cold pass, so the independence rule is preserved — they are the cold
   candidate list of your own slice. Everything else in the brief's independence rule still applies.
2. **Trust nothing you have not re-run.** A note that says "X refuses with Y" is a hypothesis until a script you ran
   prints it. PoCs it left in the deliverable dir must be re-run by you; fix or delete any that crash or do not show
   what they claim. Do not delete its scratch files; you may overwrite/replace files in the deliverable dir.
3. **Leftover processes.** If it left a private loopback-only `namecoind` regtest node running (named in your slice
   prompt), you may reuse it; stop it (`namecoin-cli ... stop`) when you are done, and stop any node you start.
4. **Finish.** The lead needs your report to close the audit. Budget your effort so you end with a complete
   `FINDINGS.md` (format in the brief §6): prefer fewer, fully evidenced findings and an honest "not covered" list over a
   long unfinished one. `0` findings is a valid result if your slice holds. Aim to return within roughly 60–90 minutes
   of work.
5. Machine notes: 12 cores shared with the lead's mutation audits; Python 3.14; run heavy jobs with `nice`.
