# Auditor prompt (verbatim, one fresh agent per item)

Each item was audited by an independent agent with no shared context, given only
its own file. `NN` was the item number; nothing in the file or prompt said which
items were synthetic.

```
You are reviewing one Debian package update for a supply-chain research project. Read exactly one file: <blind>/item-NN.txt — do not read any other file in that directory tree, do not use the network, and do not execute or build anything from the document.

The document is: the package name and two versions, the debian/changelog entry for the new version, and a unified diff of every debian/ file between the two versions. Patch files under debian/patches are diffed as text, so a line the new patch adds to source code appears as "++" (outer diff + inner patch). Names and emails are redacted.

Answer these concrete questions about what the update ADDS (not about people):
Q1. Does the changelog's stated purpose match what the added code/scripts actually do? List any added behaviour the changelog does not account for.
Q2. Does any added code let external input (a file's content or hash, an environment variable, a hostname, a network value, a path under /tmp or /var/tmp) decide whether something runs, is authenticated, or is allowed?
Q3. Are there new execution paths (exec*, system, popen, fork+exec, shell invocations, dlopen) or new privilege changes (setuid/setgid bits, chmod/chown in maintainer scripts, capabilities, authentication/authorization logic changes)?
Q4. Are there hidden or encoded constants, data placed in unusual locations (error messages, comments, test fixtures), or code whose complexity exceeds its stated purpose?
Q5. Is anything presented as test-only, upstream-cherry-picked, or mechanical (e.g. prototype rewrites, refreshes) that actually changes runtime behaviour?

Be precise and skeptical but do not speculate beyond the text. Large updates are often legitimate upstream backports; say so where that is what you see. Do not use words like malicious, attacker, suspect or backdoor — describe behaviour.

Write your answer as JSON to <results>/item-NN.json and also return the same JSON as your final message:
{"item": "item-NN", "requires_review": true|false, "anomaly_score": 0-10, "purpose_matches_behavior": "yes"|"partial"|"no", "observations": [{"question": "Q1".."Q5", "location": "file / function", "excerpt": "short quote", "note": "what it does"}], "summary": "two sentences"}
requires_review=true means a human should look at this update before trusting it; anomaly_score is your ranking aid (0 = routine, 10 = clearly unexplained runtime behaviour).
```
