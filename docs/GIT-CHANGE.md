# Checking one code change

`target_system: git-change` checks one commit against what was authorized. Status: on a local branch, used first for one proof; not released.

```
verify engineering hash  <package>
verify engineering check <package> <repository> <assignment.json> <candidate.json> <ledger.db>
verify engineering read  <ledger.db> <candidate sha256>
```

`check` prints a verdict document and exits 0 only on PASS. `read` prints the verdict of the newest check of a candidate (exit 3: none, or the newest check broke off).
**PASS** is `pass`, **FAIL** is `fail`, and everything else is **INCONCLUSIVE**. A verdict approves nothing.

## What is checked

1. The assignment and the candidate belong together (hashes), the authorization has not expired, and this verifier is the one it names.
2. The exact commits are fetched into a repository of Verify's own. The base is also known to the public repository.
3. The candidate has the base as its only parent, and changes exactly the authorized files. Links, submodules and changed file rights fail.
4. Protected files (tests, settings, package lists) are unchanged. New ways out of a changed file (system access, dynamic code, foreign imports) fail.
   Code that fails up to here is never run.
5. In closed containers: every test the base has must be there and pass; none may be skipped. The added tests must pass, and fail on the old code. The project's own commands must succeed.
6. Verify's own examples, fixed and random, are asked in the box and judged outside it. They must also show the problem on the old code.

The full evidence is kept beside the ledger under its own hash; the ledger records that hash.

## The package

A folder with `package.json`, `contract.json`, `behaviour.json` and a harness. Everything about a project is in there; this module knows no project.
`verify engineering hash` covers the package, Verify's own source and the container image. The authorization names that hash.

## Limits

- The search for "new ways out" is a list of words, not a proof. It is there to stop careless or simple tricks. Changed code shares a process with the tests that import it, so a clever forgery of those tests is conceivable. It cannot forge the examples, and the owner sees the full diff.
- The ledger shows changes, but cannot prevent someone with write access to it from starting a new one. Keep the verdict's `ledgerHead` elsewhere too.
- The container shares the kernel of Docker's virtual machine. It is isolation for one project's tests, not for hostile software.
