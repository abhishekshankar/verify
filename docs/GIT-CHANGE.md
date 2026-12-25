# Checking one code change

`target_system: git-change` checks one commit against what was authorized. Status: used first for one proof; not in a release yet.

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
4. Protected files (tests, settings, package lists) are unchanged. The package's own program reads the changed files, without running them, and names what
   they use now and did not use before: system access, dynamic code, foreign imports, ways to notice the examiner, silenced checks. Any of these fails, and so
   do control, format, private and other characters that show nothing. Letters that only look like other letters are not refused. Code that fails up to here is never run.
5. In closed containers, which get the files exactly as committed whatever `.gitattributes` says: every test the base has must be there and pass; none may be skipped. The added tests must pass, and fail on the old code. The project's own commands must succeed.
   A run that reports success and then ends with an error fails. A test that runs out of time, or a Docker that is missing or does not answer, says nothing about the code: INCONCLUSIVE.
6. Verify's own examples, fixed and random, are asked in the box and judged outside it. They must also show the problem on the old code.
   The package's program that asks them can set wires: such a program names the dangerous things on its list when the code reaches for one while it answers, however the name was put together, and allows no change to the common built-in objects.

The full evidence, also of a blocked check, is kept beside the ledger under its own hash. `read` gives PASS or FAIL only while the evidence, the contract
and the whole chain of the ledger are complete and unchanged.

## The package

A folder with `package.json`, `contract.json`, `behaviour.json`, a program that reads changed files and one that asks the examples. Everything about a project is in there; this module knows no project.
`verify engineering hash` covers the package, Verify's own source and the container image. The authorization names that hash.

## Limits

- Verify checks what its package asks, not every sentence of the assignment. A criterion about words, such as "a comment says what this covers", is for the person who decides.
- The box gets the bytes that are committed. A project whose tests rely on what `.gitattributes` does at checkout, such as other line ends, does not get that here and can fail.
- The search for new ways out is a list of names, not a proof. Changed code shares a process with the tests and the examples that call it. Code that finds another way to
  notice that it is being examined can behave well there and badly elsewhere. The answer to that is a person who reads the diff before deciding; Verify keeps it complete and visible.
- The ledger shows changes and missing entries, but cannot prevent someone with write access to it from forging a new one. Keep the verdict's `ledgerHead` elsewhere too.
- The container shares the kernel of Docker's virtual machine. It is isolation for one project's tests, not for hostile software.
