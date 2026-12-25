# Checking one code change

`target_system: git-change` checks one commit against what was authorized. Status: used first for one proof; not in a release yet.

```
verify engineering hash  <package>
verify engineering check <package> <repository> <assignment.json> <candidate.json> <ledger.db>
verify engineering read  <ledger.db> <candidate sha256>
```

`check` prints a verdict document and exits 0 only on PASS. `read` prints the verdict of the newest check of a candidate (exit 3: none, or the newest check broke off).
**PASS** is `pass`, **FAIL** is `fail`, and everything else is **INCONCLUSIVE**. A verdict approves nothing.

## Sending a verdict on

```
VERIFY_HOSTED_KEY=... verify engineering publish <ledger.db> <candidate sha256> --to https://ledger.example.com
```

Another product can then read the verdict from the hosted ledger with a key that cannot write (`hosted/README.md`, "Reader keys").

- `read` runs first, here, where the evidence files and the contract are. Only a verdict with an intact chain is sent; FAIL and
  INCONCLUSIVE are sent too. Every other finished check in the ledger, also one that a newer check replaced, must be whole
  as well, or nothing is sent. The hosted ledger has neither the evidence nor the contract's body, and does not check them.
  While a check of a candidate is running on this ledger nothing is sent either.
- The **whole** ledger is sent, not only this check: every assignment and candidate in it. One ledger belongs to one tenant.
- Then the verdict is read back from the server. It must be the same document, or the command fails.
- It may be repeated: what the server has is not sent again. If the sending breaks off, repeat it: until then the server has only the
  older part, and may answer with a verdict that a newer check has replaced. The same is true after every publish that was refused:
  the server keeps saying what it was told last. A ledger that is too large for one request is sent in parts. A single
  event above 5 MB is refused before anything is sent.
- `verify push` sends without these checks, so the server answers 400 to a finished check of a candidate that comes that way and stores
  nothing of that request. One that broke off is taken: it makes no verdict, and ends an older one. This keeps a mistake out. It does not make the record proof against its owner: whoever holds the tenant's key writes it.
- Exit 0: published, the verdict is on standard output. 1: not published, or the server says something else. 2: wrong use, no usable key,
  or an address that is not https (http only for localhost). 3: there is no verdict.

From a source folder the command is `PYTHONPATH=src python3 -m verify_cli engineering publish ...`. It is in a package of its own
because the package hash covers all of `src/verify`: sending a verdict on must not make it another verifier.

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
`contract.json` is a copy of `contracts/git.change.json`; since Verify 0.6 that is `git.change@2`, and a package with version 1 is refused.
`verify engineering hash` covers the package, Verify's own source and the container image. The authorization names that hash.

## Limits

- Verify checks what its package asks, not every sentence of the assignment. A criterion about words, such as "a comment says what this covers", is for the person who decides.
- The box gets the bytes that are committed. A project whose tests rely on what `.gitattributes` does at checkout, such as other line ends, does not get that here and can fail.
- The search for new ways out is a list of names, not a proof. Changed code shares a process with the tests and the examples that call it. Code that finds another way to
  notice that it is being examined can behave well there and badly elsewhere. The answer to that is a person who reads the diff before deciding; Verify keeps it complete and visible.
- The ledger shows changes and missing entries, but cannot prevent someone with write access to it from forging a new one. Keep the verdict's `ledgerHead` elsewhere too.
- The container shares the kernel of Docker's virtual machine. It is isolation for one project's tests, not for hostile software.
