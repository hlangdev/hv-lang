# Contributing to HV

The language is **HV** ("H Vigil"). This repository is `hv-lang`.

[SPEC.md](SPEC.md) is the blueprint. Do not edit it unless the task is a spec change that has already been agreed. When the compiler and the spec disagree, fix the compiler and add a test.

## Build

You need `hlc` (the H compiler) and a C11 compiler (GCC or Clang).

```bash
make build
make test
```

`make build` compiles the OS shim and builds `build/bin/hvc`. `make test` runs the unit tests, dual-plane end-to-end tests, and adversarial sandbox tests.

## License

All contributions to **HV** (`hlangdev/hv-lang`) are submitted under the [Apache License 2.0](LICENSE) (Section 5, Submission of Contributions). By opening a pull request, you confirm your changes are original work (or properly attributed permissive-licensed code) that you have the right to submit under the Apache License 2.0.

`hv-lang` stays strictly OSI-permissive (Apache-2.0, MIT, BSD-2/3-Clause, ISC, Zlib, Unlicense). Do not include GPL, AGPL, proprietary, or non-commercial code.

## Pull requests

All pull request commits must carry a GitHub-verified commit signature (SSH or GPG).

Build and test your changes locally before opening a pull request; untested AI-generated diffs will be closed.

Say what changed and which of those commands you ran. Keep the change to the files that task needs. Do not add personal names, home paths, or machine names. Email addresses are okay if you are comfortable with having them in the repo forever (otherwise use a noreply address).

Commit messages should say why the change was made, in a sentence or two.

Be nice and respectful.

## Development note

Coding assistants are used for parts of this project; changes are reviewed and tested by humans.
