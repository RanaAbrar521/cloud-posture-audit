# Contributing

Start with a small issue describing an incorrect check or missing evidence case.
Use synthetic input and include the expected result and the actual result.

For code changes:

1. Keep the runtime dependent only on the Python standard library.
2. Add a regression test for the behavior being changed, including an incomplete
   evidence case where relevant.
3. Update `docs/schema.md` when the accepted input changes. Avoid silently changing
   version 1.0 meanings.
4. Link current primary AWS documentation for a new configuration check. Keep local
   policy preferences separate from AWS service behavior.
5. Run `python -m unittest discover -s tests -v` and both complete sample snapshots.

Do not add live scanning, automatic account changes, real organization exports or
benchmarks without a reproducible method. A passing check describes only the
evidence and the rule being evaluated.
