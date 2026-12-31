# Synthetic robustness checks

The separate robustness suite checks whether source isolation and input order
change results for authored, explicitly identified synthetic events. It uses
fresh temporary SQLite stores and invokes the CLI for every operation.

```sh
cargo build --locked --offline
python3 -B -m evaluation.robustness
```

Use `--binary PATH` to select another build. Run Python without optimization
because assertions are part of the check.

The fixture includes a routine source, a volume burst, a changed destination
and explicit errors. It compares the full result signatures after two seeded
shuffles of both records and source import order, then checks each source in
isolation. Signatures include detector names, priority components, observation
counts and comparisons, and all paginated evidence IDs. Per-analysis IDs and
import positions are intentionally excluded because they can change on reorder.

This tests invariance on one small synthetic fixture. It does not establish
accuracy on real logs, adversarial input coverage, or general order invariance.
The frozen chronological holdout remains unchanged.
