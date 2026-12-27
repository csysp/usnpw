# Performance

The time of a request is almost all generation, and usernames cost far more than passwords. This page says what makes them slow and how to measure it.

## What costs time

| What | Why |
|---|---|
| The number of results | each one is built on its own |
| Tight username rules, such as a narrow length or many refused texts | a name that breaks a rule is thrown away and built again |
| Words that may be used only once | the fewer unused words are left, the more attempts a name needs |
| `--pool-scale` | it sets how many words a batch can choose from |

## Large batches

A large batch of usernames meets another limit before time: it runs out of unused words. `--allow-token-reuse` lifts that limit and is much faster, because no word is ruled out. The names then share parts.

Learn more: [Large batches](ADVANCED_USAGE.md#large-batches)

## Measure it

`tools/bench.py` times the Python version and prints the results per second. The Rust version has no such tool yet.

```bash
python3 ./tools/bench.py --passwords 10000 --length 24
python3 ./tools/bench.py --usernames 3000 --profile reddit
python3 ./tools/bench.py --usernames 5000 --profile reddit --allow-token-reuse
```

On Windows, write `py .\tools\bench.py` instead.

> **Note:** without `--allow-token-reuse`, a count that needs more words than there are ends with an error. It names a count that works.

Previous: [Architecture](ARCHITECTURE.md) · Next: [Release signing](RELEASE_SIGNING.md)
