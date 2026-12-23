# Benchmark results

One folder per measured version, each holding the raw `runs.csv` of `bench.py`
and a `summary.md` with no host names, addresses or paths in it. The table of
the repo README is taken from the newest run.

Absolute numbers depend on the machines of the day: compare within one run, not
across folders. The scenarios changed after `v0.5.0`, which is the last run
made one server after the other. Since then the servers take turns, and the
table also has the first call of a session, a burst, a round trip of files and
the end of the process.

## Reproducing

```bash
cd benchmark
python bench.py --servers servers.json --iterations 30 --output results/v<version>
```

Sizes are in tokens when the `tiktoken` package is there, in characters
otherwise. Its tokenizer is not the one of every model, but the ratio between
two servers barely depends on that. On Linux, the memory and the CPU time of
each server are measured too.

`servers.json` is yours to write and is not committed, since it holds paths, a
host address and a key path. Its format is at the top of `bench.py`. Give each
server the same host and the same SSH key, so that the comparison means
something.
