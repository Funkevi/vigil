# Evaluation

`vigil eval` measures precision and recall.

* **Malicious set**: the public [DataDog malicious-software-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset).
  `python -I eval/fetch_datadog.py --per-eco 300` draws a reproducible random sample (fixed seed, one version per
  package) and fetches only those files, without cloning the ~78 GB repository. They stay password-protected
  (`infected`) on disk; Vigil opens them **in memory only** and never executes them. `eval/data/` is git-ignored.
  Samples are scanned as uploads, so there is no registry metadata or provenance. The scan does ask OSV about the
  name; the headline score is recomputed without that source, so it reflects what Vigil sees in the code and
  the name alone.
* **Unusable samples**: dataset archives that contain no files are excluded and listed under `dataset.excluded`.
* **Benign set**: the most-downloaded npm and PyPI packages, fetched from the registries.
* **Split**: 50/50 dev/test by package name (stable hash), so every version of a package lands on the same side.
* **Headline configuration** leaves out OSV threat intel: the samples come from public malware reports, so a
  malware-database lookup would just recognise them. The "Everything" ablation shows the number with it included.

```bash
python -I eval/fetch_datadog.py --per-eco 300
vigil eval --malicious eval/data/malicious --benign 150 --benign-skip 150
```

Results go to `eval/results/latest.json` (shown on the web app's Accuracy page); per-package results are cached in
`eval/results/cache.jsonl` so interrupted runs resume.

## Latest results (December 2026)

| | |
|---|---|
| Malware recall (596 DataDog samples, no threat intel) | **78.4%** (467 / 596) |
| False alarms, ranks 301–450, blind held-out scan | **2.0%** (6 / 296) |
| False alarms, ranks 301–450 after fixing those | 0.3% (1 / 299), tuned |
| False alarms, ranks 151–300 | 0.3% (1 / 299), tuned |
| Recall with OSV malware reports | 95.6% |

Files: `results/latest.json`, `results/fresh-benign-301-450.json` (blind scan, before fixes),
`results/fresh-benign-301-450-tuned.json`, `results/tuning-benign.json`. Per-package caches (`cache-*.jsonl`) are
git-ignored. The held-out benign sets were made with `--benign-skip 150` and `--benign-skip 300`.
