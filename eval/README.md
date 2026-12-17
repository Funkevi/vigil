# Evaluation

`vigil eval` measures precision and recall.

* **Malicious set**: the public [DataDog malicious-software-packages dataset](https://github.com/DataDog/malicious-software-packages-dataset).
  Put sample zips under `eval/data/malicious/<npm|pypi>/<name>/<version>/*.zip` (the dataset's own layout).
  They stay password-protected (`infected`) on disk; Vigil opens them **in memory only** and never executes them.
  `eval/data/` is git-ignored.
* **Benign set**: the most-downloaded npm and PyPI packages, fetched from the registries.
* **Split**: 50/50 dev/test by package name (stable hash), so every version of a package lands on the same side.
* **Headline configuration** leaves out OSV threat intel: the samples come from public malware reports, so a
  malware-database lookup would just recognise them. The "Everything" ablation shows the number with it included.

```bash
vigil eval --malicious eval/data/malicious --limit 300 --benign 150
```

Results go to `eval/results/latest.json` (shown on the web app's Accuracy page); per-package results are cached in
`eval/results/cache.jsonl` so interrupted runs resume.
