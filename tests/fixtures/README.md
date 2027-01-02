# Test fixtures

## CVE catalog snapshots

Catalog files under `cve-catalog-window/`, `cve-catalog-adjacent-day/`, and
`cve-catalog-multi-day/` that list a `source_commit` in
`catalog-fixtures.json` are **byte-copied** with `git cat-file blob
<commit>:<source_path>`. They are never synthesized.

`239ef065` (main at 2027-01-01T08:18:02Z) and `bf6e93b5` share the same
git blob for `static/api/cve-catalog/manifest.json` (`92ea0688…`); PR #677
did not change the catalog. `#681` / `2b8b8616` is the next nightly
(window end 2027-01-02, as-of 2027-01-02T09:18:33Z).

Companion files (`record_inventory.json`, `record_removals.json`, recorded
NVD payloads) are not published catalog objects; they are the ID-set
difference / sidecar / `cveId` lookup the real-pair tests already used.

Digests: see `catalog-fixtures.json`. Tests assert every listed sha256.

| Side | Commit | Window | `catalog_updated_at` |
| --- | --- | --- | --- |
| Main baseline | `239ef065786f21b98e0427dc566c1197c1c035e9` | 2017-01-01 … 2027-01-01 | 2027-01-01T08:18:02Z |
| #681 candidate | `2b8b8616233dca0f4f5fc842893081bb4df39166` | 2017-01-02 … 2027-01-02 | 2027-01-02T09:18:33Z |
| Adjacent baseline | `0eab1feccc15ade2f986be2ee372d2f8da917fc4` | 2016-12-31 … 2026-12-31 | 2026-12-31T09:18:04Z |
| Adjacent/multi candidate | `bf6e93b5ea8b2bbb39e97f2db6e0257c122110aa` | 2017-01-01 … 2027-01-01 | 2027-01-01T08:18:02Z |
| Multi baseline | `a608e8c92fbf89cdd730b107f01e1841208230ca` | 2016-12-29 … 2026-12-29 | 2026-12-29T09:18:04Z |
