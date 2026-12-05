# Reproducible build and verification: completion-s3-rc1

**A development release candidate.** Not a production release. Same-agent evidence only; nothing here is independently verified or certified.

## 1. Requirements
- Linux x86-64; Node.js **22.23.x**; npm 10.9.x.
- For the criterion 14 sandbox only:
  - root, plus `unshare` and `setpriv` (util-linux);
  - Python 3.13 and a C/C++ toolchain with cmake (to build `llama-cpp-python`);
  - about 1 GB of disk.

## 2. From the release archive
```sh
unzip aif-completion-session3-rc1.zip -d aif-s3 && cd aif-s3
sha256sum -c aif-completion-session3-rc1.contents.sha256     # every file in the archive
git clone aif-completion-s3-rc1.bundle aif && cd aif
git checkout completion-s3-rc1
```

## 3. Build and test
```sh
npm ci                                                        # lockfile pins @modelcontextprotocol/sdk 1.32.2
npx tsc --noEmit -p .                                         # expected: exit 0
node --test --test-timeout=120000 "test/**/*.test.ts"         # expected: 466/466 (see reproducible-build-s3-rc1-clean-clone.log)
npm run test:sqlite                                           # expected: 67/67
```
- Multi-process tests are timing-sensitive on a loaded 2-vCPU host. Investigate any failure; never retry it away (see OI-S3-1).

## 4. Security evidence scripts (from the workspace layout, or with `AIF_REPO=<clone>`)
```sh
AIF_REPO=$PWD MUTLOG=/tmp/m completion/s3/mutate-s3.sh   # 84 mutants; expected 80 killed, 4 survived (AIF_MUTATION_REPORT.md)
scripts/s3/layer-isolation.sh <repo>        # B01/B03 layer isolation on both backends
scripts/s3/latency-matrix.sh <repo> <out>   # the Session 2 benchmark matrix, unchanged parameters
python3 scripts/s3/latency-table.py <out>   # table
```
The same scripts are also under `completion/` in the repository.

## 5. Criterion 14 sandbox
```sh
python3 -m venv agent-env/venv && agent-env/venv/bin/pip install -r agent-env-requirements.lock.txt   # from evidence/session3
# model: npm pack tripilot-model-qwen-part-{1..5}@0.1.0-alpha.1, concatenate the five weights.part in order into
#        agent-env/model/Qwen3-0.6B-Q4_K_M.gguf, and check sha256 ac2d97712095a558e31573f62f466a3f9d93990898b0ec79d7c974c1780d524a
sudo repo/aif/sandbox/run.sh agent-env <evidence-out-dir>                       # kernel namespaces
sudo AIF_SANDBOX_MODE=docker repo/aif/sandbox/run.sh agent-env <evidence-out-dir> # Docker (needs a running dockerd; image built locally)
```
- The model is **not** in the archive: 397 MB, third-party weights.
- Its provenance is recorded in `evidence/session3/agent-model-provenance.log`.

## 6. What the build does not include
- no credentials, keys or provider configuration;
- no production data;
- the agent model weights.

Tests create temporary directories under the system temp directory and remove only those.
