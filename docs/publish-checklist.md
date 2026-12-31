# Publishing checklist — status: PUBLIC

The repository is **public** at https://github.com/hu00yan/heimdall (renamed from
boxd-egress-testbed on 2026-12-31; GitHub keeps the old URL redirecting, history preserved).
Default branch `main`, head `bbfd2f8` at the time of publishing.

Verified after flipping visibility: `curl -sI https://github.com/hu00yan/heimdall` returns 200;
`raw.githubusercontent.com/hu00yan/heimdall/main/README.md` and `docs/pitch.md` serve anonymously;
an anonymous `git clone https://github.com/hu00yan/heimdall.git` at
`/home/boxd/egress/repo/heimdall` on egress-a built `sdnbin` and ran
`tests/sdn_virtax_sandbox.py` **20/20**. Branches and tags at publish time: `main` only, no tags.

What remains for Tenghu: record the video (`docs/demo-script.md`) and paste the repo URL + video
into the submission form.

## Repo checks (done, re-run any time)

```bash
cd ~/src/heimdall            # or the egress-a checkout
git grep -nIiE '(api[_-]?key=|BEGIN [A-Z ]*PRIVATE KEY|ghp_|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|password=|secret=)' -- . ':(exclude)docs/*.md'
git log --all -p | grep -nIiE '(ghp_|sk-[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY)' | head
```

- no private keys, no tokens, no `.env`, no `ghp_`/`sk-`/`AKIA` strings in the tree or in history;
- the only credential-shaped strings are **paths** to a key file on the lab machines
  (`~/virtax-one/.virtax-state/api-key`), read at run time — no value is stored;
- the lab uses only private-range addresses (`10.x`), all content in `results/*.json` is synthetic
  (fake upstream, fake inbox, fake manifest);
- no third-party source is vendored; dependencies are `github.com/cilium/ebpf` and
  `golang.org/x/sys` through `sdn/go.mod`;
- `results/` carries the measured JSON that the docs quote.

## Entry points a reviewer sees first

- `README.md` line 3 points at `docs/pitch.md` (one page) and `docs/sdn-v3-result.md` (one page of
  results); "Prerequisites" and "Run it" below it name the machine, the tools and what the virtax
  arm needs (a guest reachable at `ssh -p 2222 boxd@127.0.0.1` with a busybox boot disk;
  `VX_BOOT_DISK` overrides the id; the netns arm runs without it);
- `docs/demo-script.md` is the recording script, `docs/submission.md` the blurb.

## Buttons only Tenghu can press

1. **Make the repository public** (GitHub → Settings → General → Danger zone → Change
   visibility) — the repo is private today.
2. **Record the 3-minute video** following `docs/demo-script.md` (prep list at the top; the
   terminal commands are all verified on egress-a). Upload it and paste the link into the
   submission form.
3. If the hackathon asks for a "team / submit" click, submit the repo URL + video there.
