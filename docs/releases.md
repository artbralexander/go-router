# Automatic builds and releases

GitHub Actions builds the installer ISO, the upgrade package and the [small anchor](wg-anchor.md) for the
WireGuard mesh, tests them and publishes them as a release. The workflow is
[.github/workflows/release.yml](../.github/workflows/release.yml), its commands are in
[.github/release.sh](../.github/release.sh).

| Trigger | Release |
|---|---|
| Push to `main` (not for changes to `.md` files only) | The permanent release `vX.Y.Z`, when `version` in [main.go](../main.go) has not been released yet; and the pre-release `main-latest`, replaced each time, with the newest `main`. |
| Push of a tag `vX.Y.Z` | The permanent release, where `main` did not make it. A tag with a suffix (`v0.4.0-rc1`) makes a pre-release. |
| "Run workflow" on GitHub's Actions page | As a push to the chosen branch. On other branches than `main` nothing is published; the files are kept as artifacts of the run for 3 days. |

Each release has `bgprouter.iso` ([install on hardware](vm.md#install-on-hardware)),
`bgprouter.upg` ([upgrade](upgrades.md)) and a `.sha256` file for each. The disk images for
Hyper-V and QEMU are not published; build them with `bash vm/build.sh`.

For the small anchor a release has the static programs `bgprouter-linux-amd64` and `bgprouter-linux-arm64`, each with a
`.sha256` file, and `bgprouter-anchor.service`. A numbered release also publishes the image
`ghcr.io/OWNER/bgprouter-anchor` for both platforms with the tag `X.Y.Z`; `latest` is the highest released number
without a suffix. A push to `main` that releases no new version publishes no image. The first
time, GitHub makes the package private: open it on the owner's "Packages" page and set its visibility to public.

## What is tested first

1. The router's image build runs `go vet` and `go test`.
2. `vm/build.sh` makes the ISO and the package.
3. `lab/install/vm.sh` installs from the ISO in nine jobs at once: DVD and USB stick, BIOS and
   UEFI, SATA and NVMe, and the cases the installer must refuse. Each installed router must
   boot, show the version of this build, and upgrade itself with the package.

4. The small anchor's image must start with only `NET_ADMIN`, become healthy, refuse what it does not run and notice an
   expired certificate (`lab/anchor/verify.sh --section image`, x86-64 only; the ARM64 program is cross-compiled from the same source).

If anything fails nothing is published, and `main-latest` stays as it was. The FRR and VPP
labs are not part of this; run them before merging into `main`.

## Making a numbered release

Every merge into `main` raises `version` in [main.go](../main.go), and the push releases it:

| Change | Raise | Example |
|---|---|---|
| Bug fixes only | the last number | 0.4.0 to 0.4.1 |
| A new feature, or anything that [behaves differently](upgrades.md#configuration-behaviour-changes) | the middle number, the last becomes 0 | 0.4.1 to 0.5.0 |
| 1.0.0 and later first numbers | only when the owner says so | |

Versions have no commit or date in them. The tag `vX.Y.Z` names the commit. Images that
`vm/build.sh` makes on another branch are called `X.Y.Z-dev`.

A push that does not raise the version replaces `main-latest` only, and the run shows a
warning. The same happens when the tag `vX.Y.Z` already names another commit, with or without
a release: a release only ever has files built from the commit its tag names. You may push
`main` and the tag of the same commit together; whichever run is later finds the release made. For a pre-release push a tag such as `v0.5.0-rc1`; the build refuses a tag that does
not name the version in `main.go`.

## Upgrading a router from a release

```
router# install https://github.com/OWNER/REPO/releases/download/main-latest/bgprouter.upg
router# reload
```

For the newest numbered release use `releases/latest/download/bgprouter.upg`. The router needs
a DNS server and the right time for `https`. Read
[what changes for existing configurations](upgrades.md#configuration-behaviour-changes) first.

## Security

- Releases of a public repository can be downloaded by anyone. The images hold the default
  configuration and the documented default passwords, no keys: SSH host keys are made on the
  router.
- Whoever can push to `main` or push a tag decides what routers get from these addresses.
  The checksums find a damaged download, not a forged release: they are stored next to it.
- The packages are **not signed**. A router that trusts an upgrade key
  ([signed images](upgrades.md#signed-images)) refuses them unless `install ... unverified` is
  given. To publish a signed one, download the package of a numbered release, compare its
  SHA-256, sign it with `vm/sign.sh` where the key is, and replace both files of the release.
- Only the job that publishes may write to the repository, and only the job `image` to the packages. They use GitHub's token for the
  run; no other secret is needed.

## Troubleshooting

| Symptom | Cause and remedy |
|---|---|
| `tag ... does not match version ... in main.go` | Change `version` first, then delete the tag and set it again. |
| `tag ... names commit ..., not ...` | The tag was moved after the run began. Run the workflow of the tag again. |
| The build fails in `go test`, but not on your machine | The run's page names the test, without a login; its output is in the log. A timing test can fail on a busy runner: use "Re-run failed jobs". |
| `docker pull` of the anchor says `denied` | The package is still private (see above), or the job `image` failed: use "Re-run failed jobs". |
| `main-latest` is missing for a moment | It is deleted and made again at the end of a run. If the run stopped just then, use "Re-run failed jobs". |
| `main-latest` is older than `main` | The run for the newer commit failed or still waits, or the commit changed `.md` files only. |
| A re-run of an old workflow put an old build into `main-latest` | Every run publishes its own commit. Use "Run workflow" on `main`. |
