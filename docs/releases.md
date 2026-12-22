# Automatic builds and releases

GitHub Actions builds the installer ISO and the upgrade package, tests them in virtual
machines and publishes them as a release. The workflow is
[.github/workflows/release.yml](../.github/workflows/release.yml), its commands are in
[.github/release.sh](../.github/release.sh).

| Trigger | Release |
|---|---|
| Push to `main` (not for changes to `.md` files only) | The pre-release `main-latest`, replaced each time. Its files are the newest `main`. |
| Push of a tag `vX.Y.Z` | A permanent release. A tag with a suffix (`v0.4.0-rc1`) makes a pre-release. |
| "Run workflow" on GitHub's Actions page | As a push to the chosen branch. On other branches than `main` nothing is published; the files are kept as artifacts of the run for 3 days. |

Each release has `bgprouter.iso` ([install on hardware](vm.md#install-on-hardware)),
`bgprouter.upg` ([upgrade](upgrades.md)) and a `.sha256` file for each. The disk images for
Hyper-V and QEMU are not published; build them with `bash vm/build.sh`.

## What is tested first

1. The router's image build runs `go vet` and `go test`.
2. `vm/build.sh` makes the ISO and the package.
3. `lab/install/vm.sh` installs from the ISO in nine jobs at once: DVD and USB stick, BIOS and
   UEFI, SATA and NVMe, and the cases the installer must refuse. Each installed router must
   boot, show the version and commit of this build, and upgrade itself with the package.

If anything fails nothing is published, and `main-latest` stays as it was. The FRR and VPP
labs are not part of this; run them before merging into `main`.

## Making a numbered release

1. Set `version` in [main.go](../main.go), merge that into `main` and push it.
2. Tag that commit and push the tag:

   ```sh
   git tag v0.4.0 && git push origin v0.4.0
   ```

The build refuses a tag that does not name the version in `main.go`.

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
- Only the job that publishes may write to the repository. It uses GitHub's token for the
  run; no other secret is needed.

## Troubleshooting

| Symptom | Cause and remedy |
|---|---|
| `tag ... does not match version ... in main.go` | Change `version` first, then delete the tag and set it again. |
| The build fails in `go test`, but not on your machine | Read the test's name in the log. A timing test can fail on a busy runner: use "Re-run failed jobs". |
| `main-latest` is missing for a moment | It is deleted and made again at the end of a run. If the run stopped just then, use "Re-run failed jobs". |
| `main-latest` is older than `main` | The run for the newer commit failed or still waits, or the commit changed `.md` files only. |
| A re-run of an old workflow put an old build into `main-latest` | Every run publishes its own commit. Use "Run workflow" on `main`. |
