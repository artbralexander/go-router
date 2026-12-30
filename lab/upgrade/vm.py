#!/usr/bin/env python3
"""End-to-end upgrade test of the VM image under QEMU. Runs in the container that
lab/upgrade/vm.sh starts: /in/bgprouter.raw is the installed system (version
test-1) and /in/new.upg the upgrade (test-2). Packages are signed with throwaway keys."""
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import functools
import http.server

import pexpect

import signing

PASSWORD = "bgprouter"


def variant(version, breakage=None, key=None, built=0, after=None, name=None):
    """A copy of new.upg: broken so that it must not survive its trial boot, signed with
    key, built that many seconds later, or with its manifest changed after signing."""
    with tarfile.open("/in/new.upg") as t:
        files = {m.name: t.extractfile(m).read() for m in t.getmembers()}
    manifest = json.loads(files.pop("manifest.json"))
    if breakage == "kernel":
        files["vmlinuz"] = b"this is not a kernel" * 100
    elif breakage == "binary":  # a router binary that cannot run
        out = io.BytesIO()
        script = b"#!/bin/sh\nexit 1\n"
        with tarfile.open(fileobj=io.BytesIO(files["rootfs.tar.gz"]), mode="r:gz") as old, \
                tarfile.open(fileobj=out, mode="w:gz", compresslevel=1, format=tarfile.GNU_FORMAT) as new:
            for m in old:
                if m.name.endswith("usr/local/bin/bgprouter"):
                    m.size = len(script)
                    new.addfile(m, io.BytesIO(script))
                else:
                    new.addfile(m, old.extractfile(m) if m.isreg() else None)
        files["rootfs.tar.gz"] = out.getvalue()
    manifest["version"] = version
    manifest["built"] += built
    manifest.pop("signatures", None)
    manifest["files"] = {n: {"size": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()}
    path = "/work/%s.upg" % (name or version)
    write_package(path, manifest, files)
    if key:
        key.sign(path)
    if after:
        with tarfile.open(path) as t:
            manifest = json.loads(t.extractfile("manifest.json").read())
        after(manifest)
        write_package(path, manifest, files)
    return path


def write_package(path, manifest, files):
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as t:
        for name, data in [("manifest.json", json.dumps(manifest).encode())] + [(n, files[n]) for n in ("vmlinuz", "initramfs", "rootfs.tar.gz")]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("  PASS ", name, flush=True)
    else:
        failed += 1
        print("  FAIL ", name, "\n" + detail[-1500:], flush=True)


class VM:
    def __init__(self, args):
        self.log = open("/work/console.txt", "w")
        if os.path.exists("/dev/kvm"):
            args = ["-enable-kvm", "-cpu", "host"] + args
        self.p = pexpect.spawn("qemu-system-x86_64", args, encoding="utf-8", codec_errors="replace", timeout=600)
        self.p.logfile_read = self.log

    def login(self):
        self.p.expect("login:")
        self.p.sendline("linux")
        self.p.expect("assword:")
        self.p.sendline(PASSWORD)
        self.p.expect("# ")
        self.sh("stty -echo; export PS1='# '; dmesg -n 1")

    def sh(self, command, timeout=600):
        self.p.sendline(command + "; echo '<<'END'>>'")
        self.p.expect("<<END>>", timeout=timeout)
        out = self.p.before
        self.p.expect("# ")
        return out

    def cli(self, *commands):
        return self.sh("bgprouter cli " + " ".join("-c '%s'" % c for c in commands))

    def wait(self, what, command, needle, tries=40):
        out = ""
        for _ in range(tries):
            out = self.sh(command)
            if needle in out:
                break
            self.sh("sleep 5")
        check(what, needle in out, out)


def main():
    global PASSWORD
    signing.take_tool("/in/new.upg")
    key, stranger = signing.Key("lab"), signing.Key("stranger")
    shutil.copy("/in/new.upg", "/work/shipped.upg")  # as built, perhaps signed by its builder
    with tarfile.open("/in/new.upg") as t:
        shipped = json.loads(t.extractfile("manifest.json").read())
    variant(shipped["version"], key=key, name="new")
    variant("broken-binary", "binary", key)
    variant("broken-kernel", "kernel", key)
    variant("unsigned")
    variant("foreign", key=stranger)
    variant("older", key=key, built=-86400)
    variant("genuine", key=key, name="changed", after=lambda m: m.update(version="changed"))
    with open("/work/new.upg", "rb") as f:
        whole = f.read()
    with open("/work/cut.upg", "wb") as f:
        f.write(whole[:len(whole) * 2 // 3])
    # the USB stick
    subprocess.run("mkdir -p /work/usb && cp /work/broken-binary.upg /work/usb/ && "
                   "truncate -s 400M /work/usb.img && mkfs.ext4 -q -F -d /work/usb /work/usb.img", shell=True, check=True)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/work")
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    vm = VM(["-m", "1024", "-nographic", "-drive", "file=/in/bgprouter.raw,format=raw,snapshot=on",
             "-device", "qemu-xhci", "-drive", "if=none,id=stick,file=/work/usb.img,format=raw",
             "-device", "usb-storage,drive=stick", "-nic", "user,model=e1000", "-serial", "mon:stdio"])
    vm.login()
    vm.sh("sleep 10")
    vm.cli("configure terminal", "hostname upgtest", "interface GigabitEthernet0/0/0", "ip address dhcp", "end", "write memory")
    PASSWORD = "carried-over"
    vm.sh("echo linux:%s | chpasswd" % PASSWORD)
    vm.wait("the uplink has an address", "ip -4 addr show eth0", "10.0.2.15")

    out = vm.cli("show boot")
    m = re.search(r"Slot a: (\S+)  \[running, default\]", out)
    was = m.group(1) if m else "test-1"  # an image of an older release has its own name
    check("fresh install: slot a runs, slot b is empty (%s)" % was, m and "Slot b: (empty)" in out, out)
    out = vm.cli("install http://10.0.2.2:8000/missing.upg")
    check("a URL that does not exist is refused", "404" in out, out)
    out = vm.cli("show software authenticity")
    before = "be signed" not in out and "No upgrade key" not in out
    print("  ----  the old image is %s signed images" % ("from before" if before else "of a release with"), flush=True)
    if not before:
        vm.cli("install key add " + key.public)
    out = vm.cli("install http://10.0.2.2:8000/new.upg")
    check("install from a URL, signed", "Installed. Version test-2" in out, out)
    out = vm.cli("show boot")
    check("slot b is armed for one boot", "test-2  [boots once at the next reload]" in out, out)

    print("== reload into the new version ==", flush=True)
    vm.p.sendline("printf 'reload\\n\\n' | bgprouter cli")
    vm.login()  # with the changed password
    check("the console password came over", True)
    vm.wait("version test-2 becomes the default", "bgprouter cli -c 'show boot'", "test-2  [running, default]")
    out = vm.cli("show running-config")
    check("the configuration came over", "hostname upgtest" in out and "ip address dhcp" in out, out)
    out = vm.cli("show version")
    check("show version names the image", "System image test-2, running from slot b" in out, out)

    print("== signatures ==", flush=True)
    vm.cli("delete flash:new.upg")
    out = vm.cli("install key add " + key.public, "show software authenticity")
    check("a key can be trusted", "must be signed" in out and key.id + "  trusted   operator" in out, out)
    for name, want in (("unsigned", "the image is not signed"), ("foreign", "signed with key %s, which this router does not trust" % stranger.id),
                       ("changed", "the image was changed after it was signed"), ("older", "before the running one"), ("cut", "damaged")):
        out = vm.cli("install http://10.0.2.2:8000/%s.upg" % name, "delete flash:%s.upg" % name)
        check("refused: " + name, want in out and "Installed" not in out, out)
    out = vm.cli("show boot")
    check("the other slot was not touched", "Slot a: " + was in out and "next reload" not in out, out)

    print("== back to the old release and forward again ==", flush=True)
    out = vm.cli("install previous")
    check("install previous arms the old release", "Version %s boots" % was in out, out)
    vm.p.sendline("reboot")
    vm.login()
    vm.wait("the old release runs again", "bgprouter cli -c 'show boot'", "Slot a: %s  [running, default]" % was)
    vm.cli("install previous")
    vm.p.sendline("reboot")
    vm.login()
    vm.wait("and the new one after it", "bgprouter cli -c 'show boot'", "Slot b: test-2  [running, default]")
    out = vm.cli("show software authenticity")
    check("the key is still trusted", key.id + "  trusted" in out, out)

    print("== a router that cannot run, from a USB stick ==", flush=True)
    out = vm.cli("dir usb:")
    check("dir usb: lists the stick", "broken-binary.upg" in out, out)
    out = vm.cli("install usb:broken-binary.upg")
    check("install from a USB stick", "Installed. Version broken-binary" in out, out)
    vm.p.sendline("reboot")
    vm.login()  # the old system again: the broken one reboots before a login prompt
    vm.wait("the broken version was abandoned", "bgprouter cli -c 'show boot'", "version broken-binary in slot a did not come up")
    out = vm.cli("show boot")
    check("test-2 is still the default", "test-2  [running, default]" in out, out)

    print("== a kernel that does not load ==", flush=True)
    vm.cli("delete flash:broken-binary.upg")
    out = vm.cli("install http://10.0.2.2:8000/broken-kernel.upg")
    check("install the broken kernel", "Installed. Version broken-kernel" in out, out)
    vm.p.sendline("reboot")
    vm.login()
    vm.wait("the boot loader fell back", "bgprouter cli -c 'show boot'", "version broken-kernel in slot a did not come up")

    print("== going back on purpose ==", flush=True)
    vm.cli("delete flash:broken-kernel.upg", "delete flash:new.upg")
    out = vm.cli("copy http://10.0.2.2:8000/new.upg flash:again.upg", "verify flash:again.upg", "install flash:again.upg")
    check("copy, verify and install from flash:", "Verified: the image is intact" in out and "Signed with trusted key " + key.id in out and "Installed. Version test-2" in out, out)
    vm.cli("configure terminal", "hostname changed-later", "end", "write memory")
    vm.p.sendline("reboot")
    vm.login()
    vm.wait("slot a runs test-2", "bgprouter cli -c 'show boot'", "Slot a: test-2  [running, default]")
    out = vm.cli("install previous")
    check("install previous arms the other slot", 'boots at the next "reload"' in out, out)
    vm.cli("configure terminal", "hostname latest", "end", "write memory")
    vm.p.sendline("reboot")
    vm.login()
    vm.wait("back in slot b", "bgprouter cli -c 'show boot'", "Slot b: test-2  [running, default]")
    out = vm.cli("show running-config")
    check("with the configuration as it was last saved", "hostname latest" in out, out)

    print("== overrides ==", flush=True)
    out = vm.cli("delete flash:again.upg", "install key revoke " + key.id, "install http://10.0.2.2:8000/new.upg unverified", "delete flash:new.upg")
    check("a revoked key is refused even then", "which is revoked" in out and "Installed" not in out, out)
    if shipped.get("signatures"):
        out = vm.cli("copy http://10.0.2.2:8000/shipped.upg flash:", "verify flash:shipped.upg", "delete flash:shipped.upg")
        check("the builder's own signature is trusted through the image's key", "(image)" in out and "refuses" not in out, out)
    out = vm.cli("install http://10.0.2.2:8000/unsigned.upg unverified")
    check("an unsigned image installs when told to", "WARNING" in out and "Installed. Version unsigned" in out, out)

    vm.p.sendline("poweroff")
    vm.p.expect(pexpect.EOF)
    print("passed: %d  failed: %d" % (passed, failed))
    return 0 if failed == 0 else 1


sys.exit(main())
