#!/usr/bin/env python3
"""End-to-end test of the installer ISO under QEMU. Runs in the container that
lab/install/vm.sh starts: /in/bgprouter.iso is the installer and /in/new.upg the
upgrade package of the same build, /in/upgrade.pem the key that signed it."""
import base64
import functools
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import threading

import pexpect

ISO, UPG = "/in/bgprouter.iso", "/in/new.upg"
MEMBERS = ("vmlinuz", "initramfs", "rootfs.tar.gz")
KVM = os.path.exists("/dev/kvm")

with tarfile.open(UPG) as t:
    MANIFEST = json.loads(t.extractfile("manifest.json").read())
VERSION = MANIFEST["version"]

passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("  PASS ", name, flush=True)
    else:
        failed += 1
        print("  FAIL ", name, "\n" + detail[-2000:], flush=True)


def signed_message(m):
    """The text the signature covers: signedMessage in upgrade_sign.go."""
    lines = ["bgprouter upgrade package", "format %d" % m["format"], "product %s" % m["product"],
             "version %s" % m["version"], "features %s" % ",".join(sorted(m.get("features", [])))]
    lines += ["file %s %d %s" % (n, f["size"], f["sha256"].lower()) for n, f in sorted(m["files"].items())]
    return ("\n".join(lines) + "\n").encode()


def sign(m):
    """Signs a manifest with the build's key, as vm/mkimage.sh does."""
    with open("/work/msg", "wb") as f:
        f.write(signed_message(m))
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", "/in/upgrade.pem", "-rawin", "-in", "/work/msg",
                    "-out", "/work/sig"], check=True)
    with open("/work/sig", "rb") as f:
        return dict(m, signature=base64.b64encode(f.read()).decode())


def variant(version, broken_kernel=False, signed=True):
    """The upgrade package under another version name, optionally unbootable or unsigned."""
    with tarfile.open(UPG) as t:
        files = {n: t.extractfile(n).read() for n in MEMBERS}
    if broken_kernel:
        files["vmlinuz"] = b"this is not a kernel" * 100
    manifest = dict(MANIFEST, version=version, files={
        n: {"size": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()})
    manifest.pop("signature", None)
    if signed:
        manifest = sign(manifest)
    with tarfile.open("/work/%s.upg" % version, "w", format=tarfile.GNU_FORMAT) as t:
        for name, data in [("manifest.json", json.dumps(manifest).encode())] + [(n, files[n]) for n in MEMBERS]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


class VM:
    def __init__(self, name, args):
        self.log = open("/work/%s.console" % name, "w")
        base = ["-machine", "q35", "-m", "1024", "-nographic", "-serial", "mon:stdio",
                "-nic", "user,model=e1000"]
        if KVM:
            base += ["-enable-kvm", "-cpu", "host"]
        self.p = pexpect.spawn("qemu-system-x86_64", base + args, encoding="utf-8", codec_errors="replace",
                               timeout=300 if KVM else 900)
        self.p.logfile_read = self.log

    def login(self, password="bgprouter"):
        self.p.expect("login:")
        self.p.sendline("linux")
        self.p.expect("assword:")
        self.p.sendline(password)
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

    def wait(self, what, command, needle, tries=60):
        out = ""
        for _ in range(tries):
            out = self.sh(command)
            if needle in out:
                break
            self.sh("sleep 3")
        check(what, needle in out, out)

    def poweroff(self):
        self.p.sendline("poweroff")
        self.p.expect(pexpect.EOF)


def firmware(kind, run):
    if kind == "bios":
        return []
    shutil.copy("/usr/share/OVMF/OVMF_VARS.fd", "/work/%s.vars" % run)
    return ["-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd",
            "-drive", "if=pflash,format=raw,file=/work/%s.vars" % run]


def disk_args(kind, path, bootindex):
    drive = ["-drive", "if=none,id=hd,file=%s,format=raw" % path]
    if kind == "nvme":
        return drive + ["-device", "nvme,drive=hd,serial=bgptest,bootindex=%d" % bootindex]
    return drive + ["-device", "ide-hd,drive=hd,bus=ide.1,bootindex=%d" % bootindex]


def medium_args(kind, run):
    if kind == "cd":
        return ["-drive", "if=none,id=cd,file=%s,media=cdrom,readonly=on" % ISO,
                "-device", "ide-cd,drive=cd,bus=ide.0,bootindex=1"]
    # a writable copy, as written to a stick with dd
    stick = "/work/%s.stick" % run
    shutil.copy(ISO, stick)
    return ["-device", "qemu-xhci", "-drive", "if=none,id=stick,file=%s,format=raw" % stick,
            "-device", "usb-storage,drive=stick,bootindex=1"]


def blank(path, size):
    if os.path.exists(path):
        os.remove(path)
    subprocess.run(["truncate", "-s", size, path], check=True)


def install_run(medium, fw, disk):
    run = "%s-%s-%s" % (medium, fw, disk)
    print("== %s ==" % run, flush=True)
    target = "/work/%s.disk" % run
    blank(target, "6G")
    name = "nvme0n1" if disk == "nvme" else "sd"
    vm = VM(run + "-live", firmware(fw, run) + medium_args(medium, run) + disk_args(disk, target, 2))
    vm.p.expect("installer \\(live system\\)")
    vm.login()
    out = vm.sh("rc-service bgprouter status")
    check(run + ": the live system runs, the router does not", "status: stopped" in out, out)
    out = vm.sh("echo BOOT=$(cat /etc/bgprouter-live); cat /proc/mounts")
    boot = out.split("BOOT=")[1].split()[0]
    mounted = [w[0] for w in (l.split() for l in out.splitlines()) if w and w[0].startswith("/dev/")]
    check(run + ": only the boot medium is mounted", all(w in ("/dev/" + boot, "/dev/loop0") for w in mounted), out)
    if disk == "sata":
        # a USB stick is also an sd disk
        name = vm.sh("for d in /sys/block/sd*; do case $(cat /etc/bgprouter-live) in ${d##*/}*) ;; *) echo DISK=${d##*/};; esac; done")
        name = name.split("DISK=")[1].split()[0]
    vm.sh("""sed -i 's/"hostname": "bgprouter"/"hostname": "installed"/' /etc/bgprouter/config.json""")
    vm.sh("echo linux:carried-over | chpasswd")
    if medium == "cd" and fw == "bios":  # once interactively
        vm.p.sendline("bgprouter system install")
        vm.p.expect("Disk to install to")
        listing = vm.p.before
        check(run + ": the disks are listed with size and bus", name in listing and "6.4 GB" in listing and ("nvme" if disk == "nvme" else "sata") in listing, listing)
        vm.p.sendline(name)
        vm.p.expect("Type %s to continue" % name)
        vm.p.sendline(name)
        vm.p.expect("# ", timeout=600)
        out = vm.p.before
    else:
        out = vm.sh("bgprouter system install %s --yes" % name)
    check(run + ": install", "Installed version %s on %s" % (VERSION, name) in out, out)
    if "Installed version" not in out:
        vm.p.terminate(force=True)
        return
    vm.poweroff()

    vm = VM(run, firmware(fw, run) + disk_args(disk, target, 1))
    vm.login("carried-over")
    check(run + ": the installed disk boots, with the live system's password", True)
    vm.wait(run + ": the router started", "rc-service bgprouter status", "status: started")
    vm.wait(run + ": show version names the image", "bgprouter cli -c 'show version'",
            "System image %s, running from slot a" % VERSION)
    out = vm.cli("show version")
    check(run + ": the expected commit", os.environ.get("EXPECT", "") in out, out)
    out = vm.cli("show running-config")
    check(run + ": the configuration came over", "hostname installed" in out, out)
    out = vm.sh("cat /proc/cmdline; grep -E ' / | /boot ' /proc/mounts; df -m /")
    check(run + ": root is named by UUID, /boot is mounted", "root=UUID=" in out and " /boot vfat" in out, out)
    check(run + ": the slots grew to fill the disk", any(w.isdigit() and int(w) > 2000 for w in out.split()), out)

    print("  -- upgrade", flush=True)
    vm.wait(run + ": the management address", "bgprouter cli -c 'configure terminal' -c 'interface GigabitEthernet0/0/0' "
            "-c 'ip address dhcp' -c end -c 'write memory'; ip -4 addr show eth0", "10.0.2.15")
    out = vm.cli("install http://10.0.2.2:8000/unsigned.upg")
    check(run + ": an unsigned package is refused", "not signed" in out and "Installed" not in out, out)
    out = vm.cli("delete flash:unsigned.upg", "install http://10.0.2.2:8000/upgraded.upg")
    check(run + ": install the upgrade package", "Installed. Version upgraded" in out, out)
    vm.p.sendline("printf 'reload\\n\\n' | bgprouter cli")
    vm.login("carried-over")
    vm.wait(run + ": the other slot boots and becomes the default", "bgprouter cli -c 'show boot'",
            "Slot b: upgraded  [running, default]", 100)
    out = vm.cli("show running-config")
    check(run + ": with its configuration", "hostname installed" in out, out)

    print("  -- a kernel that does not load", flush=True)
    out = vm.cli("delete flash:upgraded.upg", "install http://10.0.2.2:8000/broken.upg")
    check(run + ": install the broken kernel", "Installed. Version broken" in out, out)
    vm.p.sendline("reboot")
    vm.login("carried-over")
    vm.wait(run + ": the boot loader fell back", "bgprouter cli -c 'show boot'",
            "version broken in slot a did not come up")
    out = vm.cli("show boot")
    check(run + ": the upgraded slot still runs", "Slot b: upgraded  [running, default]" in out, out)
    vm.poweroff()
    os.remove(target)


def refusals():
    print("== refusals ==", flush=True)
    vm = VM("no-disk", medium_args("cd", "no-disk"))
    vm.login()
    out = vm.sh("bgprouter system install")
    check("no target disk", "no disk to install to" in out, out)
    vm.poweroff()

    small = "/work/small.disk"
    blank(small, "1G")
    vm = VM("small", medium_args("usb", "small") + disk_args("sata", small, 2))
    vm.login()
    boot = vm.sh("echo BOOT=$(cat /etc/bgprouter-live)").split("BOOT=")[1].split()[0].rstrip("0123456789")
    other = vm.sh("for d in /sys/block/sd*; do [ ${d##*/} = %s ] || echo DISK=${d##*/}; done" % boot)
    other = other.split("DISK=")[1].split()[0]
    out = vm.sh("bgprouter system install %s --yes" % boot)
    check("the boot medium is refused", "booted from it" in out, out)
    out = vm.sh("bgprouter system install %s --yes" % other)
    check("a disk that is too small is refused", "too small" in out, out)
    out = vm.sh("bgprouter system install")
    check("neither is offered", "no disk to install to" in out and "too small" in out and "booted from it" in out, out)
    vm.poweroff()
    with open(small, "rb") as f:
        check("the refused disk was not written", f.read(1 << 20) == bytes(1 << 20))


def main():
    runs = sys.argv[1:] or ["refusals"] + ["%s-%s-%s" % (m, f, d) for m in ("cd", "usb") for f in ("bios", "uefi")
                                           for d in ("sata", "nvme")]
    print("version %s, %s" % (VERSION, "KVM" if KVM else "no KVM (slow)"), flush=True)
    variant("upgraded")
    variant("broken", broken_kernel=True)
    variant("unsigned", signed=False)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/work")
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), handler)
    server.RequestHandlerClass.log_message = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for run in runs:
        try:
            refusals() if run == "refusals" else install_run(*run.split("-"))
        except (pexpect.EOF, pexpect.TIMEOUT) as e:
            check(run + ": " + type(e).__name__, False, "")
            logs = sorted((p for p in os.listdir("/work") if p.endswith(".console")),
                          key=lambda p: os.path.getmtime("/work/" + p))
            print("--- console %s\n%s" % (logs[-1], open("/work/" + logs[-1]).read()[-4000:]), flush=True)
    print("passed: %d  failed: %d" % (passed, failed))
    return 0 if failed == 0 else 1


sys.exit(main())
