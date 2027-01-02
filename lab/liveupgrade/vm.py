#!/usr/bin/env python3
"""Updates of the router and its kernel under traffic. Runs in the container that
lab/liveupgrade/vm.sh starts: /in/bgprouter.raw is the installed system, /in/new.upg an
upgrade package (its version is renamed here) and /in/patch.klp a kernel live patch."""
import functools
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time

import pexpect

import signing

MEMBERS = ("vmlinuz", "initramfs", "rootfs.tar.gz")
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    passed, failed = passed + bool(ok), failed + (not ok)
    print("  %s  %s" % ("PASS" if ok else "FAIL", name) + ("" if ok else "\n" + detail[-1500:]), flush=True)


def run(cmd):
    subprocess.run(cmd, shell=True, check=True)


def variant(version, key, broken=""):
    with tarfile.open("/in/new.upg") as t:
        files = {n: t.extractfile(n).read() for n in MEMBERS}
        manifest = json.loads(t.extractfile("manifest.json").read())
    if broken == "initramfs":  # the kernel starts, finds no root file system and panics
        files["initramfs"] = b"nothing of use" * 100
    if broken in ("binary", "other"):  # "other" runs like the original and is another file
        script, out = b"#!/bin/sh\nexit 1\n", io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(files["rootfs.tar.gz"])) as old, \
                tarfile.open(fileobj=out, mode="w:gz", compresslevel=1, format=tarfile.GNU_FORMAT) as new:
            for m in old:
                data = old.extractfile(m) if m.isreg() else None
                if m.name.endswith("usr/local/bin/bgprouter"):
                    if broken == "other":
                        script = data.read() + b"another build"
                    m.size, data = len(script), io.BytesIO(script)
                new.addfile(m, data)
        files["rootfs.tar.gz"] = out.getvalue()
    manifest.pop("signatures", None)
    manifest["version"] = version
    manifest["files"] = {n: {"size": len(b), "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()}
    path = "/work/%s.upg" % version
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as t:
        for name, data in [("manifest.json", json.dumps(manifest).encode())] + [(n, files[n]) for n in MEMBERS]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    key.sign(path)


class Ping:
    """Counts what is lost from one host to the other, every 10 ms."""

    def __enter__(self):
        self.p = subprocess.Popen("exec ip netns exec h1 ping -D -n -i 0.01 10.1.2.2", shell=True, stdout=subprocess.PIPE, text=True)
        self.seen, self.t = [], threading.Thread(target=self.read)
        self.t.start()
        time.sleep(1)
        return self

    def read(self):
        for line in self.p.stdout:
            m = re.match(r"\[([\d.]+)\].*icmp_seq=(\d+)", line)
            if m and "bytes from" in line:
                self.seen.append((float(m[1]), int(m[2])))

    def back(self, within):
        """Waits until packets come through again after a gap."""
        end = time.time() + within
        while time.time() < end:
            if self.seen and time.time() - self.seen[-1][0] < 0.5 and any(b[0] - a[0] > 0.9 for a, b in zip(self.seen, self.seen[1:])):
                return time.sleep(2)
            time.sleep(0.2)

    def __exit__(self, *_):
        time.sleep(1)
        self.p.send_signal(2)
        self.t.join()
        s = self.seen
        self.lost = s[-1][1] - s[0][1] + 1 - len({q for _, q in s}) if s else -1
        self.gap = max((b[0] - a[0] for a, b in zip(s, s[1:])), default=-1)
        self.sent = s[-1][1] if s else 0

    def text(self):
        return "%d of %d lost, longest gap %d ms" % (self.lost, self.sent, self.gap * 1000)


class VM:
    def __init__(self, args):
        if os.path.exists("/dev/kvm"):
            args = ["-enable-kvm", "-cpu", "host"] + args
        self.p = pexpect.spawn("qemu-system-x86_64", args, encoding="utf-8", codec_errors="replace", timeout=300)
        self.p.logfile_read = open("/work/console.txt", "w")

    def login(self):
        self.p.expect("login:")
        self.p.sendline("linux")
        self.p.expect("assword:")
        self.p.sendline("bgprouter")
        self.p.expect("# ")
        self.sh("stty -echo; export PS1='# '; dmesg -n 1")

    def sh(self, command, timeout=300):
        self.p.sendline(command + "; echo '<<'END'>>'")
        self.p.expect("<<END>>", timeout=timeout)
        out = self.p.before
        self.p.expect("# ")
        return out

    def cli(self, *commands):
        return self.sh("bgprouter cli " + " ".join("-c '%s'" % c for c in commands))

    def wait(self, what, command, needle, seconds=60):
        out, end = "", time.time() + seconds
        while time.time() < end:
            out = self.sh(command)
            if needle in out:
                break
            time.sleep(1)
        check(what, needle in out, out)


def main():
    for i in (1, 2):
        run("ip netns add h{0}; ip tuntap add t{0} mode tap; ip link add v{0} type veth peer name e netns h{0}; ip link add b{0} type bridge;"
            "ip link set t{0} master b{0} up; ip link set v{0} master b{0} up; ip link set b{0} up;"
            "ip -n h{0} addr add 10.1.{0}.2/24 dev e; ip -n h{0} link set e up; ip -n h{0} route add default via 10.1.{0}.1".format(i))
    signing.take_tool("/in/new.upg")
    key, stranger = signing.Key("lab"), signing.Key("stranger")
    variant("next", key)
    variant("panics", key, "initramfs")
    variant("broken", key, "binary")
    variant("later", key, "other")
    shutil.copy("/in/patch.klp", "/work/unsigned.klp")
    for k, name in ((key, "fix"), (stranger, "foreign")):
        shutil.copy("/in/patch.klp", "/work/%s.klp" % name)
        k.sign("/work/%s.klp" % name)
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 8000), functools.partial(http.server.SimpleHTTPRequestHandler, directory="/work"))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    vm = VM(["-m", "1024", "-smp", "2", "-nographic", "-serial", "mon:stdio", "-drive", "file=/in/bgprouter.raw,format=raw,snapshot=on",
             "-nic", "user,model=virtio-net-pci", "-nic", "tap,ifname=t1,script=no,downscript=no,model=virtio-net-pci,mac=52:54:00:00:01:01",
             "-nic", "tap,ifname=t2,script=no,downscript=no,model=virtio-net-pci,mac=52:54:00:00:01:02"])
    vm.login()
    vm.cli("configure terminal", "hostname liveup", "interface GigabitEthernet0/0/0", "ip address dhcp",
           "interface GigabitEthernet0/0/1", "ip address 10.1.1.1 255.255.255.0",
           "interface GigabitEthernet0/0/2", "ip address 10.1.2.1 255.255.255.0", "end", "write memory")
    vm.wait("the uplink has an address", "ip -4 addr show eth0", "10.0.2.15")
    old = re.search(r"Slot a: (\S+)", vm.cli("show boot"))[1]
    url = "http://10.0.2.2:8000/"

    print("== a kernel live patch ==", flush=True)
    vm.cli("install key add " + key.public)
    for name, want in (("unsigned", "not signed"), ("foreign", "does not trust"), ("next.upg", "system image")):
        out = vm.cli("install patch %s%s" % (url, name if "." in name else name + ".klp"))
        check("refused: " + name, want in out and "live patched" not in vm.sh("cat /proc/version"), out)
    vm.cli("delete flash:next.upg")
    with Ping() as p:
        out = vm.cli("install patch %sfix.klp" % url, "show install patch")
        time.sleep(3)
    check("the patch is active", "active, on trial" in out and "live patched" in vm.sh("cat /proc/version"), out)
    check("live patch: " + p.text(), p.lost == 0)
    vm.wait("it is proven after two minutes", "bgprouter cli -c 'show install patch'", "kept for later starts", 150)

    print("== another version of the router ==", flush=True)
    vm.cli("install %sbroken.upg" % url)
    pid = vm.sh("pidof bgprouter")
    with Ping() as p:
        out = vm.cli("reload live")
    check("a version that cannot run does not take over", "Took over" not in out and vm.sh("pidof bgprouter") == pid, out)
    check("and costs nothing: " + p.text(), p.lost == 0)
    vm.p.sendline("reboot")
    for _ in range(2):  # into the trial, which offers a login too, and out of it by itself
        vm.p.expect("reboot: Restarting system", timeout=600)
    vm.login()
    vm.wait("the old version is still the default", "bgprouter cli -c 'show boot'", "did not come up", 90)
    vm.wait("the patch is there after a restart", "cat /proc/version", "live patched")
    vm.cli("delete flash:broken.upg")
    out = vm.cli("install %snext.upg" % url)
    check("the next version is installed", "Installed. Version next" in out, out)
    with Ping() as p:
        out = vm.cli("reload live")
        time.sleep(5)
    check("it took over", "Took over from" in out, out)
    check("reload live: " + p.text(), p.lost == 0)
    vm.wait("and is accepted", "bgprouter cli -c 'show reload live'", "State:           accepted", 150)
    vm.wait("the patch stayed", "bgprouter cli -c 'show install patch'", "active, kept")

    print("== the next version without a restart in between, and back ==", flush=True)
    program = "md5sum /usr/local/bin/bgprouter"
    first = vm.sh(program)
    vm.cli("delete flash:next.upg")
    out = vm.cli("install %slater.upg" % url, "show boot")
    check("it replaces the one that waits for its first boot", "Installed. Version later" in out and "Version next, which waited" in out
          and "Slot b: later  [boots once at the next reload]" in out, out)
    with Ping() as p:
        vm.cli("reload live")
        time.sleep(3)  # until then the old process may answer
        vm.wait("it is accepted", "bgprouter cli -c 'show reload live'", "State:           accepted", 150)
    check("no packet is lost: " + p.text(), p.lost == 0)
    later = vm.sh(program)
    check("it is installed in the running slot", later != first and ".image" in vm.sh("ls /usr/local/bin"), later)
    out = vm.cli("install previous", "show boot")
    check("install previous goes back to the router before", "goes back to version" in out and "boots once" not in out, out)
    with Ping() as p:
        vm.cli("reload live")
        time.sleep(3)  # until then the old process may answer
        vm.wait("the one before is accepted", "bgprouter cli -c 'show reload live'", "State:           accepted", 150)
    check("no packet is lost: " + p.text(), p.lost == 0)
    check("it is the program from before", vm.sh(program) == first and "goes back" not in vm.cli("show boot"))
    vm.cli("delete flash:later.upg")
    out = vm.cli("install %snext.upg" % url, "install previous", "show boot", "install previous", "show boot")
    check("a version that waits can be cancelled and chosen again", "does not boot any more" in out and out.count("boots once") == 1, out)

    print("== another kernel ==", flush=True)
    with Ping() as p:
        vm.p.sendline("printf 'reload fast\\n\\n' | bgprouter cli")
        p.back(180)
    vm.login()
    fast = p.gap
    check("reload fast: " + p.text(), 0 < fast < 60)
    vm.wait("slot b runs and becomes the default", "bgprouter cli -c 'show boot'", "Slot b: next  [running, default]", 120)
    out = vm.sh("dmesg | grep -iE 'recovery|not properly unmounted|orphan'")
    check("the file systems were closed cleanly", "recover" not in out and "properly" not in out, out)
    vm.wait("the patch is loaded into the new kernel", "cat /proc/version", "live patched")
    with Ping() as p:
        vm.p.sendline("reboot")
        p.back(180)
    vm.login()
    print("  ----  for comparison, reload: " + p.text(), flush=True)
    check("reload fast is faster than reload", fast < p.gap)

    print("== a kernel that does not come up ==", flush=True)
    vm.cli("delete flash:next.upg")
    out = vm.cli("install %spanics.upg" % url)
    check("it is installed", "Installed. Version panics" in out, out)
    vm.p.sendline("printf 'reload fast\\n\\n' | bgprouter cli")
    vm.login()
    vm.wait("the router returns to the version before", "bgprouter cli -c 'show boot'", "version panics in slot a did not come up", 120)

    print("== without the patch ==", flush=True)
    name = re.search(r"Patch (\S+):", vm.cli("show install patch"))[1]
    with Ping() as p:
        out = vm.cli("install patch remove " + name)
    check("the patch is gone", "out of the running kernel" in out and "live patched" not in vm.sh("cat /proc/version"), out)
    check("removing it: " + p.text(), p.lost == 0)

    vm.p.sendline("poweroff")
    vm.p.expect(pexpect.EOF)
    print("(installed: %s)\npassed: %d  failed: %d" % (old, passed, failed))
    return failed > 0


sys.exit(main())
