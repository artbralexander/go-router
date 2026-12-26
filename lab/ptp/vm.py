#!/usr/bin/env python3
"""PTP between two virtual machines (started by lab/ptp/vm.sh).

    a (HW 192.0.2.1, SW 198.51.100.1) === b (HW 192.0.2.2, SW 198.51.100.2)

HW is QEMU's igb, with a clock of its own; SW is virtio, with software time stamps only.
a has the right time. b starts an hour off. The judge is ptp4l in domain 99 over Ethernet on
SW, which only measures: PTP itself runs in domain 0. Software stamps of two machines on one
host are good to some ten microseconds; every limit here leaves room for a busy host."""
import os
import re
import sys
import time

import pexpect

KVM = os.path.exists("/dev/kvm")
passed = failed = 0


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("  PASS ", name, detail if len(detail) < 80 else "", flush=True)
    else:
        failed += 1
        print("  FAIL ", name, "\n" + detail[-3500:], flush=True)
    return ok


class VM:
    def __init__(self, name, n, mode):
        self.name = name
        nets = []
        for i, model in enumerate(("igb", "virtio-net-pci")):
            port = 12340 + i
            peer = "listen=127.0.0.1:%d" % port if mode == "listen" else "connect=127.0.0.1:%d" % port
            nets += ["-netdev", "socket,id=n%d,%s" % (i, peer),
                     "-device", "%s,netdev=n%d,mac=52:54:00:00:%02x:%02x" % (model, i, i, n)]
        self.p = pexpect.spawn("qemu-system-x86_64", [
            "-machine", "q35", "-m", "1024", "-smp", "2", "-nographic", "-serial", "mon:stdio",
            "-drive", "file=/work/out/bgprouter.raw,format=raw,snapshot=on",
            "-drive", "file=/work/data.img,format=raw,if=virtio,snapshot=on"] + nets +
            (["-enable-kvm", "-cpu", "host"] if KVM else []),
            encoding="utf-8", codec_errors="replace", timeout=300 if KVM else 900)
        self.p.logfile_read = open("/work/%s.console" % name, "w")

    def login(self):
        self.p.expect("login:")
        self.p.sendline("linux")
        self.p.expect("assword:")
        self.p.sendline("bgprouter")
        self.p.expect("# ")
        self.p.sendline("stty -echo cols 250; export PS1='# '; dmesg -n 1; echo REA''DY")
        self.p.expect("READY")
        self.p.expect("# ")

    def sh(self, command, timeout=120):
        self.p.sendline(command + "; echo E''ND=$?")
        self.p.expect(r"END=(\d+)", timeout=timeout)
        out = self.p.before.replace("\r", "")
        self.p.expect("# ")
        return out

    def cli(self, *commands):
        return self.sh("bgprouter cli " + " ".join("-c '%s'" % c for c in commands))

    def conf(self, *lines):
        return self.sh("printf '%s\\n' 'configure terminal' " + " ".join("'%s'" % x for x in lines) + " end | bgprouter cli")


def wait(name, secs, probe):
    end, out = time.monotonic() + secs, ""
    start = time.monotonic()
    while time.monotonic() < end:
        ok, out = probe()
        if ok:
            return check(name, True, "(%.0f s)" % (time.monotonic() - start))
        time.sleep(2)
    return check(name, False, out)


def shows(vm, command, text):
    def probe():
        out = vm.cli(command)
        return re.search(text, out, re.M) is not None, out
    return probe


# Guests of a loaded machine get and send packets milliseconds late. How exact the servo is, the
# simulation in ptp_sim_test.go checks; this is about the kernel and the steps.
SOFT = 3_000_000


def apart():
    """b's clock minus a's in ns, by ptp4l: the median of its last measurements."""
    out = b.sh("echo NOW=$(cut -d' ' -f1 /proc/uptime)=; grep -a 'master offset' /mnt/tmp/judge.log | tail -9")
    now, last = re.search(r"NOW=([\d.]+)=", out), re.findall(r"ptp4l\[([\d.]+)\]", out)
    if not now or not last or float(now.group(1)) - float(last[-1]) > 5:
        return None  # it measures nothing at present
    v = sorted(int(x) for x in re.findall(r"master offset +(-?\d+)", out))
    return v[len(v) // 2] if len(v) >= 5 else None


def near(limit):
    def probe():
        v = apart()
        return v is not None and abs(v) < limit, "%s ns, want at most %d\n" % (v, limit) + b.sh("tail -25 /mnt/tmp/judge.log") + b.cli("show ptp clock running")
    return probe


a, b = VM("a", 1, "listen"), None
time.sleep(1)
b = VM("b", 2, "connect")
for vm in (a, b):
    vm.login()
    vm.sh("mkdir -p /mnt && mount /dev/vda /mnt && for d in proc sys dev; do mount --rbind /$d /mnt/$d; done; mount -t tmpfs t /mnt/tmp; mount -t tmpfs t /mnt/run")
for vm in (a, b):  # the login prompt may come before the router is up
    for _ in range(60):
        out = vm.cli("show version")
        if "cannot reach" not in out:
            break
        time.sleep(2)
    else:
        sys.exit("INFRASTRUCTURE: the router of %s does not start: %s" % (vm.name, out))
names = a.sh("for i in /sys/class/net/eth*; do echo CARD=${i##*/}=$(cat $i/address)=; done")
HW = re.search(r"CARD=(eth\d)=52:54:00:00:00:", names).group(1)
SW = re.search(r"CARD=(eth\d)=52:54:00:00:01:", names).group(1)
print("== the machines ==\n" + a.sh("uname -r; ls /dev/ptp*; for i in eth0 eth1; do chroot /mnt ethtool -T $i | head -20; done"), flush=True)
b.sh("date -s @$(($(date +%s) - 3600))")
for vm, n in ((a, 1), (b, 2)):
    out = vm.conf("interface " + HW, "no ip address", "ip address 192.0.2.%d 255.255.255.0" % n, "no shutdown", "exit",
                  "interface " + SW, "ip address 198.51.100.%d 255.255.255.0" % n, "no shutdown", "exit")
    print(out, flush=True)
for vm, n in ((a, 1), (b, 2)):  # sessions that a step of the clock must not touch
    # both boot with the router ID of the image, with which they would be no OSPF neighbors
    vm.conf("router ospf 1", "router-id 192.0.2.%d" % n, "exit", "interface " + HW, "ip ospf 1 area 0", "ip ospf bfd", "exit", "router bgp %d" % (65000 + n),
            "neighbor 192.0.2.%d remote-as %d" % (3 - n, 65003 - n), "neighbor 192.0.2.%d timers 1 3" % (3 - n), "neighbor 192.0.2.%d fall-over bfd" % (3 - n), "exit")
judge = "[global]\ndomainNumber 99\nnetwork_transport L2\nlogSyncInterval -2\nlogMinDelayReqInterval -2\nlogAnnounceInterval -1\nsummary_interval -4\n"
for vm, extra in ((a, "serverOnly 1"), (b, "clientOnly 1")):
    vm.sh("printf '%s' > /mnt/tmp/judge.cfg" % (judge + extra).replace("\n", "\\n"))
    vm.sh("{ chroot /mnt ptp4l -S -m -q -i %s -f /tmp/judge.cfg --free_running 1 </dev/null >/mnt/tmp/judge.log 2>&1 & }" % SW)

FAST = ["sync interval -3", "announce interval -1", "delay-req interval -3"]


def software():
    print("== software time stamps ==", flush=True)
    wait("a BGP session with BFD", 90, shows(b, "show bfd peers brief", r"192\.0\.2\.1 .*[Uu]p"))
    wait("... is up", 90, lambda: (lambda o: ("Established" in o, o))(b.cli("show ip bgp neighbors")))
    wait("an OSPF neighbor", 120, shows(b, "show ip ospf neighbor", "FULL"))
    down = "grep -acE 'session down|adjacency lost|neighbor down|bfd.*down' /var/log/bgprouter* /var/log/messages 2>/dev/null; bgprouter cli -c 'show logging' | grep -aiE 'session down|neighbor.*down|bfd.*down'"
    before = b.sh(down)
    a.conf("ptp clock ordinary domain 0", "priority1 10", "clock-port M master", "transport ipv4 multicast interface " + SW, *FAST)
    b.conf("ptp clock ordinary domain 0", "time-properties persist 100", "clock-port S slave", "transport ipv4 multicast interface " + SW, *FAST)
    wait("the judge measures the hour", 60, lambda: ((apart() or 0) < -3590e9, str(apart()) + b.sh("tail -20 /mnt/tmp/judge.log")))
    wait("b measures it too", 60, shows(b, "show ptp clock running", r"Offset from master: -\d+h?.*"))
    check("and does not set the clock", (apart() or 0) < -3590e9, str(apart()))
    b.conf("clock protocol ptp")
    wait("with \"clock protocol ptp\" it follows", 120, shows(b, "show ptp clock running", "PHASE_ALIGNED"))
    wait("the clocks agree", 90, near(SOFT))
    time.sleep(20)
    print(b.sh("grep -a 'master offset' /mnt/tmp/judge.log | tail -12") + b.cli("show ptp clock running"), flush=True)
    check("it stepped once", re.search(r"^system \* .* ppm +1 +0\s*$", b.cli("show ptp clock running"), re.M) is not None, b.cli("show ptp clock running"))
    check("the clock's source is PTP", "PTP" in b.cli("show clock detail"), b.cli("show clock detail"))
    check("\"clock set\" is refused", re.search("PTP", b.cli("clock set 12:00:00 1 January 2026")) is not None, "")

    print("== a master that jumps ==", flush=True)
    a.sh("date -s @$(($(date +%s) + 600))")
    wait("b does not follow it", 60, shows(b, "show ptp clock running", "not followed"))
    wait("its time stays", 20, lambda: ((apart() or 0) < -590e9, str(apart())))
    time.sleep(10)
    check("... also later", (apart() or 0) < -590e9, str(apart()))
    b.cli("ptp clock step")
    time.sleep(5)  # apart() looks at the last 20 seconds
    wait("until the operator accepts it", 60, near(SOFT))
    a.sh("date -s @$(($(date +%s) - 600))")
    wait("the same backwards", 60, shows(b, "show ptp clock running", "not followed"))
    wait("its time stays then too", 20, lambda: ((apart() or 0) > 590e9, str(apart())))
    b.cli("ptp clock step")
    time.sleep(5)
    wait("accepted", 60, near(SOFT))
    after = b.sh(down)
    check("no session of BGP, BFD or OSPF ended at any of these steps", before == after, before + "\n--- after\n" + after)

    print("== the master goes ==", flush=True)
    time.sleep(240)  # until it knows the frequency of its clock (ptpServoSW)
    a.conf("no ptp clock")
    wait("holdover", 60, shows(b, "show ptp clock running", "HOLDOVER"))
    time.sleep(60)
    v = apart()
    check("one minute on its own", v is not None and abs(v) < 3 * SOFT, "%s ns" % v)

    print("== NTP and PTP ==", flush=True)
    a.conf("access-list 99 permit any", "ntp access-group serve-only 99", "ntp master 5", "interface " + SW, "exit")
    b.conf("ntp server 198.51.100.1")
    wait("NTP takes over", 300, shows(b, "show ntp status", r"Clock is synchronized, .*198\.51\.100\.1"))
    wait("the clocks agree", 180, near(10_000_000))
    a.conf("ptp clock ordinary domain 0", "priority1 10", "clock-port M master", "transport ipv4 multicast interface " + SW, *FAST)
    wait("PTP takes the clock back", 120, shows(b, "show ptp clock running", "System clock: set by PTP"))
    wait("the clocks agree", 180, near(SOFT))
    check("NTP says so", re.search("PTP", b.cli("show ntp status")) is not None, b.cli("show ntp status"))
    a.conf("no ptp clock", "no ntp master", "no ntp access-group")
    b.conf("no ptp clock", "no ntp server 198.51.100.1")


def linuxptp(minor):
    """What the cards can do without bgprouter: ptp4l on both, with messages of PTP 2.0 or 2.1."""
    for vm, extra in ((a, "serverOnly 1"), (b, "clientOnly 1")):
        cfg = "[global]\ndomainNumber 7\nptp_minor_version %d\nnetwork_transport L2\ntime_stamping hardware\nlogSyncInterval -3\nlogMinDelayReqInterval -3\nlogAnnounceInterval -1\nsummary_interval -4\n" % minor
        vm.sh("printf '%s' > /mnt/tmp/hw.cfg" % (cfg + extra).replace("\n", "\\n"))
        vm.sh("{ chroot /mnt ptp4l -m -q -i %s -f /tmp/hw.cfg --free_running 1 --uds_address /tmp/hw-uds --uds_ro_address /tmp/hw-uds-ro </dev/null >/mnt/tmp/hw.log 2>&1 & echo $! >/tmp/hw.pid; }" % HW)
    time.sleep(15)
    out = b.sh("tail -25 /mnt/tmp/hw.log")
    for vm in (a, b):
        vm.sh("pkill -f hw.cfg")
        vm.sh("chroot /mnt hwstamp_ctl -i %s -t 0 -r 0" % HW)
    able = "master offset" in out
    print("-- linuxptp with the cards, PTP 2.%d: %s\n%s" % (minor, "it measures" if able else "it measures nothing", "\n".join(out.splitlines()[-4:])), flush=True)
    return able


if os.environ.get("PTP_PART") != "hw":
    software()

print("== the clock of the network card ==", flush=True)
hw = re.search("/dev/ptp0", a.sh("ls /dev/ptp0")) is not None
check("the machines have one", hw, a.sh("ls -l /dev/ptp*; dmesg | grep -i igb"))
out = a.sh("PTP_CARD=%s /mnt/ptp.test -test.v -test.run TestPTPCard" % HW)
check("its clock can be read, stepped and tuned, and it stamps what is sent", "--- PASS: TestPTPCard" in out, out)
able = linuxptp(0) and linuxptp(1)
a.conf("ptp clock ordinary domain 0", "priority1 10", "clock-port M master", "transport ethernet multicast interface " + HW, *FAST)
b.conf("ptp clock ordinary domain 0", "clock-port S slave", "transport ethernet multicast interface " + HW, *FAST)
b.conf("clock protocol ptp")
if able:
    wait("time stamps of the card", 60, shows(b, "show ptp clock running", r"hardware \(ptp0\)"))
    wait("b's card follows", 120, shows(b, "show ptp clock running", r"^ptp0 \* +PHASE_ALIGNED"))
    wait("b's system clock follows its card", 120, shows(b, "show ptp clock running", r"^system +PHASE_ALIGNED"))
    wait("the clocks agree", 90, near(200_000))
else:  # the igb of the QEMU of 2026 gives no time stamps of received packets
    print("  SKIP  following with time stamps of the card: linuxptp cannot do it with these cards either", flush=True)
    wait("a card without time stamps of received messages is not used", 60, shows(b, "show ptp clock running", "the card gives no time stamps of received messages"))
    wait("b follows with software time stamps", 180, shows(b, "show ptp clock running", r"^system \* +(PHASE_ALIGNED|FREQ_LOCKED)"))
    wait("the clocks agree", 90, near(SOFT))
print(b.cli("show ptp clock running"), flush=True)
b.conf("no ptp clock")
wait("the card's time stamps are off again", 20, lambda: (lambda o: ("tx_type 0" in o or "TX_OFF" in o or "off" in o.lower() or "rx_filter 0" in o, o))(b.sh("chroot /mnt hwstamp_ctl -i %s 2>&1" % HW)))
for vm in (a, b):
    out = vm.sh("grep -aE 'panic|level=ERROR' /var/log/bgprouter* /var/log/messages | tail -20")
    check("%s: no errors in the log" % vm.name, not re.search("panic|level=ERROR", out), out)
    vm.p.sendline("poweroff")
print("passed: %d  failed: %d" % (passed, failed), flush=True)
time.sleep(2)
sys.exit(1 if failed else 0)
