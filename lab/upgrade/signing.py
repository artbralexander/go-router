"""Throwaway signing keys for the upgrade and installer labs, made as docs/upgrades.md says.
Signs with the router binary of the package under test."""
import hashlib
import io
import os
import subprocess
import tarfile

TOOL = "/work/bgprouter-tool"


class Key:
    def __init__(self, name):
        self.file = "/work/%s.pem" % name
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.file], check=True, stderr=subprocess.DEVNULL)
        pem = subprocess.run(["openssl", "pkey", "-in", self.file, "-pubout"], check=True, capture_output=True, text=True).stdout
        self.public = pem.splitlines()[1]  # the one base64 line, what "key add" takes
        der = subprocess.run(["openssl", "pkey", "-in", self.file, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        self.id = hashlib.sha256(der[-32:]).hexdigest()[:16]

    def sign(self, package):
        subprocess.run([TOOL, "system", "sign-image", "--key", self.file, package], check=True)


def take_tool(package):
    """The router binary out of a package's root file system."""
    with tarfile.open(package) as t:
        root = t.extractfile("rootfs.tar.gz").read()
    with tarfile.open(fileobj=io.BytesIO(root), mode="r:gz") as t:
        with open(TOOL, "wb") as f:
            f.write(t.extractfile("./usr/local/bin/bgprouter").read())
    os.chmod(TOOL, 0o755)
