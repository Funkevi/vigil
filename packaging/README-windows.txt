Vigil 0.1.0 for Windows
=======================

Vigil checks npm and PyPI packages for supply-chain attacks before you install them.

Start
-----
Double-click Vigil.exe. Vigil opens in its own window (it uses Microsoft Edge, which is part of Windows).
Close the window to quit. Keep the whole folder together: Vigil.exe needs the _internal folder beside it.

Command line
------------
The same exe is the full command-line tool. In PowerShell or cmd, inside this folder:

    .\Vigil.exe scan npm:lodahs
    .\Vigil.exe scan pypi:requests --json
    .\Vigil.exe project C:\path\to\package-lock.json --fail-on suspicious
    .\Vigil.exe diff npm:axios --from 1.7.8 --to 1.7.9
    .\Vigil.exe --help

Your data
---------
Scan history, caches and the window's settings are kept in the VigilData folder next to Vigil.exe.
Delete that folder to reset Vigil. Nothing is installed elsewhere.

Sandbox (optional)
------------------
Static analysis, typosquat and dependency-confusion checks, threat intel, Sigstore provenance, SBOMs and
reports all work out of the box. Detonating packages in the gVisor sandbox also needs Docker with gVisor:
* Docker on the PATH, or
* a WSL distro with Docker and gVisor: Vigil uses a distro named VigilLab automatically, or set
  VIGIL_WSL_DISTRO=<name>, or set VIGIL_DOCKER to the full docker command.
Then run .\Vigil.exe sandbox build once (it builds the detonation image; check with .\Vigil.exe sandbox check).

Internet access is needed to look packages up on npm, PyPI, OSV and Sigstore.

Source, documentation and benchmark: https://github.com/Funkevi/vigil
License: MIT
