"""Build the extension with a local JDK 21. Downloads checksum-pinned build inputs."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEPS = {
    "montoya-api-2026.7.jar": (
        "net/portswigger/burp/extensions/montoya-api/2026.7/",
        "cb852b7b883290fcc1d21b13d80fa10f5b13a0f57335d710d2b1e5956ecb2a94",
    ),
    "gson-2.13.2.jar": (
        "com/google/code/gson/gson/2.13.2/",
        "dd0ce1b55a3ed2080cb70f9c655850cda86c206862310009dcb5e5c95265a5e0",
    ),
}


def build():
    deps = ROOT / ".deps"
    deps.mkdir(exist_ok=True)
    for name, (url, digest) in DEPS.items():
        path = deps / name
        if not path.exists():
            urllib.request.urlretrieve(
                "https://repo.maven.apache.org/maven2/" + url + name, path
            )
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise RuntimeError("Dependency checksum mismatch: " + name)
    compiler = shutil.which("javac")
    if os.environ.get("JAVA_HOME"):
        compiler = str(
            Path(os.environ["JAVA_HOME"])
            / "bin"
            / ("javac.exe" if os.name == "nt" else "javac")
        )
    if not compiler:
        raise RuntimeError("Install JDK 21 or set JAVA_HOME")
    classes = ROOT / "build" / "classes"
    # Compile into a clean directory: stale classes from renamed or deleted sources must never
    # be packaged into the extension JAR.
    shutil.rmtree(classes, ignore_errors=True)
    classes.mkdir(parents=True)
    sources = sorted((ROOT / "extension" / "src").rglob("*.java"))
    subprocess.run(
        [
            compiler,
            "--release",
            "21",
            "-encoding",
            "UTF-8",
            "-cp",
            os.pathsep.join(str(deps / n) for n in DEPS),
            "-d",
            str(classes),
            *map(str, sources),
        ],
        check=True,
    )
    out = ROOT / "dist" / "burp-traffic-provider.jar"
    out.parent.mkdir(exist_ok=True)
    entries = {
        p.relative_to(classes).as_posix(): p.read_bytes()
        for p in classes.rglob("*.class")
    }
    with zipfile.ZipFile(deps / "gson-2.13.2.jar") as jar:
        entries.update(
            {
                n: jar.read(n)
                for n in jar.namelist()
                if n.endswith(".class") and not n.endswith("module-info.class")
            }
        )
    entries["META-INF/MANIFEST.MF"] = (
        b"Manifest-Version: 1.0\r\nImplementation-Version: 0.2.1\r\n\r\n"
    )
    entries["META-INF/licenses/Gson-LICENSE.txt"] = (
        ROOT / "licenses/Gson-LICENSE.txt"
    ).read_bytes()
    entries["META-INF/THIRD-PARTY-NOTICES.txt"] = (
        b"Includes Google Gson 2.13.2, Copyright Google Inc., licensed under Apache License 2.0. See licenses/Gson-LICENSE.txt.\n"
    )
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as jar:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            jar.writestr(info, data)
    print(out)


if __name__ == "__main__":
    build()
