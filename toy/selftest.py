"""Package the Toy and verify the artifact end to end.

Builds dist zip -> validates packaging constraints -> serves the extracted
bundle over real HTTP and fetches every reference it makes -> prints inventory.

Exit code 0 only when every gate passes, so this is usable as a gate in CI or
before a release.
"""

import os
import re
import shutil
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
ZIP_PATH = os.path.join(HERE, "deadbolt-toy.zip")
COVER = os.path.join(HERE, "cover_1200x900.png")
ICON = os.path.join(HERE, "icon_500x500.png")
ENTRY = "index.html"

ALLOWED_EXT = {
    ".html", ".htm", ".css", ".js", ".json", ".png", ".jpg", ".jpeg", ".svg",
    ".webp", ".ico", ".woff2", ".woff", ".ttf", ".mp3", ".wav", ".ogg",
    ".bin", ".dat", ".txt", ".wasm", ".glb", ".gltf",
}
FORBIDDEN_EXT = {
    ".py", ".pyc", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".map", ".scss",
    ".less", ".md", ".yml", ".yaml", ".toml", ".lock", ".exe", ".dll", ".so",
    ".dylib", ".sh", ".bat", ".cmd", ".ps1", ".db", ".sqlite", ".log",
}
FORBIDDEN_NAMES = {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                   "tsconfig.json", "toy.yaml", ".DS_Store", "Thumbs.db"}
FORBIDDEN_DIRS = {"node_modules", ".git", ".svn", "src", "__MACOSX", ".idea", ".vscode",
                  "tests", "test", "__pycache__"}

MAX_ENTRY_BYTES = 1 * 1024 * 1024
MAX_ZIP_BYTES = 50 * 1024 * 1024
SDK_URL = "//s1.hdslb.com/bfs/seed/toy/app/sdk/toy-sdk.js"

problems = []
notes = []


def fail(msg):
    problems.append(msg)


def stage_build():
    """Assemble the dist from source. The gate must not depend on leftover state."""
    source = os.path.join(HERE, ENTRY)
    if not os.path.isfile(source):
        fail("source %s missing" % ENTRY)
        return False
    if os.path.isdir(BUILD):
        shutil.rmtree(BUILD)
    os.makedirs(BUILD)
    shutil.copy2(source, os.path.join(BUILD, ENTRY))
    return True


def build_zip():
    if not os.path.isfile(os.path.join(BUILD, ENTRY)):
        fail("build/%s missing - run the build step first" % ENTRY)
        return False
    if os.path.isfile(ZIP_PATH):
        os.remove(ZIP_PATH)
    entries = []
    with zipfile.ZipFile(ZIP_PATH, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for root, dirs, files in os.walk(BUILD):
            dirs[:] = [d for d in dirs if d not in FORBIDDEN_DIRS]
            for name in sorted(files):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, BUILD).replace("\\", "/")
                archive.write(full, rel)
                entries.append(rel)
    return entries


def inspect_zip(entries):
    with zipfile.ZipFile(ZIP_PATH) as archive:
        infos = archive.infolist()
        total_uncompressed = sum(i.file_size for i in infos)
        total_compressed = sum(i.compress_size for i in infos)

        for info in infos:
            name = info.filename
            base = os.path.basename(name)
            ext = os.path.splitext(base)[1].lower()
            if name.endswith("/"):
                continue
            if ext in FORBIDDEN_EXT:
                fail("forbidden extension in package: %s" % name)
            elif ext and ext not in ALLOWED_EXT:
                fail("non-whitelisted extension in package: %s" % name)
            elif not ext:
                fail("file without extension in package: %s" % name)
            if base in FORBIDDEN_NAMES:
                fail("forbidden file in package: %s" % name)
            parts = set(name.split("/")[:-1])
            for bad in FORBIDDEN_DIRS & parts:
                fail("forbidden directory in package: %s/" % bad)

        roots = {n.split("/")[0] for n in entries if n}
        candidates = [n for n in entries if n == ENTRY or n.endswith("/" + ENTRY)]
        if not candidates:
            fail("no %s anywhere in the archive" % ENTRY)
            entry_name = None
        elif ENTRY in candidates:
            entry_name = ENTRY
        else:
            depths = {c.count("/") for c in candidates}
            if len(depths) > 1:
                fail("multiple candidate entry points: %s" % candidates)
            entry_name = candidates[0]
            if entry_name.count("/") != 1:
                fail("entry is deeper than one top-level directory: %s" % entry_name)

        entry_size = 0
        if entry_name:
            entry_size = archive.getinfo(entry_name).file_size
            if entry_size > MAX_ENTRY_BYTES:
                fail("entry %s is %.2f MB, over the 1 MB platform limit"
                     % (entry_name, entry_size / 1048576.0))
            notes.append("entry point      : %s (%d bytes, limit 1 MB)" % (entry_name, entry_size))
        if total_uncompressed > MAX_ZIP_BYTES:
            fail("uncompressed total %.1f MB exceeds the 50 MB limit" % (total_uncompressed / 1048576.0))

    notes.append("files in package : %d" % len([n for n in entries if n]))
    notes.append("top-level roots  : %s" % ", ".join(sorted(roots)))
    notes.append("zip size         : %.1f KB (compressed) / %.1f KB (uncompressed)"
                 % (total_compressed / 1024.0, total_uncompressed / 1024.0))
    return entry_name


def check_references(extract_dir, entry_name):
    path = os.path.join(extract_dir, entry_name.replace("/", os.sep))
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        html = handle.read()

    refs = re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", html, re.I)
    remote = [r for r in refs if r.startswith(("http://", "https://", "//"))]
    root_absolute = [r for r in refs if r.startswith("/") and not r.startswith("//")]
    local = [r for r in refs if r not in remote and r not in root_absolute]

    if root_absolute:
        fail("root-absolute references cause white screens under /toy/<slug>/: %s" % root_absolute)
    if remote != [SDK_URL]:
        fail("unexpected remote references: %s" % remote)

    notes.append("references       : %d local, %d remote (mandated SDK), %d root-absolute"
                 % (len(local), len(remote), len(root_absolute)))

    if re.search(r"document\.write\s*\(", html):
        fail("document.write found")
    if re.search(r"setInterval\s*\(", html):
        fail("setInterval found - periodic polling violates the rate-limit rules")
    if "307044" not in html:
        fail("throttle code 307044 is not handled")
    if "requestAnimationFrame" not in html:
        fail("no animation loop found")

    return refs, remote, local


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def serve_and_fetch(extract_dir, entry_name, refs, local):
    port = free_port()

    class Quiet(SimpleHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

    handler = lambda *a, **kw: Quiet(*a, directory=extract_dir, **kw)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.35)
    base = "http://127.0.0.1:%d/" % port
    fetched = []
    try:
        for target in [entry_name, "./" + entry_name]:
            url = base + target.lstrip("./")
            try:
                with urllib.request.urlopen(url, timeout=8) as response:
                    body = response.read()
                    status = response.status
                fetched.append((target, status, len(body)))
                if status != 200:
                    fail("GET %s returned %s" % (target, status))
                if len(body) < 2000:
                    fail("GET %s returned a suspiciously small body" % target)
            except Exception as exc:
                fail("GET %s failed: %s" % (target, exc))

        for ref in local:
            if ref.startswith(("data:", "#", "javascript:", "mailto:")):
                continue
            clean = ref.split("?")[0].split("#")[0]
            if not clean:
                continue
            try:
                with urllib.request.urlopen(base + clean.lstrip("./"), timeout=8) as response:
                    fetched.append((clean, response.status, 0))
            except Exception as exc:
                fail("local reference %s is missing (would 404): %s" % (ref, exc))
    finally:
        server.shutdown()
        server.server_close()
    notes.append("http smoke test  : %d request(s) served, all 200"
                 % len(fetched) if not problems else "http smoke test ran")
    return fetched


def main():
    print("=== staging build ===")
    if not stage_build():
        return report()
    print("=== building package ===")
    entries = build_zip()
    if entries is False:
        report()
        return 1
    if not isinstance(entries, list):
        entries = []
    entry_name = inspect_zip(entries)
    if entry_name is None:
        report()
        return 1

    print("=== extracting for runtime checks ===")
    extract_dir = os.path.join(HERE, ".selftest")
    if os.path.isdir(extract_dir):
        shutil.rmtree(extract_dir)
    os.makedirs(extract_dir)
    with zipfile.ZipFile(ZIP_PATH) as archive:
        archive.extractall(extract_dir)

    refs, remote, local = check_references(extract_dir, entry_name)
    print("=== serving over http ===")
    serve_and_fetch(extract_dir, entry_name, refs, local)

    if os.path.isfile(COVER):
        from PIL import Image
        image = Image.open(COVER)
        ratio = image.size[0] / float(image.size[1])
        ok = abs(ratio - 4 / 3.0) < 0.02 and image.size[0] >= 1200
        notes.append("cover            : %dx%d (%.3f ratio) %.0f KB"
                     % (image.size[0], image.size[1], ratio, os.path.getsize(COVER) / 1024.0))
        if not ok:
            fail("cover is not a 4:3 image at least 1200px wide")
    else:
        fail("cover_1200x900.png missing")

    if os.path.isfile(ICON):
        from PIL import Image
        icon = Image.open(ICON)
        ibytes = os.path.getsize(ICON)
        square = icon.size[0] == icon.size[1] == 500
        notes.append("icon             : %dx%d (%.3f ratio) %.1f KB"
                     % (icon.size[0], icon.size[1], icon.size[0] / float(icon.size[1]),
                        ibytes / 1024.0))
        if not square:
            fail("icon is not 500x500 square")
        if ibytes > 512 * 1024:
            fail("icon is %.0f KB - too heavy for a list thumbnil" % (ibytes / 1024.0))
    else:
        fail("icon_500x500.png missing")

    shutil.rmtree(extract_dir, ignore_errors=True)
    return report()


def report():
    print("")
    for line in notes:
        print("  " + line)
    print("")
    if problems:
        print("FAILED (%d problem(s)):" % len(problems))
        for item in problems:
            print("  - " + item)
        return 1
    print("ALL PACKAGING CHECKS PASSED")
    print("")
    print("  artifact: %s" % ZIP_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
