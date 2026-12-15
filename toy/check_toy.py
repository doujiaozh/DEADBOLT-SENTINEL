import io
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "index.html")

src = io.open(TARGET, encoding="utf-8").read()

block_re = re.compile(r"<script([^>]*)>(.*?)</script>", re.S | re.I)
inline, external = [], []
for attrs, body in block_re.findall(src):
    if re.search(r"\bsrc\s*=", attrs, re.I):
        external.append(attrs.strip())
    else:
        inline.append(body)

opens = len(re.findall(r"<script\b", src, re.I))
closes = len(re.findall(r"</script\s*>", src, re.I))
print("script open/close   : %d / %d" % (opens, closes))
if opens != closes:
    print("PROBLEM: unbalanced script tags")
    sys.exit(1)

for index, body in enumerate(inline):
    if re.search(r"<script\b", body, re.I):
        print("PROBLEM: inline block %d contains a literal <script> tag "
              "(chunked edits nested a tag inside a script element)" % index)
        sys.exit(1)

print("inline script blocks : %d" % len(inline))
print("external script refs : %d" % len(external))
for attrs in external:
    print("   %s" % attrs)

problems = []
combined = "\n;\n".join(inline)
tmp = tempfile.mkdtemp(prefix="toycheck")
js_path = os.path.join(tmp, "bundle.js")
io.open(js_path, "w", encoding="utf-8").write(combined)

node = "node"
try:
    proc = subprocess.run([node, "--check", js_path], capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        problems.append("node --check failed:\n" + (proc.stderr or "")[:2000])
    else:
        print("node --check        : OK (%d bytes of JS)" % len(combined))
except Exception as exc:
    problems.append("could not run node --check: %s" % exc)

if re.search(r"document\.write\s*\(", combined):
    problems.append("document.write found")

# Layout safety nets, so the mobile overlapping-chrome bugs cannot regress:
# the stage has to be able to scroll, and the safe-area vars have to carry
# conservative defaults that apply before (or without) the SDK.
if not re.search(r"#stage\{[^}]*overflow-y:auto", src):
    problems.append("#stage is not vertically scrollable")
if not re.search(r"--sat:56px", src):
    problems.append("no conservative --sat default for the no-SDK case")
if not re.search(r"--sab:36px", src):
    problems.append("no conservative --sab default for the no-SDK case")
if not re.search(r"\.overlay\{[^}]*var\(--sab", src):
    problems.append(".overlay does not carry the bottom safe-area margin")
if not re.search(r"padding-top:var\(--sat", src):
    problems.append("#stage does not use the top safe-area var")

while_loops = re.findall(r"while\s*\(", combined)
print("while() loops       : %d" % len(while_loops))

if re.search(r"setInterval\s*\(", combined):
    problems.append("setInterval found (polling is forbidden by spec)")
else:
    print("setInterval         : none (no periodic polling)")

external_urls = re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", src)
remote = [u for u in external_urls if u.startswith(("http://", "https://", "//"))]
root_relative = [u for u in external_urls if u.startswith("/") and not u.startswith("//")]
locals_ = [u for u in external_urls if u not in remote]
print("asset refs          : %d total / %d remote / %d root-relative" % (len(external_urls), len(remote), len(root_relative)))
for u in remote:
    print("   remote: %s" % u)
if root_relative:
    problems.append("root-relative paths found: %s" % root_relative)

expected_remote = "//s1.hdslb.com/bfs/seed/toy/app/sdk/toy-sdk.js"
if remote != [expected_remote]:
    problems.append("unexpected remote references: %s" % remote)

with open(os.path.join(tmp, "index.html"), "w", encoding="utf-8") as handle:
    handle.write(src)

print("")
print("html bytes          : %d" % len(src.encode("utf-8")))
print("inline css blocks   : %d" % len(re.findall(r"<style", src, re.I)))

if problems:
    print("")
    print("PROBLEMS:")
    for item in problems:
        print(" - %s" % item)
    sys.exit(1)
print("")
print("SYNTAX CHECKS PASSED")
