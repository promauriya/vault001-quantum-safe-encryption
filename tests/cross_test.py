"""Checks that every language opens every other language's files and rejects altered ones.
Languages that are not installed are skipped, unless --all is given."""
import hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile

root = pathlib.Path(__file__).resolve().parent.parent
work = pathlib.Path(tempfile.mkdtemp(prefix="vault001-"))
need_all = "--all" in sys.argv

def sh(cmd, cwd=root):
    r = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True)
    # Java prints these lines itself when JAVA_TOOL_OPTIONS or _JAVA_OPTIONS is set.
    r.stderr = "".join(l for l in r.stderr.splitlines(True) if not l.startswith("Picked up "))
    return r

def build(cmd, cwd):
    r = sh(cmd, cwd)
    if r.returncode:
        sys.exit(f"Build failed: {cmd}\n{r.stdout}{r.stderr}")

tools = {}
if shutil.which("node"):
    tools["node"] = ["node", root / "node/vault001.mjs"]
    tools["browser"] = ["node", root / "tests/browser-cli.mjs"]
tools["python"] = [sys.executable, root / "python/vault001.py"]
if shutil.which("go"):
    build(["go", "build", "-o", work / "vgo", "./cmd/vault001"], root / "go"); tools["go"] = [work / "vgo"]
if shutil.which("php"):
    tools["php"] = ["php", root / "php/Vault001.php"]
if shutil.which("ruby"):
    tools["ruby"] = ["ruby", root / "ruby/vault001.rb"]
if shutil.which("javac"):
    build(["javac", "-d", work / "java", root / "java/Vault001.java"], root); tools["java"] = ["java", "-cp", work / "java", "Vault001"]
if shutil.which("cargo"):
    build(["cargo", "build", "--release", "--target-dir", work / "rust"], root / "rust"); tools["rust"] = [work / "rust/release/vault001"]
if shutil.which("dotnet"):
    shutil.copytree(root / "csharp", work / "cs", ignore=shutil.ignore_patterns("bin", "obj"))
    build(["dotnet", "build", "-c", "Release", "-o", work / "csout"], work / "cs"); tools["csharp"] = ["dotnet", work / "csout/vault001.dll"]
if need_all and len(tools) != 9:
    sys.exit(f"Only found: {', '.join(tools)}")

checks, failures = 0, []
def check(ok, label):
    global checks
    checks += 1
    if not ok:
        failures.append(label); print("FAIL", label)

vec = json.loads((root / "test-vectors/vectors.json").read_text())
vkey = work / "sample-key"
vkey.write_text(vec["key"] + "\n")
plain = {n: os.urandom(n) for n in (0, 1, 1048576, 2500000)}
for n, data in plain.items():
    (work / f"p{n}").write_bytes(data)
check((root / "browser/vault001-browser.mjs").read_bytes() == (root / "docs/vault001-browser.mjs").read_bytes(), "docs copy of browser module is current")

for name, tool in tools.items():
    d = work / f"t-{name}"; d.mkdir()
    check(sh(tool + ["keygen", d / "k"]).returncode == 0, f"{name} keygen")
    check(sh(tool + ["keygen", d / "k"]).returncode != 0, f"{name} keygen must not overwrite")
    for v in vec["valid"]:
        out = d / v["file"]
        r = sh(tool + ["decrypt", vkey, root / "test-vectors" / v["file"], out])
        check(r.returncode == 0 and hashlib.sha256(out.read_bytes()).hexdigest() == v["plaintext_sha256"], f"{name} vector {v['file']} {r.stderr}")
    for bad in vec["invalid"]:
        r = sh(tool + ["decrypt", vkey, root / "test-vectors" / bad, d / "bad"])
        check(r.returncode == 1 and r.stderr.startswith("Error: ") and not (d / "bad").exists(), f"{name} must reject {bad}: {r.stderr[:200]}")
    r = sh(tool + ["decrypt", d / "k", root / "test-vectors/hello.vault", d / "bad"])
    check(r.returncode == 1 and "Wrong key" in r.stderr, f"{name} wrong key")
    for n in plain:
        check(sh(tool + ["encrypt", d / "k", work / f"p{n}", d / f"{n}.vault"]).returncode == 0, f"{name} encrypt {n}")
    r = sh(tool + ["encrypt", d / "k", work / "p1", d / "1.vault"])
    check(r.returncode == 1, f"{name} must not overwrite")
    big = (d / "2500000.vault").read_bytes(); H, C = 72, 1048592
    for label, data in {"truncated at chunk": big[:H + 2 * C], "chunks swapped": big[:H] + big[H + C:H + 2 * C] + big[H:H + C] + big[H + 2 * C:],
                        "chunk removed": big[:H] + big[H + C:]}.items():
        (work / "x.vault").write_bytes(data)
        r = sh(tool + ["decrypt", d / "k", work / "x.vault", d / "bad"])
        check(r.returncode == 1 and not (d / "bad").exists(), f"{name} must reject {label}")
    check(not list(d.glob("*.tmp")), f"{name} leaves no temporary files")

for writer in tools:
    for reader, tool in tools.items():
        for n, data in plain.items():
            out = work / "out"
            r = sh(tool + ["decrypt", work / f"t-{writer}/k", work / f"t-{writer}/{n}.vault", out])
            check(r.returncode == 0 and out.read_bytes() == data, f"{writer} -> {reader} {n} {r.stderr[:200]}")
            out.unlink(missing_ok=True)

shutil.rmtree(work)
print(f"{len(tools)} implementations ({', '.join(tools)}): {checks - len(failures)} of {checks} checks passed")
sys.exit(bool(failures))
