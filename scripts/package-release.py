#!/usr/bin/env python3
"""Package a deterministic Linux x64 TunHub desktop_companion release (v2 bundle + static Pages)."""
import argparse
import base64
import gzip
import hashlib
import io
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

PLUGIN_ID = "tunhub-dpi-doctor"
PLUGIN_NAME = {"en": "TunHub DPI Doctor", "ru": "TunHub DPI Doctor"}
PLUGIN_DESC = {
    "en": "Compare DNS, TLS, download and QUIC results with your node types. Linux x64, interactive loopback UI.",
    "ru": "Сопоставление DNS, TLS, загрузок и QUIC с типами ваших узлов. Linux x64, локальный интерфейс и сетевые тесты по запросу.",
}
CAPABILITIES = ["diagnostics_tool"]
SCOPES = ["base_template.read", "proxy_descriptors.names_only", "ui.local_loopback"]
PLATFORMS = ["linux-x64"]
LAUNCH_ARGS = ["--tunhub-session", "{sessionDir}"]
DEFAULT_REPO = "https://github.com/CyberCat2033/tunhub-dpi-doctor"
DEFAULT_KEY_ID = "cybercat-studio-v1"

SIGNING_PREFIX = b"tunhub-plugin-v2\x00"
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def desktop_manifest(payload):
    m = {"apiVersion": 1, "format": "tunhub-plugin-manifest", "schemaVersion": 1}
    for key in (
        "id", "name", "description", "repository", "version",
        "capabilities", "scopes", "platforms", "executable", "launchArgs",
    ):
        if key in payload:
            m[key] = payload[key]
    return canonical_json(m)


def build_archive(binary_bytes, manifest_bytes):
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tw:
            for name, mode, data in (
                ("manifest.json", 0o600, manifest_bytes),
                (f"bin/{PLUGIN_ID}", 0o755, binary_bytes),
            ):
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                info.mode = mode
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = 0
                tw.addfile(info, io.BytesIO(data))
    return gz_buf.getvalue()


def sign_payload(payload_bytes, key_path, key_id):
    if not KEY_ID_RE.match(key_id):
        raise ValueError(f"invalid --key-id: {key_id!r}")
    key_path = Path(key_path).resolve()
    if not key_path.is_file():
        raise FileNotFoundError(f"signing key not found: {key_path}")

    pub_der = subprocess.run(
        ["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    if len(pub_der) != 44 or not pub_der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("signing key is not an Ed25519 key")
    raw_pub = pub_der[-32:]

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        msg_file = tmp / "msg.bin"
        sig_file = tmp / "sig.bin"
        pub_pem = tmp / "pub.pem"
        msg_file.write_bytes(SIGNING_PREFIX + payload_bytes)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_path), "-rawin",
             "-in", str(msg_file), "-out", str(sig_file)],
            check=True, capture_output=True,
        )
        raw_sig = sig_file.read_bytes()
        if len(raw_sig) != 64:
            raise ValueError(f"unexpected Ed25519 signature length: {len(raw_sig)}")
        subprocess.run(
            ["openssl", "pkey", "-in", str(key_path), "-pubout", "-out", str(pub_pem)],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem),
             "-rawin", "-in", str(msg_file), "-sigfile", str(sig_file)],
            check=True, capture_output=True,
        )

    return {
        "alg": "ed25519",
        "keyId": key_id,
        "pubKey": b64url(raw_pub),
        "sig": b64url(raw_sig),
    }, sha256_hex(raw_pub)


def safe_inline_json(obj):
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_pages_html(meta):
    data_js = safe_inline_json(meta)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:">
<title>{PLUGIN_NAME['en']} v{meta['version']}</title>
<style>
:root {{
  --accent: #a85b65; --accent-hover: #be6b76; --accent-soft: rgba(168,91,101,.14);
  --bg: #141112; --bg-elev: #1d181a; --bg-code: #120e10;
  --border: rgba(255,232,235,.10); --border-strong: rgba(255,232,235,.18);
  --text: #f3ecee; --muted: #b8aab0; --dim: #8b7d82;
  --ok-bg: rgba(74,178,124,.15); --ok-fg: #7de0a8;
  --warn-bg: rgba(230,168,72,.15); --warn-fg: #f3c674;
  --radius-lg: 20px; --radius-md: 12px; --pill: 999px;
  --shadow: 0 18px 48px rgba(0,0,0,.45);
}}
:root[data-theme="light"] {{
  --accent-hover: #8f4750; --accent-soft: rgba(168,91,101,.11);
  --bg: #fbf6f7; --bg-elev: #ffffff; --bg-code: #f5eef0;
  --border: rgba(72,42,48,.12); --border-strong: rgba(72,42,48,.22);
  --text: #22181b; --muted: #5e4c51; --dim: #7f6c72;
  --ok-bg: rgba(28,134,79,.12); --ok-fg: #186b40;
  --warn-bg: rgba(186,114,12,.12); --warn-fg: #8c5607;
  --shadow: 0 14px 36px rgba(56,28,34,.10);
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; min-height: 100vh; color: var(--text); background: var(--bg);
  background-image: radial-gradient(900px 420px at 14% -8%, var(--accent-soft), transparent 60%);
  font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5; -webkit-font-smoothing: antialiased;
}}
.shell {{ max-width: 820px; margin: 0 auto; padding: 32px 20px 56px; }}
header {{ display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; margin-bottom: 24px; }}
.brand {{ display: flex; align-items: center; gap: 14px; }}
.logo {{
  width: 44px; height: 44px; border-radius: 14px; display: grid; place-items: center;
  background: linear-gradient(135deg, #b86670, #8a434d); color: #fff; font-weight: 800; font-size: 16px;
  box-shadow: 0 8px 20px rgba(168,91,101,.35);
}}
h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: -.02em; }}
.sub {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .8rem; color: var(--dim); }}
.actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
button, a.btn {{
  font: inherit; font-size: .84rem; font-weight: 600; cursor: pointer; text-decoration: none;
  border-radius: var(--pill); padding: 8px 14px; border: 1px solid var(--border);
  background: var(--bg-elev); color: var(--text); transition: background .14s, border-color .14s;
}}
button:hover, a.btn:hover {{ border-color: var(--border-strong); background: var(--accent-soft); }}
button.primary {{ background: var(--accent); border-color: var(--accent); color: #fff; border-radius: var(--radius-md); }}
button.primary:hover {{ background: var(--accent-hover); border-color: var(--accent-hover); }}
.card {{
  background: var(--bg-elev); border: 1px solid var(--border); border-radius: var(--radius-lg);
  padding: 22px; margin-bottom: 16px; box-shadow: var(--shadow);
}}
.desc {{ margin: 0 0 14px; font-size: .96rem; color: var(--muted); }}
.badges {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.badge {{
  padding: 4px 10px; border-radius: var(--pill); font-size: .75rem; font-weight: 600;
  border: 1px solid var(--border); background: var(--bg-code); color: var(--muted);
}}
.badge.ok {{ background: var(--ok-bg); color: var(--ok-fg); border-color: transparent; }}
.badge.warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: transparent; }}
h2 {{ margin: 0 0 12px; font-size: .8rem; text-transform: uppercase; letter-spacing: .07em; color: var(--dim); }}
.url-row {{ display: flex; gap: 10px; align-items: stretch; flex-wrap: wrap; }}
.mono {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: .82rem; word-break: break-all;
}}
.box {{
  flex: 1 1 320px; padding: 11px 14px; border-radius: var(--radius-md);
  background: var(--bg-code); border: 1px solid var(--border);
}}
table {{ width: 100%; border-collapse: collapse; font-size: .85rem; }}
th, td {{ text-align: left; padding: 9px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ font-size: .76rem; color: var(--dim); font-weight: 600; }}
td a {{ color: var(--accent-hover); text-decoration: none; }}
td a:hover {{ text-decoration: underline; }}
.links {{ display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }}
.backdrop {{
  position: fixed; inset: 0; display: none; place-items: center; padding: 20px;
  background: rgba(8,5,6,.68); backdrop-filter: blur(5px);
}}
.backdrop.open {{ display: grid; }}
.modal {{ width: min(420px, 100%); background: var(--bg-elev); border: 1px solid var(--border-strong); border-radius: 18px; padding: 20px; }}
.kbd-grid {{ display: grid; grid-template-columns: auto 1fr; gap: 10px 16px; align-items: center; font-size: .88rem; }}
kbd {{ padding: 2px 8px; border-radius: 6px; border: 1px solid var(--border-strong); background: var(--bg-code); font-family: ui-monospace, monospace; font-size: .78rem; }}
.toast {{
  position: fixed; bottom: 22px; left: 50%; transform: translateX(-50%) translateY(14px);
  padding: 9px 16px; border-radius: var(--pill); background: var(--text); color: var(--bg);
  font-size: .84rem; font-weight: 600; opacity: 0; pointer-events: none; transition: opacity .15s, transform .15s;
}}
.toast.show {{ opacity: 1; transform: translateX(-50%) translateY(0); }}
</style>
</head>
<body>
<div class="shell">
  <header>
    <div class="brand">
      <div class="logo">TH</div>
      <div>
        <h1 id="title"></h1>
        <div class="sub" id="subtitle"></div>
      </div>
    </div>
    <div class="actions">
      <button id="langBtn" type="button">RU</button>
      <button id="themeBtn" type="button">Light</button>
      <button id="helpBtn" type="button">?</button>
    </div>
  </header>

  <section class="card">
    <p class="desc" id="desc"></p>
    <div class="badges" id="badges"></div>
  </section>

  <section class="card">
    <h2>Install URL (TunHub Desktop Companion v2)</h2>
    <div class="url-row">
      <div class="box mono" id="installUrl"></div>
      <button class="primary" id="copyBtn" type="button">Copy URL</button>
    </div>
    <div class="links">
      <a class="btn" id="repoLink" target="_blank" rel="noopener">GitHub Repository</a>
      <a class="btn" id="releaseLink" target="_blank" rel="noopener">Release Assets</a>
      <a class="btn" href="./index.json">index.json</a>
    </div>
  </section>

  <section class="card" id="sigCard"></section>

  <section class="card">
    <h2>Artifacts</h2>
    <table>
      <thead><tr><th>File</th><th>Size</th><th>SHA-256</th></tr></thead>
      <tbody id="artBody"></tbody>
    </table>
  </section>
</div>

<div class="backdrop" id="helpModal" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts">
  <div class="modal">
    <h2 style="margin-bottom:14px">Shortcuts</h2>
    <div class="kbd-grid">
      <kbd>c</kbd><span>Copy install URL</span>
      <kbd>l</kbd><span>Toggle EN / RU description</span>
      <kbd>t</kbd><span>Toggle dark / light theme</span>
      <kbd>?</kbd><span>Open / close shortcuts</span>
      <kbd>Esc</kbd><span>Close dialog</span>
    </div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script>
const META = {data_js};
let lang = "en";
const $ = (id) => document.getElementById(id);
function toast(msg) {{
  const el = $("toast"); el.textContent = msg; el.classList.add("show");
  clearTimeout(toast.t); toast.t = setTimeout(() => el.classList.remove("show"), 1800);
}}
function fmtBytes(n) {{
  return n >= 1048576 ? (n / 1048576).toFixed(2) + " MiB" : (n / 1024).toFixed(1) + " KiB";
}}
function render() {{
  $("title").textContent = META.name[lang];
  $("subtitle").textContent = `${{META.id}} · v${{META.version}} · seq ${{META.releaseSeq}}`;
  $("desc").textContent = META.description[lang];
  $("langBtn").textContent = lang === "en" ? "RU" : "EN";
  $("installUrl").textContent = META.installUrl;
  $("repoLink").href = META.repository;
  $("releaseLink").href = `${{META.repository}}/releases/tag/v${{META.version}}`;

  const badges = $("badges"); badges.replaceChildren();
  const add = (text, cls) => {{
    const s = document.createElement("span"); s.className = "badge" + (cls ? " " + cls : "");
    s.textContent = text; badges.appendChild(s);
  }};
  if (META.trustTier === "signedThirdParty") add("Signed Ed25519", "ok");
  else add("Unsigned community build", "warn");
  for (const p of META.platforms) add(p);
  for (const c of META.capabilities) add(c);
  for (const sc of META.scopes) add("scope: " + sc);

  const sig = $("sigCard"); sig.replaceChildren();
  const h = document.createElement("h2"); h.textContent = "Signature Verification"; sig.appendChild(h);
  if (META.signatures.length) {{
    for (const s of META.signatures) {{
      const p = document.createElement("div"); p.className = "box mono";
      p.textContent = `Key ID: ${{s.keyId}}\nAlgorithm: ${{s.alg}}\nSHA-256 fingerprint: ${{s.fingerprint}}`;
      p.style.whiteSpace = "pre-wrap";
      sig.appendChild(p);
    }}
  }} else {{
    const p = document.createElement("p"); p.className = "desc"; p.style.margin = "0";
    p.textContent = "This build is unsigned. Set TUNHUB_PLUGIN_SIGNING_KEY in GitHub Actions secrets to publish Ed25519-signed releases.";
    sig.appendChild(p);
  }}

  const tbody = $("artBody"); tbody.replaceChildren();
  for (const a of META.artifacts) {{
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    const link = document.createElement("a"); link.href = a.url; link.textContent = a.filename;
    link.target = "_blank"; link.rel = "noopener"; td1.appendChild(link);
    const td2 = document.createElement("td"); td2.textContent = fmtBytes(a.size);
    const td3 = document.createElement("td"); td3.className = "mono"; td3.textContent = a.sha256;
    tr.append(td1, td2, td3); tbody.appendChild(tr);
  }}
}}
async function copyUrl() {{
  try {{ await navigator.clipboard.writeText(META.installUrl); toast("Install URL copied"); }}
  catch {{ toast("Copy failed"); }}
}}
function toggleTheme() {{
  const light = document.documentElement.dataset.theme === "light";
  document.documentElement.dataset.theme = light ? "" : "light";
  $("themeBtn").textContent = light ? "Light" : "Dark";
}}
$("copyBtn").onclick = copyUrl;
$("langBtn").onclick = () => {{ lang = lang === "en" ? "ru" : "en"; render(); }};
$("themeBtn").onclick = toggleTheme;
$("helpBtn").onclick = () => $("helpModal").classList.toggle("open");
$("helpModal").onclick = (e) => {{ if (e.target === $("helpModal")) $("helpModal").classList.remove("open"); }};
document.addEventListener("keydown", (e) => {{
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "Escape") $("helpModal").classList.remove("open");
  else if (e.key === "?") $("helpModal").classList.toggle("open");
  else if (e.key === "c") copyUrl();
  else if (e.key === "l") {{ lang = lang === "en" ? "ru" : "en"; render(); }}
  else if (e.key === "t") toggleTheme();
}});
render();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="Path to built Linux x64 binary")
    parser.add_argument("--version", required=True, help="Semver version without leading v (e.g. 1.1.0)")
    parser.add_argument("--sequence", required=True, type=int, help="Monotonic release sequence >= 1")
    parser.add_argument("--url", required=True, help="Pinned HTTPS release directory URL (or archive URL)")
    parser.add_argument("--out-dir", required=True, type=Path, help="Output directory")
    parser.add_argument("--key", type=Path, help="Ed25519 PKCS#8 PEM private key")
    parser.add_argument("--key-id", default=DEFAULT_KEY_ID, help="Signature keyId")
    parser.add_argument("--unsigned", action="store_true", help="Emit an unsigned bundle")
    parser.add_argument("--repository", help="Optional repository URL to embed in signed payload")
    args = parser.parse_args()

    if not SEMVER_RE.match(args.version):
        parser.error(f"invalid semver version: {args.version!r}")
    if args.sequence < 1:
        parser.error("--sequence must be >= 1")
    if bool(args.key) == bool(args.unsigned):
        parser.error("specify exactly one of --key or --unsigned")
    if not args.url.startswith("https://"):
        parser.error("--url must use https://")

    archive_name = f"{PLUGIN_ID}.tar.gz"
    base_url = args.url.rstrip("/")
    if base_url.endswith("/" + archive_name):
        archive_url = base_url
        base_url = base_url[: -(len(archive_name) + 1)]
    else:
        archive_url = f"{base_url}/{archive_name}"
    bundle_url = f"{base_url}/bundle.json"

    binary_bytes = args.binary.read_bytes()
    if not binary_bytes:
        raise ValueError("binary is empty")

    payload = {
        "id": PLUGIN_ID,
        "pluginKind": "desktop_companion",
        "version": args.version,
        "releaseSeq": args.sequence,
        "name": PLUGIN_NAME,
        "description": PLUGIN_DESC,
        "capabilities": CAPABILITIES,
        "scopes": SCOPES,
        "platforms": PLATFORMS,
        "executable": {
            "path": f"./bin/{PLUGIN_ID}",
            "expectedSha256": sha256_hex(binary_bytes),
        },
        "launchArgs": LAUNCH_ARGS,
    }
    if args.repository:
        payload["repository"] = args.repository

    manifest_bytes = desktop_manifest(payload)
    archive_bytes = build_archive(binary_bytes, manifest_bytes)
    archive_sha = sha256_hex(archive_bytes)
    payload["artifacts"] = {
        "archive": {
            "url": archive_url,
            "size": len(archive_bytes),
            "sha256": archive_sha,
        }
    }

    payload_bytes = canonical_json(payload)
    envelope = {
        "format": "tunhub-plugin-bundle",
        "schemaVersion": 2,
        "payload": b64url(payload_bytes),
    }
    sig_entries = []
    if args.key:
        sig_obj, fingerprint = sign_payload(payload_bytes, args.key, args.key_id)
        envelope["signatures"] = [sig_obj]
        sig_entries.append({
            "keyId": sig_obj["keyId"],
            "alg": sig_obj["alg"],
            "pubKey": sig_obj["pubKey"],
            "fingerprint": fingerprint,
        })

    bundle_bytes = canonical_json(envelope) + b"\n"
    bundle_sha = sha256_hex(bundle_bytes)

    out_dir = args.out_dir
    pages_dir = out_dir / "pages"
    pages_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / archive_name).write_bytes(archive_bytes)
    (out_dir / "bundle.json").write_bytes(bundle_bytes)
    (out_dir / "SHA256SUMS").write_text(
        f"{archive_sha}  {archive_name}\n{bundle_sha}  bundle.json\n",
        encoding="utf-8",
    )

    page_meta = {
        "id": PLUGIN_ID,
        "pluginKind": "desktop_companion",
        "version": args.version,
        "releaseSeq": args.sequence,
        "name": PLUGIN_NAME,
        "description": PLUGIN_DESC,
        "repository": args.repository or DEFAULT_REPO,
        "capabilities": CAPABILITIES,
        "scopes": SCOPES,
        "platforms": PLATFORMS,
        "trustTier": "signedThirdParty" if sig_entries else "unsignedCommunity",
        "installUrl": bundle_url,
        "signatures": sig_entries,
        "artifacts": [
            {"filename": archive_name, "url": archive_url, "size": len(archive_bytes), "sha256": archive_sha},
            {"filename": "bundle.json", "url": bundle_url, "size": len(bundle_bytes), "sha256": bundle_sha},
        ],
    }
    (pages_dir / "index.json").write_text(json.dumps(page_meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (pages_dir / "index.html").write_text(render_pages_html(page_meta), encoding="utf-8")

    tier = "signed" if sig_entries else "unsigned"
    print(f"Packaged {PLUGIN_ID} v{args.version} ({tier}) -> {out_dir}")
    print(f"  {archive_name}: {len(archive_bytes)} bytes, sha256={archive_sha}")
    print(f"  bundle.json: {len(bundle_bytes)} bytes, sha256={bundle_sha}")


if __name__ == "__main__":
    main()
