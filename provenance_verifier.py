#!/usr/bin/env python3
"""
media-provenance-verifier
Verify the provenance and integrity of a media file.

What it does
------------
  * Computes the media content hash (SHA-256) and checks it against a
    C2PA-style provenance manifest shipped alongside the file.
  * Verifies the manifest's own integrity with an HMAC-SHA256 signature, so a
    forged or edited manifest is detected.
  * Reads EXIF metadata and flags editing-software signatures / stripped
    metadata as soft provenance signals.
  * Emits a verdict: AUTHENTIC / ALTERED / UNSIGNED, with confidence.

This is a *simplified* provenance model for teaching. Real C2PA (Content
Credentials) uses X.509 certificates and COSE signatures, not a shared HMAC
secret. See README "Disclaimer".

Educational / authorised use only.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import hmac
import io
import json
import os
import sys

try:
    from PIL import Image, ExifTags
    _HAS_PIL = True
except Exception:  # pragma: no cover
    _HAS_PIL = False

MANIFEST_SUFFIX = ".manifest.json"

# Demo issuer secret. In production this would be the issuer's PRIVATE key and
# signatures would be asymmetric (verifiable with a public cert). Here a shared
# HMAC secret keeps the demo self-contained and dependency-free.
DEMO_SECRET = b"arpit-gupta-demo-issuer-key-2026"

EDITOR_SIGNATURES = (
    "photoshop", "gimp", "lightroom", "affinity", "paint.net", "pixelmator",
    "snapseed", "picsart", "facetune", "faceapp", "topaz", "luminar", "canva",
    "krita", "midjourney", "stable diffusion", "dall-e", "firefly", "faceswap",
)


# ---------------------------------------------------------------------------
# Hashing + signing
# ---------------------------------------------------------------------------

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical(body: dict) -> bytes:
    """Deterministic serialization for signing (sorted keys, no whitespace)."""
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sign_body(body: dict, secret: bytes) -> str:
    return hmac.new(secret, _canonical(body), hashlib.sha256).hexdigest()


def build_manifest(media_path: str, secret: bytes = DEMO_SECRET, *,
                   created_by="Arpit Gupta",
                   tool="media-provenance-verifier/demo-signer",
                   actions=("captured", "signed")) -> dict:
    """Create a signed provenance manifest for a media file."""
    body = {
        "manifest_version": "1.0",
        "media_file": os.path.basename(media_path),
        "content_hash": {"alg": "sha256", "value": sha256_file(media_path)},
        "claim": {
            "created_by": created_by,
            "tool": tool,
            "created_at": _dt.datetime.now(_dt.timezone.utc)
            .replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "actions": list(actions),
        },
    }
    sig = _sign_body(body, secret)
    body["signature"] = {"alg": "hmac-sha256", "value": sig}
    return body


def write_manifest(media_path: str, secret: bytes = DEMO_SECRET) -> str:
    manifest = build_manifest(media_path, secret)
    mpath = media_path + MANIFEST_SUFFIX
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return mpath


# ---------------------------------------------------------------------------
# EXIF signals
# ---------------------------------------------------------------------------

def exif_signals(media_path: str) -> dict:
    if not _HAS_PIL:
        return {"available": False, "notes": ["Pillow not installed; EXIF skipped."]}
    notes, software, make, model = [], None, None, None
    try:
        img = Image.open(media_path)
        exif = img.getexif()
    except Exception as e:
        return {"available": False, "notes": [f"Could not read image: {e}"]}

    if not exif or len(exif) == 0:
        return {"available": True, "stripped": True, "software": None,
                "editor_signature": None,
                "notes": ["Metadata is stripped or absent."]}

    for tag_id, value in exif.items():
        name = ExifTags.TAGS.get(tag_id, str(tag_id))
        if name == "Software":
            software = str(value)
        elif name == "Make":
            make = str(value)
        elif name == "Model":
            model = str(value)

    editor = None
    if software:
        low = software.lower()
        for sig in EDITOR_SIGNATURES:
            if sig in low:
                editor = software
                notes.append(f"EXIF Software names an editor: {software!r}.")
                break
        else:
            notes.append(f"EXIF Software: {software!r}.")
    if make or model:
        notes.append(f"Camera signature: Make={make!r} Model={model!r}.")
    return {"available": True, "stripped": False, "software": software,
            "editor_signature": editor, "make": make, "model": model,
            "notes": notes}


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def verify(media_path: str, manifest_path: str | None = None,
           secret: bytes = DEMO_SECRET) -> dict:
    result = {
        "media_file": media_path,
        "manifest_file": None,
        "manifest_present": False,
        "manifest_signature_valid": None,
        "content_hash_expected": None,
        "content_hash_actual": None,
        "content_hash_match": None,
        "exif": None,
        "verdict": None,
        "confidence": None,
        "reasons": [],
    }

    if not os.path.exists(media_path):
        result["verdict"] = "ERROR"
        result["reasons"].append("Media file not found.")
        return result

    result["content_hash_actual"] = sha256_file(media_path)
    result["exif"] = exif_signals(media_path)

    manifest_path = manifest_path or (media_path + MANIFEST_SUFFIX)
    if not os.path.exists(manifest_path):
        result["verdict"] = "UNSIGNED"
        result["confidence"] = "n/a"
        result["reasons"].append(
            "No provenance manifest found alongside the media.")
        if result["exif"].get("editor_signature"):
            result["reasons"].append(
                "Unsigned AND carries an editor signature in EXIF.")
        return result

    result["manifest_present"] = True
    result["manifest_file"] = manifest_path
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as e:
        result["verdict"] = "ALTERED"
        result["confidence"] = "high"
        result["reasons"].append(f"Manifest is unreadable/corrupt: {e}")
        return result

    # 1) Verify the manifest's own signature.
    sig_block = manifest.get("signature", {})
    claimed_sig = sig_block.get("value")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    expected_sig = _sign_body(body, secret)
    sig_valid = bool(claimed_sig) and hmac.compare_digest(
        str(claimed_sig), expected_sig)
    result["manifest_signature_valid"] = sig_valid

    # 2) Compare declared content hash to the actual media hash.
    declared = manifest.get("content_hash", {}).get("value")
    result["content_hash_expected"] = declared
    hash_match = bool(declared) and hmac.compare_digest(
        str(declared), result["content_hash_actual"])
    result["content_hash_match"] = hash_match

    # Verdict logic.
    if not sig_valid:
        result["verdict"] = "ALTERED"
        result["confidence"] = "high"
        result["reasons"].append(
            "Manifest signature is INVALID -> manifest was forged or edited.")
        if not hash_match:
            result["reasons"].append(
                "Content hash also does not match the manifest.")
    elif not hash_match:
        result["verdict"] = "ALTERED"
        result["confidence"] = "high"
        result["reasons"].append(
            "Manifest signature is valid but the media content hash CHANGED "
            "-> the file was modified after it was signed.")
    else:
        result["verdict"] = "AUTHENTIC"
        result["confidence"] = "high"
        result["reasons"].append(
            "Manifest signature valid AND content hash matches -> provenance "
            "chain intact.")
        if result["exif"].get("editor_signature"):
            result["confidence"] = "medium"
            result["reasons"].append(
                "Note: EXIF still names an editor; provenance signer vouches "
                "for this state of the file.")
    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(r: dict):
    print("=" * 64)
    print(" MEDIA PROVENANCE VERIFICATION")
    print("=" * 64)
    print(f" Media            : {r['media_file']}")
    print(f" Manifest         : {r['manifest_file'] or '(none)'}")
    print("-" * 64)
    print(f" Manifest present : {r['manifest_present']}")
    print(f" Signature valid  : {r['manifest_signature_valid']}")
    print(f" Declared hash    : {(r['content_hash_expected'] or '-')[:32]}...")
    print(f" Actual hash      : {(r['content_hash_actual'] or '-')[:32]}...")
    print(f" Hash match       : {r['content_hash_match']}")
    if r.get("exif"):
        for n in r["exif"].get("notes", []):
            print(f" EXIF             : {n}")
    print("-" * 64)
    print(f" VERDICT          : {r['verdict']}   (confidence: {r['confidence']})")
    for reason in r["reasons"]:
        print(f"   - {reason}")
    print("=" * 64)


# ---------------------------------------------------------------------------
# Sample generation + demo
# ---------------------------------------------------------------------------

def _make_sample_image(path: str):
    if not _HAS_PIL:
        raise RuntimeError("Pillow required to generate the sample image.")
    from PIL import ImageDraw
    img = Image.new("RGB", (320, 240), (30, 60, 90))
    d = ImageDraw.Draw(img)
    for i in range(0, 320, 16):
        d.line([(i, 0), (i, 240)], fill=(30, 70 + i // 4 % 120, 120))
    d.ellipse([90, 60, 230, 180], fill=(210, 190, 120))
    d.text((70, 210), "provenance demo asset", fill=(240, 240, 240))
    exif = Image.Exif()
    exif[271] = "DemoCam"
    exif[272] = "PV-100"
    img.save(path, "JPEG", quality=92, exif=exif)


def run_demo():
    here = os.path.dirname(os.path.abspath(__file__))
    samples = os.path.join(here, "samples")
    os.makedirs(samples, exist_ok=True)

    original = os.path.join(samples, "sample.jpg")
    tampered = os.path.join(samples, "sample_tampered.jpg")

    print("[demo] generating sample media + signing a provenance manifest...\n")
    _make_sample_image(original)
    manifest_path = write_manifest(original)

    # Build a TAMPERED copy: modify pixels but ship the ORIGINAL manifest
    # verbatim (its signature stays valid). This simulates an attacker editing
    # the media AFTER it was signed -> signature valid, content hash mismatch.
    img = Image.open(original).convert("RGB")
    from PIL import ImageDraw
    ImageDraw.Draw(img).rectangle([120, 90, 200, 150], fill=(200, 30, 30))
    img.save(tampered, "JPEG", quality=92)
    with open(manifest_path, "r", encoding="utf-8") as f:
        original_manifest_text = f.read()
    with open(tampered + MANIFEST_SUFFIX, "w", encoding="utf-8") as f:
        f.write(original_manifest_text)  # copied unchanged -> signature valid

    # Also build a FORGED manifest: edit a claim without re-signing.
    forged_media = os.path.join(samples, "sample_forged.jpg")
    _make_sample_image(forged_media)
    forged_manifest = build_manifest(forged_media)
    forged_manifest["claim"]["created_by"] = "Totally Not Arpit"  # tamper, no re-sign
    with open(forged_media + MANIFEST_SUFFIX, "w", encoding="utf-8") as f:
        json.dump(forged_manifest, f, indent=2)

    print("--- CASE 1: original file + valid manifest (expect AUTHENTIC) ---")
    print_report(verify(original))
    print("\n--- CASE 2: file edited after signing (expect ALTERED) ---")
    print_report(verify(tampered))
    print("\n--- CASE 3: manifest claim forged, not re-signed (expect ALTERED) ---")
    print_report(verify(forged_media))

    # Case 4: unsigned media (remove manifest temporarily).
    unsigned = os.path.join(samples, "sample_unsigned.jpg")
    _make_sample_image(unsigned)
    print("\n--- CASE 4: media with no manifest (expect UNSIGNED) ---")
    print_report(verify(unsigned))

    print("\n[demo] done. Manifests written under samples/.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        description="Verify media provenance via a C2PA-style signed manifest.")
    sub = p.add_subparsers(dest="cmd")

    v = sub.add_parser("verify", help="verify a media file")
    v.add_argument("media")
    v.add_argument("--manifest", help="explicit manifest path")

    s = sub.add_parser("sign", help="create a signed manifest for a media file")
    s.add_argument("media")

    p.add_argument("--demo", action="store_true",
                   help="run the end-to-end demo on generated samples")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.demo or args.cmd is None and len(sys.argv) == 1:
        if args.demo:
            run_demo()
            return 0
    if args.cmd == "sign":
        mpath = write_manifest(args.media)
        print(f"signed -> {mpath}")
        return 0
    if args.cmd == "verify":
        print_report(verify(args.media, args.manifest))
        return 0
    if args.demo:
        run_demo()
        return 0
    build_parser().print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
