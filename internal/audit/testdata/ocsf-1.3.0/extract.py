# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Derive the OCSF facts the audit catalog depends on from a clone of ocsf/ocsf-schema.

Usage: python3 -I extract.py <schema-clone-dir> <output.json>

The clone must be checked out at the commit of the pinned tag (upstream names the
tag without a leading v, for example 1.3.0, and also keeps a branch named v1.3.0
at the same commit). The script reads the class
JSON files, resolves "extends" and "$include", and writes the class uid (category uid * 1000 + the class's own uid),
activity ids and captions, required attributes, allowed attributes and
constraints for every class the catalog uses. Profile attributes are left out:
they apply only when a profile is enabled in metadata.profiles.
"""
import json
import subprocess
import sys

# Objects the encoder emits, with the schema type they are checked as.
OBJECTS = [
    "actor", "api", "group", "metadata", "network_endpoint", "product",
    "resource_details", "service", "session", "user",
]

CLASSES = {
    "3001": "events/iam/account_change.json",
    "3002": "events/iam/authentication.json",
    "3003": "events/iam/authorize_session.json",
    "3005": "events/iam/user_access.json",
    "3006": "events/iam/group_management.json",
    "6002": "events/application/application_lifecycle.json",
    "6003": "events/application/api.json",
}


def load(root, rel):
    with open(f"{root}/{rel}", encoding="utf-8") as f:
        return json.load(f)


def resolve(root, rel):
    """Return (attributes, constraints, doc) with inheritance and includes applied."""
    doc = load(root, rel)
    attrs, cons = {}, {}
    parent = doc.get("extends")
    if parent:
        base = rel.rsplit("/", 1)[0]
        for cand in (f"{base}/{parent}.json", f"events/{parent}.json"):
            try:
                attrs, cons, pdoc = resolve(root, cand)
                break
            except FileNotFoundError:
                continue
        else:
            raise SystemExit(f"cannot resolve parent {parent} of {rel}")
    own = doc.get("attributes", {})
    for inc in own.get("$include", []):
        if inc.startswith("profiles/"):
            continue
        for k, v in load(root, inc)["attributes"].items():
            attrs[k] = {**attrs.get(k, {}), **v}
    for k, v in own.items():
        if k == "$include":
            continue
        attrs[k] = {**attrs.get(k, {}), **v}
    if doc.get("constraints"):
        cons = doc["constraints"]
    if not doc.get("category") and parent:
        doc = {**doc, "category": pdoc.get("category")}
    return attrs, cons, doc


def object_types(root):
    """Map attribute name to object type for attributes that hold an object."""
    out = {}
    for name, v in load(root, "dictionary.json")["attributes"].items():
        t = v.get("type", "")
        if t and not t.endswith("_t"):
            out[name] = t
    return out


def main():
    root, out = sys.argv[1], sys.argv[2]
    commit = subprocess.check_output(["git", "-C", root, "rev-parse", "HEAD"], text=True).strip()
    tag = subprocess.check_output(["git", "-C", root, "describe", "--tags", "--exact-match"], text=True).strip()
    branch = subprocess.check_output(["git", "-C", root, "rev-parse", "--abbrev-ref", "HEAD"], text=True).strip()
    version = load(root, "version.json")["version"]
    cats = load(root, "categories.json")["attributes"]
    result = {
        "ocsf_version": version,
        "source": {"repository": "https://github.com/ocsf/ocsf-schema", "tag": tag, "branch_cloned": branch, "commit": commit},
        "method": "events/**/*.json with extends and non-profile $include resolved; required means requirement=required; type_uid = class_uid*100 + activity_id",
        "categories": {str(c["uid"]): c["caption"] for c in cats.values()},
        "classes": {},
    }
    types = object_types(root)
    result["objects"] = {}
    for name in OBJECTS:
        attrs, cons, _ = resolve(root, f"objects/{name}.json")
        result["objects"][name] = {
            "required_attributes": sorted(k for k, v in attrs.items() if v.get("requirement") == "required"),
            "attributes": sorted(attrs),
            "constraints": cons,
        }
    for uid, rel in CLASSES.items():
        attrs, cons, doc = resolve(root, rel)
        cat = doc["category"]
        class_uid = cats[cat]["uid"] * 1000 + doc["uid"]
        if str(class_uid) != uid:
            raise SystemExit(f"{rel}: class_uid {class_uid} != {uid}")
        acts = {k: v["caption"] for k, v in attrs["activity_id"].get("enum", {}).items()}
        acts.setdefault("0", "Unknown")
        acts.setdefault("99", "Other")
        result["classes"][uid] = {
            "caption": doc["caption"],
            "source_file": rel,
            "category_uid": cats[cat]["uid"],
            "activities": dict(sorted(acts.items(), key=lambda kv: int(kv[0]))),
            "required_attributes": sorted(k for k, v in attrs.items() if v.get("requirement") == "required"),
            "attributes": sorted(attrs),
            "constraints": cons,
        }
    used = set()
    for c in result["classes"].values():
        used.update(c["attributes"])
    for o in result["objects"].values():
        used.update(o["attributes"])
    result["attribute_object_types"] = {k: v for k, v in sorted(types.items()) if k in used}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=False)
        f.write("\n")


main()
