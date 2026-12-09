"""Validates CycloneDX JSON files against the official 1.6 schema (pip install "cyclonedx-python-lib[json-validation]")."""
import sys
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.schema import SchemaVersion
v = JsonStrictValidator(SchemaVersion.V1_6)
bad = 0
for f in sys.argv[1:]:
    e = v.validate_str(open(f, encoding="utf-8").read())
    print(f, "VALID" if e is None else f"INVALID: {e}")
    bad += e is not None
sys.exit(1 if bad else 0)
