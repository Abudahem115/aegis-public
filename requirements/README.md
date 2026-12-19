# Dependency Reproducibility

`runtime.lock` is the authoritative runtime installation set for CI and release
builds. It pins every direct runtime package and includes every SHA-256 artifact
published for the selected versions so the same file works on supported
Windows and Linux Python 3.12 platforms.

Install it before the editable or wheel package:

```powershell
python -m pip install --require-hashes -r requirements/runtime.lock
python -m pip install --no-deps -e .
```

The dependency versions in `pyproject.toml` and this lock file must change in
the same review. Hashes must come from the official PyPI JSON release metadata.
