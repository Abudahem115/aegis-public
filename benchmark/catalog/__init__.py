"""A browsable sample catalog for demonstrations, built from measured corpora.

Not an evaluation dataset and not new evidence. Every sample comes from a
corpus that already has a recorded result: OWASP BenchmarkPython at its pinned
commit for the six families it labels, and the project's own regression cases
for the families it does not. Each catalog entry carries the ground truth and
the result the engine is recorded to give, so a sample picked at random can be
scanned live and compared with what was measured, misses included.
"""
