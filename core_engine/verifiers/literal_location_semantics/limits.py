"""Resource limits for literal location semantics."""

MAX_LITERAL_LOCATIONS_PER_FUNCTION = 64
# M18C: PythonProjectVerifier.analyze() is now wired into `aegis scan`, which
# runs this module against the AEGis repo's own real source (self-scan
# regression). The previous 256 cap rejected several real modules in this
# repo (worst observed: 441 locations in a large test-fixture module).
# Raised with real margin above that observed max -- still a provisional,
# not-formally-recalibrated ceiling, kept as a round power of two matching
# the sibling limits below.
MAX_LITERAL_LOCATIONS_PER_MODULE = 1024
MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE = 128
