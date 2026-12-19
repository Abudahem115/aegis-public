"""Evaluation for the families the adjudicated corpus has no category for.

Author-constructed ground truth, and every record says so. The person who
wrote the rules also wrote the cases, which is weaker evidence than an external
adjudication and must never be reported beside the OWASP numbers without that
distinction attached.
"""

from .measure_authored_family_detection import measure_authored_family_detection

__all__ = ["measure_authored_family_detection"]
