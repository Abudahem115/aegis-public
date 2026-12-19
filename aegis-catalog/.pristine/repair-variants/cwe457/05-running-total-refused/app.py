"""CWE-457 variant: 05-running-total-refused. Expected: STOPS at step 15 (`bonus += amount` reads the name first, so None would only move the crash)."""


def add_bonus(eligible, amount):
    if eligible:
        bonus += amount
    return amount
