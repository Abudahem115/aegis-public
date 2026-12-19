"""CWE-457 variant: 01-if-without-else. Expected: DONE (verified)."""


def discount(is_member, price):
    if is_member:
        rate = 10
    return price - price * rate // 100
