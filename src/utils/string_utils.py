"""
String utilities for V8 Scanner.
This module contains functions for string manipulation and randomization.
"""

import platform
import secrets
import string
import uuid


__all__ = [
    "random_string",
    "mutate_value",
    "simple_mutate",
]


def random_string(length=8):
    """
    Generate a random string of given length.

    Args:
        length (int): Length of the random string

    Returns:
        str: Random string
    """
    chars = string.ascii_letters + string.digits + string.punctuation
    return "".join(secrets.choice(chars) for _ in range(length))


def mutate_value(val):
    """
    Mutate a value using various payloads for fuzzing.

    Args:
        val (str): Value to mutate

    Returns:
        str: Mutated value
    """
    mutations = [
        lambda v: v[::-1],
        lambda v: v + random_string(4),
        lambda v: random_string(len(v)),
        lambda v: v.upper(),
        lambda v: v.lower(),
        lambda v: v + "' OR '1'='1",
        lambda v: "<script>alert(1)</script>",
        lambda v: v + "../../etc/passwd",
        lambda v: v + "\x00",
    ]
    return secrets.choice(mutations)(val)


def simple_mutate(payload, count=3):
    """
    Generate simple mutations of a payload for fuzzing.

    Args:
        payload (str): Base payload to mutate
        count (int): Number of mutations to generate

    Returns:
        list: List of mutated payloads
    """
    mutations = []
    for _ in range(count):
        mutated = list(payload)
        for _ in range(secrets.randbelow(3) + 1):
            action = secrets.choice(["replace", "insert", "delete"])
            idx = secrets.randbelow(len(mutated)) if mutated else 0
            if action == "replace" and mutated:
                mutated[idx] = secrets.choice(string.printable)
            elif action == "insert":
                mutated.insert(idx, secrets.choice(string.printable))
            elif action == "delete" and mutated:
                mutated.pop(idx)
        mutations.append("".join(mutated))
    return mutations

