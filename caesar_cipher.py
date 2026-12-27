"""Caesar cipher: shift every letter of the alphabet by a fixed amount.

The cipher keeps the original case of each letter and leaves digits,
punctuation and spaces untouched, so the output is still readable.

Owner: Person 1 - classical ciphers.
"""


def _normalise_shift(shift):
    """Return the shift as an integer in the range 0..25."""
    if isinstance(shift, bool) or shift is None:
        raise ValueError("Shift key must be a whole number.")

    if isinstance(shift, str):
        value = shift.strip()
        if not value:
            raise ValueError("Shift key is required for Caesar cipher.")
        try:
            shift = int(value)
        except ValueError:
            raise ValueError("Shift key must be a whole number (0-25).")

    if not isinstance(shift, int):
        raise ValueError("Shift key must be a whole number (0-25).")

    return shift % 26


def _shift_text(text, shift):
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    if text == "":
        raise ValueError("Text is empty. Please enter some text first.")

    shift = _normalise_shift(shift)
    result = []

    for char in text:
        if "a" <= char <= "z":
            result.append(chr((ord(char) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= char <= "Z":
            result.append(chr((ord(char) - ord("A") + shift) % 26 + ord("A")))
        else:
            result.append(char)

    return "".join(result)


def encrypt(text, shift):
    """Encrypt ``text`` by moving each letter forward by ``shift`` places."""
    return _shift_text(text, _normalise_shift(shift))


def decrypt(text, shift):
    """Decrypt ``text`` by moving each letter back by ``shift`` places."""
    return _shift_text(text, -_normalise_shift(shift))


if __name__ == "__main__":  # small manual check
    message = "Hello, World!"
    encrypted = encrypt(message, 3)
    print("Plain    :", message)
    print("Encrypted:", encrypted)
    print("Decrypted:", decrypt(encrypted, 3))
