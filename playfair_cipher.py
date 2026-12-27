"""Playfair cipher: encrypts pairs of letters using a 5x5 letter matrix.

Rules used here (the classic version taught in most courses):

* I and J share one cell, so the matrix holds 25 letters.
* The matrix is filled with the keyword first (duplicates dropped), then
  the rest of the alphabet in order.
* The text is split into digraphs. If a pair repeats a letter (LL) an X
  is inserted between them. If the text has an odd length a padding letter
  is added at the end.
* Same row: each letter moves one step to the right.
* Same column: each letter moves one step down.
* Rectangle: each letter is replaced by the one in its own row and the
  other letter's column.

Owner: Person 1 - classical ciphers.
"""

ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # 25 letters, no J
PADDING = "X"


def _clean_text(text):
    """Uppercase the text and keep letters only (J becomes I)."""
    if not isinstance(text, str):
        raise ValueError("Text must be a string.")
    letters = [c.upper() for c in text if c.isalpha()]
    letters = ["I" if c == "J" else c for c in letters]
    return "".join(letters)


def build_matrix(keyword):
    """Build the 5x5 Playfair matrix from ``keyword``."""
    if not isinstance(keyword, str):
        raise ValueError("Keyword must be a string.")

    key_letters = _clean_text(keyword)
    if not key_letters:
        raise ValueError("Keyword is required for Playfair cipher (letters only).")

    used = []
    for char in key_letters + ALPHABET:
        if char not in used:
            used.append(char)

    return [used[i * 5:(i + 1) * 5] for i in range(5)]


def _positions(matrix):
    return {matrix[r][c]: (r, c) for r in range(5) for c in range(5)}


def _split_digraphs(text):
    """Split cleaned text into digraphs, inserting padding where needed."""
    digraphs = []
    i = 0
    while i < len(text):
        first = text[i]
        if i + 1 < len(text):
            second = text[i + 1]
            if first == second:
                # Repeated letter: insert a filler and keep the second letter.
                filler = PADDING if first != PADDING else "Q"
                digraphs.append(first + filler)
                i += 1
            else:
                digraphs.append(first + second)
                i += 2
        else:
            filler = PADDING if first != PADDING else "Q"
            digraphs.append(first + filler)
            i += 1
    return digraphs


def _transform(text, keyword, direction):
    matrix = build_matrix(keyword)
    positions = _positions(matrix)
    digraphs = _split_digraphs(text)
    output = []

    for pair in digraphs:
        r1, c1 = positions[pair[0]]
        r2, c2 = positions[pair[1]]

        if r1 == r2:  # same row -> move along the row
            c1 = (c1 + direction) % 5
            c2 = (c2 + direction) % 5
        elif c1 == c2:  # same column -> move along the column
            r1 = (r1 + direction) % 5
            r2 = (r2 + direction) % 5
        else:  # rectangle -> swap columns
            c1, c2 = c2, c1

        output.append(matrix[r1][c1] + matrix[r2][c2])

    return "".join(output)


def _remove_fillers(text):
    """Drop the X (or Q) letters that were only added to complete pairs."""
    if not text:
        return text

    cleaned = []
    for index, char in enumerate(text):
        is_filler_between_duplicates = (
            char in (PADDING, "Q")
            and 0 < index < len(text) - 1
            and text[index - 1] == text[index + 1]
        )
        if is_filler_between_duplicates:
            continue
        cleaned.append(char)

    result = "".join(cleaned)
    if len(result) > 1 and result.endswith(PADDING):
        result = result[:-1]
    return result


def encrypt(text, keyword):
    """Encrypt ``text`` with the Playfair cipher using ``keyword``."""
    cleaned = _clean_text(text)
    if not cleaned:
        raise ValueError("Text is empty. Please enter some text first.")
    return _transform(cleaned, keyword, 1)


def decrypt(text, keyword, remove_fillers=True):
    """Decrypt ``text`` with the Playfair cipher using ``keyword``."""
    cleaned = _clean_text(text)
    if not cleaned:
        raise ValueError("Text is empty. Please enter some text first.")
    if len(cleaned) % 2 != 0:
        raise ValueError("Cipher text length must be even for Playfair cipher.")

    result = _transform(cleaned, keyword, -1)
    return _remove_fillers(result) if remove_fillers else result


class PlayfairCipher:
    """Small object wrapper around the module functions."""

    def __init__(self, keyword):
        self.keyword = keyword
        self.matrix = build_matrix(keyword)

    def encrypt(self, text):
        return encrypt(text, self.keyword)

    def decrypt(self, text, remove_fillers=True):
        return decrypt(text, self.keyword, remove_fillers)

    def show_matrix(self):
        return "\n".join(" ".join(row) for row in self.matrix)


if __name__ == "__main__":  # small manual check
    key = "MONARCHY"
    message = "HELLO WORLD"
    cipher = PlayfairCipher(key)
    print(cipher.show_matrix())
    encrypted = cipher.encrypt(message)
    print("Plain    :", message)
    print("Encrypted:", encrypted)
    print("Decrypted:", cipher.decrypt(encrypted))
