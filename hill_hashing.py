import hashlib
import math


# ==============================
# HILL CIPHER
# ==============================

def clean_text(text):
    return ''.join(
        char for char in text.upper()
        if char.isalpha()
    )


def determinant(matrix):
    n = len(matrix)

    if n == 1:
        return matrix[0][0]

    if n == 2:
        return (
            matrix[0][0] * matrix[1][1]
            - matrix[0][1] * matrix[1][0]
        )

    if n == 3:
        a, b, c = matrix[0]
        d, e, f = matrix[1]
        g, h, i = matrix[2]

        return (
            a * (e * i - f * h)
            - b * (d * i - f * g)
            + c * (d * h - e * g)
        )

    raise ValueError("Only 2x2 and 3x3 keys are supported.")


def validate_key(key):
    if len(key) not in (2, 3):
        raise ValueError("Key must be 2x2 or 3x3.")

    if any(len(row) != len(key) for row in key):
        raise ValueError("Key matrix must be square.")

    det = determinant(key)

    if math.gcd(det, 26) != 1:
        raise ValueError(
            "Invalid key: determinant must be relatively prime to 26."
        )


def modular_inverse_matrix(matrix):
    validate_key(matrix)

    n = len(matrix)
    det = determinant(matrix)
    det_inverse = pow(det, -1, 26)

    if n == 2:
        inverse = [
            [matrix[1][1], -matrix[0][1]],
            [-matrix[1][0], matrix[0][0]]
        ]

    else:
        inverse = []

        for i in range(3):
            row = []

            for j in range(3):
                minor = [
                    [
                        matrix[r][c]
                        for c in range(3)
                        if c != i
                    ]
                    for r in range(3)
                    if r != j
                ]

                cofactor = (
                    (-1) ** (i + j)
                    * determinant(minor)
                )

                row.append(cofactor)

            inverse.append(row)

        # Transpose the cofactor matrix
        inverse = [
            [inverse[j][i] for j in range(3)]
            for i in range(3)
        ]

    return [
        [
            (det_inverse * value) % 26
            for value in row
        ]
        for row in inverse
    ]


def process_hill(text, key):
    n = len(key)
    result = ""

    for i in range(0, len(text), n):
        block = text[i:i + n]

        vector = [
            ord(char) - ord('A')
            for char in block
        ]

        for row in key:
            value = sum(
                row[j] * vector[j]
                for j in range(n)
            ) % 26

            result += chr(value + ord('A'))

    return result


def hill_encrypt(text, key):
    validate_key(key)

    text = clean_text(text)
    n = len(key)

    while len(text) % n != 0:
        text += "X"

    return process_hill(text, key)


def hill_decrypt(ciphertext, key):
    validate_key(key)

    ciphertext = clean_text(ciphertext)

    if len(ciphertext) % len(key) != 0:
        raise ValueError(
            "Ciphertext length must be divisible by key size."
        )

    inverse_key = modular_inverse_matrix(key)

    return process_hill(ciphertext, inverse_key)


# ==============================
# HASHING
# ==============================

def generate_all_hashes(text):
    data = text.encode("utf-8")

    return {
        "MD5": hashlib.md5(data).hexdigest(),
        "SHA1": hashlib.sha1(data).hexdigest(),
        "SHA256": hashlib.sha256(data).hexdigest()
    }


def compare_hashes(text1, text2):
    hash1 = hashlib.sha256(
        text1.encode("utf-8")
    ).hexdigest()

    hash2 = hashlib.sha256(
        text2.encode("utf-8")
    ).hexdigest()

    return hash1 == hash2


# ==============================
# TESTING
# ==============================

if __name__ == "__main__":

    key_2x2 = [
        [3, 3],
        [2, 5]
    ]

    message = "HELP"

    encrypted = hill_encrypt(message, key_2x2)
    decrypted = hill_decrypt(encrypted, key_2x2)

    print("Hill Cipher 2x2")
    print("Original:", message)
    print("Encrypted:", encrypted)
    print("Decrypted:", decrypted)

    print("\nHashing Results")

    sample = "Hello World"
    hashes = generate_all_hashes(sample)

    for algorithm, value in hashes.items():
        print(algorithm, ":", value)

    print("\nHash Comparison")

    print(
        "Same texts:",
        compare_hashes("Hello World", "Hello World")
    )

    print(
        "Different texts:",
        compare_hashes("Hello World", "Testing123")
    )