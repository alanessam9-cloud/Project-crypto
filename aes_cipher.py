

import base64
import binascii
import hashlib
import hmac
import os

BLOCK_SIZE = 16
VALID_KEY_SIZES = (128, 192, 256)


class AESError(ValueError):
    """Raised for any AES problem: bad key size, empty text, wrong key."""


def _xtime(value):
    value <<= 1
    if value & 0x100:
        value ^= 0x11B
    return value & 0xFF


def _gmul(a, b):
    """Multiply two bytes in GF(2^8)."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _inverse(value):
    """Multiplicative inverse in GF(2^8); 0 maps to 0."""
    if value == 0:
        return 0
    result = 1
    power = 254  # a^254 == a^-1
    base = value
    while power:
        if power & 1:
            result = _gmul(result, base)
        base = _gmul(base, base)
        power >>= 1
    return result


def _rotl8(value, shift):
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _build_sbox():
    box = []
    for value in range(256):
        inv = _inverse(value)
        s = inv
        for shift in range(1, 5):
            s ^= _rotl8(inv, shift)
        box.append(s ^ 0x63)
    return box


def _build_inverse_sbox(sbox):
    inverse = [0] * 256
    for index, value in enumerate(sbox):
        inverse[value] = index
    return inverse


SBOX = _build_sbox()
INV_SBOX = _build_inverse_sbox(SBOX)

MUL2 = [_gmul(i, 2) for i in range(256)]
MUL3 = [_gmul(i, 3) for i in range(256)]
MUL9 = [_gmul(i, 9) for i in range(256)]
MUL11 = [_gmul(i, 11) for i in range(256)]
MUL13 = [_gmul(i, 13) for i in range(256)]
MUL14 = [_gmul(i, 14) for i in range(256)]

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _expand_key(key):
    """Expand ``key`` into the round key words (FIPS-197 section 5.2)."""
    if len(key) not in (16, 24, 32):
        raise AESError("AES key must be 16, 24 or 32 bytes.")

    nk = len(key) // 4
    rounds = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon_index = 0

    for i in range(nk, 4 * (rounds + 1)):
        temp = list(words[i - 1])

        if i % nk == 0:
            temp = temp[1:] + temp[:1]                 # RotWord
            temp = [SBOX[b] for b in temp]             # SubWord
            temp[0] ^= RCON[rcon_index]                # Rcon
            rcon_index += 1
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]             # extra SubWord for 256-bit

        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])

    return words, rounds


def _add_round_key(state, words, round_number):
    for column in range(4):
        word = words[round_number * 4 + column]
        for row in range(4):
            state[row + 4 * column] ^= word[row]


def _sub_bytes(state):
    for i in range(16):
        state[i] = SBOX[state[i]]


def _inv_sub_bytes(state):
    for i in range(16):
        state[i] = INV_SBOX[state[i]]


def _shift_rows(state):
    for row in range(1, 4):
        values = [state[row + 4 * column] for column in range(4)]
        values = values[row:] + values[:row]
        for column in range(4):
            state[row + 4 * column] = values[column]


def _inv_shift_rows(state):
    for row in range(1, 4):
        values = [state[row + 4 * column] for column in range(4)]
        values = values[-row:] + values[:-row]
        for column in range(4):
            state[row + 4 * column] = values[column]


def _mix_columns(state):
    for column in range(4):
        a0, a1, a2, a3 = state[4 * column:4 * column + 4]
        state[4 * column + 0] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
        state[4 * column + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
        state[4 * column + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
        state[4 * column + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]


def _inv_mix_columns(state):
    for column in range(4):
        a0, a1, a2, a3 = state[4 * column:4 * column + 4]
        state[4 * column + 0] = MUL14[a0] ^ MUL11[a1] ^ MUL13[a2] ^ MUL9[a3]
        state[4 * column + 1] = MUL9[a0] ^ MUL14[a1] ^ MUL11[a2] ^ MUL13[a3]
        state[4 * column + 2] = MUL13[a0] ^ MUL9[a1] ^ MUL14[a2] ^ MUL11[a3]
        state[4 * column + 3] = MUL11[a0] ^ MUL13[a1] ^ MUL9[a2] ^ MUL14[a3]


def encrypt_block(block, key):
    """Encrypt one 16-byte block with a 16/24/32-byte ``key``."""
    if len(block) != BLOCK_SIZE:
        raise AESError("AES works on 16-byte blocks.")
    words, rounds = _expand_key(key)
    state = list(block)
    _add_round_key(state, words, 0)

    for round_number in range(1, rounds):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, words, round_number)

    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, words, rounds)
    return bytes(state)


def decrypt_block(block, key):
    """Decrypt one 16-byte block with a 16/24/32-byte ``key``."""
    if len(block) != BLOCK_SIZE:
        raise AESError("AES works on 16-byte blocks.")
    words, rounds = _expand_key(key)
    state = list(block)
    _add_round_key(state, words, rounds)

    for round_number in range(rounds - 1, 0, -1):
        _inv_shift_rows(state)
        _inv_sub_bytes(state)
        _add_round_key(state, words, round_number)
        _inv_mix_columns(state)

    _inv_shift_rows(state)
    _inv_sub_bytes(state)
    _add_round_key(state, words, 0)
    return bytes(state)


def _pad(data):
    padding = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding]) * padding


def _unpad(data):
    if not data or len(data) % BLOCK_SIZE != 0:
        raise AESError("Wrong key or corrupted cipher text.")
    padding = data[-1]
    if padding < 1 or padding > BLOCK_SIZE:
        raise AESError("Wrong key or corrupted cipher text.")
    if data[-padding:] != bytes([padding]) * padding:
        raise AESError("Wrong key or corrupted cipher text.")
    return data[:-padding]


def _cbc_encrypt(data, key, iv):
    previous = iv
    output = bytearray()
    for start in range(0, len(data), BLOCK_SIZE):
        block = bytes(x ^ y for x, y in zip(data[start:start + BLOCK_SIZE], previous))
        previous = encrypt_block(block, key)
        output += previous
    return bytes(output)


def _cbc_decrypt(data, key, iv):
    previous = iv
    output = bytearray()
    for start in range(0, len(data), BLOCK_SIZE):
        block = data[start:start + BLOCK_SIZE]
        decrypted = decrypt_block(block, key)
        output += bytes(x ^ y for x, y in zip(decrypted, previous))
        previous = block
    return bytes(output)


def derive_keys(key_text, key_size):
    """Turn the typed key into AES key bytes plus an HMAC key."""
    if key_size not in VALID_KEY_SIZES:
        raise AESError("AES key size must be 128, 192 or 256 bits.")
    if not isinstance(key_text, str):
        raise AESError("Key must be a string.")
    if key_text == "":
        raise AESError("Key is required for AES cipher.")

    material = key_text.encode("utf-8")
    aes_key = hashlib.sha256(material).digest()[:key_size // 8]
    mac_key = hashlib.sha256(b"integrity|" + material + bytes([key_size // 8])).digest()
    return aes_key, mac_key


def encrypt(plain_text, key_text, key_size=128):
    """Encrypt ``plain_text`` and return Base64 (IV + cipher text + tag)."""
    if not isinstance(plain_text, str):
        raise AESError("Text must be a string.")
    if plain_text == "":
        raise AESError("Text is empty. Please enter some text first.")

    aes_key, mac_key = derive_keys(key_text, key_size)
    iv = os.urandom(BLOCK_SIZE)
    cipher_text = _cbc_encrypt(_pad(plain_text.encode("utf-8")), aes_key, iv)
    tag = hmac.new(mac_key, iv + cipher_text, hashlib.sha256).digest()
    return base64.b64encode(iv + cipher_text + tag).decode("ascii")


def decrypt(cipher_text, key_text, key_size=128):
    """Decrypt Base64 output produced by :func:`encrypt`."""
    if not isinstance(cipher_text, str):
        raise AESError("Text must be a string.")
    cleaned = "".join(cipher_text.split())
    if cleaned == "":
        raise AESError("Text is empty. Please enter some text first.")

    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise AESError("Cipher text must be valid Base64 produced by this program.")

    if len(raw) < BLOCK_SIZE + BLOCK_SIZE + 32:
        raise AESError("Cipher text is too short or corrupted.")

    aes_key, mac_key = derive_keys(key_text, key_size)
    iv, body, tag = raw[:BLOCK_SIZE], raw[BLOCK_SIZE:-32], raw[-32:]
    expected = hmac.new(mac_key, iv + body, hashlib.sha256).digest()

    if not hmac.compare_digest(tag, expected):
        raise AESError("Wrong key or corrupted cipher text.")

    plain = _unpad(_cbc_decrypt(body, aes_key, iv))
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        raise AESError("Wrong key or corrupted cipher text.")


if __name__ == "__main__":  # small manual check with a FIPS-197 vector
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    print("AES-128 block:", encrypt_block(block, key).hex())
    message = "Hello from AES!"
    encrypted = encrypt(message, "my secret key", 128)
    print("Encrypted:", encrypted)
    print("Decrypted:", decrypt(encrypted, "my secret key", 128))
