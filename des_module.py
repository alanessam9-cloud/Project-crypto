"""
des_module.py - DES (Data Encryption Standard) implemented from scratch.

Main functions (for integration with app.py):
    des_encrypt(plaintext_hex, key_hex)    -> ciphertext hex
    des_decrypt(cipher_hex, key_hex)       -> plaintext hex
    des_encrypt_text(text, key_text)       -> ciphertext hex (plain text, 8-character key)
    des_decrypt_text(cipher_hex, key_text) -> original text
    render()                               -> draws the DES page in Streamlit
"""

# ---------------- Constant tables ----------------
IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
      62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
      61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]

FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
      38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
      36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
      34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]

E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,
     12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,
     22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]

P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
     2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]

PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,
       10,2,59,51,43,35,27,19,11,3,60,52,44,36,
       63,55,47,39,31,23,15,7,62,54,46,38,30,22,
       14,6,61,53,45,37,29,21,13,5,28,20,12,4]

PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,
       26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,
       51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]

SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

S_BOXES = [
 [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
  [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
  [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
  [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
 [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
  [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
  [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
  [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
 [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
  [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
  [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
  [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
 [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
  [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
  [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
  [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
 [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
  [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
  [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
  [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
 [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
  [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
  [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
  [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
 [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
  [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
  [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
  [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
 [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
  [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
  [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
  [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]],
]

# ---------------- Helper functions ----------------
def hex_to_bits(h, n):
    return bin(int(h, 16))[2:].zfill(n)

def bits_to_hex(b):
    return hex(int(b, 2))[2:].upper().zfill(len(b) // 4)

def permute(bits, table):
    return "".join(bits[i - 1] for i in table)

def xor(a, b):
    return "".join("1" if x != y else "0" for x, y in zip(a, b))

def left_shift(bits, n):
    return bits[n:] + bits[:n]

def _clean_hex(h, length=None):
    h = h.replace(" ", "").upper()
    int(h, 16)  # raises ValueError if the input is not valid hex
    if length is not None and len(h) != length:
        raise ValueError(f"لازم الطول يكون {length} خانة Hex (الطول الحالي {len(h)})")
    return h

# ---------------- Key schedule ----------------
def generate_subkeys(key_hex):
    """Return the 16 subkeys (48 bits each) plus the key-schedule steps."""
    key_bits = hex_to_bits(_clean_hex(key_hex, 16), 64)
    k56 = permute(key_bits, PC1)
    c, d = k56[:28], k56[28:]
    subkeys, steps = [], {"key_bits": key_bits, "after_PC1": k56, "rounds": []}
    for i, s in enumerate(SHIFTS, 1):
        c, d = left_shift(c, s), left_shift(d, s)
        k = permute(c + d, PC2)
        subkeys.append(k)
        steps["rounds"].append({"round": i, "shift": s, "C": c, "D": d, "subkey": k})
    return subkeys, steps

# ---------------- Feistel function ----------------
def feistel(r, subkey):
    expanded = permute(r, E)
    x = xor(expanded, subkey)
    out = ""
    for i in range(8):
        chunk = x[i * 6:(i + 1) * 6]
        row = int(chunk[0] + chunk[5], 2)
        col = int(chunk[1:5], 2)
        out += bin(S_BOXES[i][row][col])[2:].zfill(4)
    return permute(out, P)

# ---------------- Single 64-bit block ----------------
def _process_block(block_hex, subkeys, trace=None):
    bits = permute(hex_to_bits(block_hex, 64), IP)
    l, r = bits[:32], bits[32:]
    if trace is not None:
        trace.append({"stage": "بعد IP", "L": bits_to_hex(l), "R": bits_to_hex(r)})
    for i in range(16):
        l, r = r, xor(l, feistel(r, subkeys[i]))
        if trace is not None:
            trace.append({"stage": f"Round {i + 1}", "L": bits_to_hex(l), "R": bits_to_hex(r),
                          "subkey": bits_to_hex(subkeys[i])})
    pre_output = r + l  # swap
    return bits_to_hex(permute(pre_output, FP))

def _run(data_hex, key_hex, decrypt, return_steps):
    data_hex = _clean_hex(data_hex)
    if len(data_hex) == 0 or len(data_hex) % 16 != 0:
        raise ValueError("الـ Hex لازم يكون من مضاعفات 16 خانة (64 bit)")
    subkeys, key_steps = generate_subkeys(key_hex)
    if decrypt:
        subkeys = subkeys[::-1]
    trace, out = [], ""
    for i in range(0, len(data_hex), 16):
        out += _process_block(data_hex[i:i + 16], subkeys, trace if i == 0 else None)
    if return_steps:
        return out, {"key": key_steps, "rounds": trace}
    return out

def des_encrypt(plaintext_hex, key_hex, return_steps=False):
    return _run(plaintext_hex, key_hex, False, return_steps)

def des_decrypt(cipher_hex, key_hex, return_steps=False):
    return _run(cipher_hex, key_hex, True, return_steps)

# ---------------- Text version (ECB mode + PKCS7 padding) ----------------
def _text_key_to_hex(key_text):
    kb = key_text.encode("utf-8")
    if len(kb) != 8:
        raise ValueError("مفتاح النص لازم يكون 8 حروف بالظبط")
    return kb.hex().upper()

def des_encrypt_text(text, key_text, return_steps=False):
    data = text.encode("utf-8")
    pad = 8 - len(data) % 8
    data += bytes([pad]) * pad
    return des_encrypt(data.hex(), _text_key_to_hex(key_text), return_steps)

def des_decrypt_text(cipher_hex, key_text):
    raw = bytes.fromhex(des_decrypt(cipher_hex, _text_key_to_hex(key_text)))
    pad = raw[-1]
    if pad < 1 or pad > 8 or raw[-pad:] != bytes([pad]) * pad:
        raise ValueError("المفتاح غلط أو البيانات مش متشفرة بنفس الطريقة")
    return raw[:-pad].decode("utf-8")

# ---------------- Ready-made examples ----------------
EXAMPLES = {
    "المثال الكلاسيكي (Hex)": {"mode": "Hex", "data": "0123456789ABCDEF", "key": "133457799BBCDFF1"},
    "رسالة نصية": {"mode": "Text", "data": "HELLO DES", "key": "secret12"},
    "نص أطول": {"mode": "Text", "data": "Computer Security Project", "key": "mypass88"},
}

# ---------------- Streamlit UI ----------------
def render():
    import streamlit as st

    st.header("🔐 DES - Data Encryption Standard")
    st.write("DES خوارزمية تشفير متماثل (Symmetric): بتشفّر بلوكات 64 bit بمفتاح 64 bit "
             "(منهم 56 bit فعليين و8 bit للـ parity)، وبتمر بـ 16 جولة من شبكة Feistel.")

    with st.expander("📘 خطوات الخوارزمية"):
        st.markdown("""
1. **توليد المفاتيح:** المفتاح ← PC-1 ← تقسيم C وD ← Shift يسار في كل جولة ← PC-2 ← 16 مفتاح فرعي (48 bit).
2. **Initial Permutation (IP)** على البلوك.
3. **16 جولة Feistel:** `L(i) = R(i-1)` و `R(i) = L(i-1) XOR f(R(i-1), K(i))`
   - الدالة f: توسيع R من 32 لـ 48 bit (E) ← XOR مع المفتاح ← 8 S-boxes ← Permutation (P).
4. **Swap** للنصفين، ثم **Final Permutation (FP)**.
5. **فك التشفير** هو نفس الخطوات بس بترتيب المفاتيح معكوس.
""")

    names = list(EXAMPLES.keys())
    choice = st.selectbox("أمثلة جاهزة", ["-- اختاري --"] + names, key="des_example")
    ex = EXAMPLES.get(choice)
    mode_options = ["Hex", "Text"]
    mode = st.radio("نوع المدخلات", mode_options, horizontal=True,
                    index=mode_options.index(ex["mode"]) if ex else 0, key=f"des_mode_{choice}")
    default_data = ex["data"] if ex else ""
    default_key = ex["key"] if ex else ""
    data = st.text_input("النص / البيانات" + (" (Hex)" if mode == "Hex" else ""),
                         value=default_data, key=f"des_data_{choice}_{mode}")
    key = st.text_input("المفتاح " + ("(16 خانة Hex)" if mode == "Hex" else "(8 حروف)"),
                        value=default_key, key=f"des_key_{choice}_{mode}")

    c1, c2 = st.columns(2)
    do_enc = c1.button("🔒 تشفير", key="des_enc")
    do_dec = c2.button("🔓 فك التشفير", key="des_dec")

    try:
        if do_enc:
            if mode == "Hex":
                res, steps = des_encrypt(data, key, return_steps=True)
            else:
                res, steps = des_encrypt_text(data, key, return_steps=True)
            st.success("النتيجة (Ciphertext Hex):")
            st.code(res)
            _show_steps(st, steps)
        elif do_dec:
            if mode == "Hex":
                res, steps = des_decrypt(data, key, return_steps=True)
                st.success("النتيجة (Plaintext Hex):")
                st.code(res)
                _show_steps(st, steps)
            else:
                st.success("النتيجة (النص الأصلي):")
                st.code(des_decrypt_text(data, key))
    except ValueError as e:
        st.error(f"خطأ في المدخلات: {e}")

def _show_steps(st, steps):
    with st.expander("🔑 المفاتيح الفرعية (16 مفتاح)"):
        st.caption("المفتاح بعد PC-1: " + steps["key"]["after_PC1"])
        rows = [{"Round": r["round"], "Shift": r["shift"], "C": r["C"], "D": r["D"],
                 "Subkey (48 bit)": r["subkey"]} for r in steps["key"]["rounds"]]
        st.dataframe(rows, width="stretch")
    with st.expander("🔄 نتيجة كل جولة (أول بلوك)"):
        st.dataframe(steps["rounds"], width="stretch")

# ---------------- Quick self-test ----------------
if __name__ == "__main__":
    K, PT = "133457799BBCDFF1", "0123456789ABCDEF"
    ct = des_encrypt(PT, K)
    print("Cipher :", ct, "(expected 85E813540F0AB405)")
    print("Decrypt:", des_decrypt(ct, K))
    t = des_encrypt_text("HELLO DES", "secret12")
    print("Text   :", t, "->", des_decrypt_text(t, "secret12"))
    try:
        from Crypto.Cipher import DES
        import os
        for _ in range(50):
            k, p = os.urandom(8), os.urandom(16)
            assert des_encrypt(p.hex(), k.hex()).lower() == DES.new(k, DES.MODE_ECB).encrypt(p).hex()
        print("Matches PyCryptodome on 50 random tests: OK")
    except ImportError:
        print("(PyCryptodome is not installed, skipping the comparison)")