"""
aes.py — Implementação manual do AES-128 (cifra de bloco inspirada no AES)
============================================================================
Implementa todas as operações fundamentais do AES:
  - Aritmética no campo de Galois GF(2^8)
  - S-Box e S-Box inversa (SubBytes / InvSubBytes)
  - ShiftRows e InvShiftRows
  - MixColumns e InvMixColumns
  - AddRoundKey
  - Expansão de chave (Key Schedule de Rijndael)
  - Cifração e decifração de um único bloco de 16 bytes
  - Modo CBC (Cipher Block Chaining) com IV aleatório

Parâmetros do algoritmo:
  - Tamanho do bloco: 128 bits (16 bytes)
  - Tamanho da chave: 128 bits (16 bytes)
  - Rodadas: 10
"""

import os

# ---------------------------------------------------------------------------
# Constantes do AES
# ---------------------------------------------------------------------------

# Número de rodadas para AES-128
NR = 10

# Tamanho do bloco em palavras de 32 bits (Nb = 4 → 16 bytes)
NB = 4

# Tamanho da chave em palavras de 32 bits (Nk = 4 → 16 bytes para AES-128)
NK = 4

# ---------------------------------------------------------------------------
# S-Box do AES (tabela de substituição não-linear)
# Gerada a partir da inversão multiplicativa em GF(2^8) seguida de
# transformação afim. Conforme especificação FIPS 197.
# ---------------------------------------------------------------------------
SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

# S-Box inversa (usada na decifragem)
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

# Constantes de rodada (Rcon) — potências de 2 em GF(2^8)
RCON = [
    0x00,  # não utilizado (indexação a partir de 1)
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1B, 0x36,
]

# ---------------------------------------------------------------------------
# Aritmética no Campo de Galois GF(2^8)
# Polinômio irredutível: x^8 + x^4 + x^3 + x + 1  (0x11B)
# ---------------------------------------------------------------------------

def gf_mul(a: int, b: int) -> int:
    """
    Multiplicação de dois bytes no campo GF(2^8).
    Usa o método peasant (multiplicação russa) com redução pelo polinômio
    irredutível do AES: 0x11B.

    Esta operação é a base de MixColumns.
    """
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a          # adição em GF(2) é XOR
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF      # multiplicar por x (shift left), mascarar 8 bits
        if hi_bit:
            a ^= 0x1B            # redução modular pelo polinômio irredutível
        b >>= 1
    return result


# Pré-computação das tabelas de multiplicação por 2 e 3 em GF(2^8)
# (utilizadas em MixColumns)
XTIME = [gf_mul(i, 2) for i in range(256)]


def gf_mul_const(byte: int, const: int) -> int:
    """Multiplica um byte por uma constante pequena em GF(2^8)."""
    return gf_mul(byte, const)


# ---------------------------------------------------------------------------
# Representação de estado como matriz 4x4
# O AES organiza os 16 bytes do bloco em uma matriz de estado 4 linhas × 4 colunas.
# Os bytes são preenchidos coluna por coluna.
# ---------------------------------------------------------------------------

def bytes_to_state(block: bytes) -> list:
    """
    Converte 16 bytes em uma matriz de estado 4×4.
    state[linha][coluna]
    """
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def state_to_bytes(state: list) -> bytes:
    """Converte a matriz de estado 4×4 de volta em 16 bytes."""
    return bytes(state[r][c] for c in range(4) for r in range(4))


# ---------------------------------------------------------------------------
# AddRoundKey — XOR do estado com a subchave da rodada
# ---------------------------------------------------------------------------

def add_round_key(state: list, round_key: list) -> list:
    """
    Combina o estado atual com a subchave da rodada usando XOR bit a bit.
    round_key é uma lista de 4 palavras (cada palavra = lista de 4 bytes).
    """
    return [
        [state[r][c] ^ round_key[c][r] for c in range(4)]
        for r in range(4)
    ]


# ---------------------------------------------------------------------------
# SubBytes — substituição não-linear byte a byte via S-Box
# ---------------------------------------------------------------------------

def sub_bytes(state: list) -> list:
    """Aplica a S-Box a cada byte do estado (passo de confusão)."""
    return [[SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def inv_sub_bytes(state: list) -> list:
    """Aplica a S-Box inversa a cada byte (decifragem)."""
    return [[INV_SBOX[state[r][c]] for c in range(4)] for r in range(4)]


# ---------------------------------------------------------------------------
# ShiftRows — rotação cíclica das linhas do estado
# ---------------------------------------------------------------------------

def shift_rows(state: list) -> list:
    """
    Rotate cada linha i de state i posições para a esquerda:
      linha 0: sem rotação
      linha 1: rotação de 1 byte para a esquerda
      linha 2: rotação de 2 bytes para a esquerda
      linha 3: rotação de 3 bytes para a esquerda
    Proporciona difusão entre as colunas.
    """
    return [state[r][r:] + state[r][:r] for r in range(4)]


def inv_shift_rows(state: list) -> list:
    """
    Rotação inversa: cada linha i é deslocada i posições para a direita.
    """
    return [state[r][(4 - r) % 4:] + state[r][:(4 - r) % 4] for r in range(4)]


# ---------------------------------------------------------------------------
# MixColumns — combinação linear das colunas em GF(2^8)
# ---------------------------------------------------------------------------

def mix_single_column(col: list) -> list:
    """
    Aplica a transformação MixColumns a uma coluna de 4 bytes.
    Matriz de multiplicação:
        [2 3 1 1]
        [1 2 3 1]
        [1 1 2 3]
        [3 1 1 2]
    """
    s0, s1, s2, s3 = col
    return [
        gf_mul_const(s0, 2) ^ gf_mul_const(s1, 3) ^ s2            ^ s3,
        s0            ^ gf_mul_const(s1, 2) ^ gf_mul_const(s2, 3) ^ s3,
        s0            ^ s1            ^ gf_mul_const(s2, 2) ^ gf_mul_const(s3, 3),
        gf_mul_const(s0, 3) ^ s1            ^ s2            ^ gf_mul_const(s3, 2),
    ]


def mix_columns(state: list) -> list:
    """Aplica MixColumns a todas as 4 colunas do estado."""
    # Transpõe para facilitar acesso por colunas, aplica, transpõe de volta
    cols = [[state[r][c] for r in range(4)] for c in range(4)]
    mixed_cols = [mix_single_column(col) for col in cols]
    return [[mixed_cols[c][r] for c in range(4)] for r in range(4)]


def inv_mix_single_column(col: list) -> list:
    """
    Transformação inversa de MixColumns.
    Matriz de multiplicação inversa:
        [0x0e  0x0b  0x0d  0x09]
        [0x09  0x0e  0x0b  0x0d]
        [0x0d  0x09  0x0e  0x0b]
        [0x0b  0x0d  0x09  0x0e]
    """
    s0, s1, s2, s3 = col
    return [
        gf_mul_const(s0, 0x0e) ^ gf_mul_const(s1, 0x0b) ^ gf_mul_const(s2, 0x0d) ^ gf_mul_const(s3, 0x09),
        gf_mul_const(s0, 0x09) ^ gf_mul_const(s1, 0x0e) ^ gf_mul_const(s2, 0x0b) ^ gf_mul_const(s3, 0x0d),
        gf_mul_const(s0, 0x0d) ^ gf_mul_const(s1, 0x09) ^ gf_mul_const(s2, 0x0e) ^ gf_mul_const(s3, 0x0b),
        gf_mul_const(s0, 0x0b) ^ gf_mul_const(s1, 0x0d) ^ gf_mul_const(s2, 0x09) ^ gf_mul_const(s3, 0x0e),
    ]


def inv_mix_columns(state: list) -> list:
    """Aplica InvMixColumns a todas as 4 colunas do estado."""
    cols = [[state[r][c] for r in range(4)] for c in range(4)]
    mixed_cols = [inv_mix_single_column(col) for col in cols]
    return [[mixed_cols[c][r] for c in range(4)] for r in range(4)]


# ---------------------------------------------------------------------------
# Key Schedule (Expansão de Chave — Rijndael Key Schedule)
# ---------------------------------------------------------------------------

def sub_word(word: list) -> list:
    """Aplica a S-Box a cada byte de uma palavra de 4 bytes."""
    return [SBOX[b] for b in word]


def rot_word(word: list) -> list:
    """Rotação cíclica de 1 byte para a esquerda: [a,b,c,d] → [b,c,d,a]."""
    return [word[1], word[2], word[3], word[0]]


def key_expansion(key: bytes) -> list:
    """
    Expande a chave original de 16 bytes em 11 subchaves de 16 bytes cada
    (uma para cada rodada + rodada inicial), totalizando 44 palavras de 4 bytes.

    Algoritmo de Rijndael Key Schedule para AES-128:
      - As primeiras Nk=4 palavras são copiadas diretamente da chave.
      - As demais são derivadas combinando XOR, rotação, substituição e Rcon.
    """
    # Divide a chave em NK palavras de 4 bytes
    w = [[key[4 * i + j] for j in range(4)] for i in range(NK)]

    for i in range(NK, NB * (NR + 1)):
        temp = w[i - 1][:]
        if i % NK == 0:
            # RotWord → SubWord → XOR com Rcon
            temp = [b ^ rc for b, rc in zip(sub_word(rot_word(temp)), [RCON[i // NK], 0, 0, 0])]
        # XOR com a palavra NK posições atrás
        w.append([a ^ b for a, b in zip(w[i - NK], temp)])

    # Agrupa em subchaves: cada subchave tem 4 palavras (16 bytes)
    round_keys = [w[4 * i: 4 * i + 4] for i in range(NR + 1)]
    return round_keys


# ---------------------------------------------------------------------------
# Cifração de um único bloco de 16 bytes (AES-128 Encrypt)
# ---------------------------------------------------------------------------

def aes_encrypt_block(block: bytes, round_keys: list) -> bytes:
    """
    Cifra um bloco de exatamente 16 bytes usando AES-128.

    Estrutura das rodadas:
      Rodada 0  : AddRoundKey (XOR com subchave inicial)
      Rodadas 1–9: SubBytes → ShiftRows → MixColumns → AddRoundKey
      Rodada 10  : SubBytes → ShiftRows → AddRoundKey (sem MixColumns)
    """
    state = bytes_to_state(block)
    state = add_round_key(state, round_keys[0])

    for rnd in range(1, NR):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])

    # Rodada final: sem MixColumns
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[NR])

    return state_to_bytes(state)


# ---------------------------------------------------------------------------
# Decifragem de um único bloco de 16 bytes (AES-128 Decrypt)
# ---------------------------------------------------------------------------

def aes_decrypt_block(block: bytes, round_keys: list) -> bytes:
    """
    Decifra um bloco de exatamente 16 bytes usando AES-128.

    Estrutura das rodadas (inversas e em ordem reversa):
      Rodada 0  : AddRoundKey (XOR com subchave da rodada 10)
      Rodadas 1–9: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
      Rodada 10  : InvShiftRows → InvSubBytes → AddRoundKey
    """
    state = bytes_to_state(block)
    state = add_round_key(state, round_keys[NR])

    for rnd in range(NR - 1, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[rnd])
        state = inv_mix_columns(state)

    # Rodada final (sem InvMixColumns)
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])

    return state_to_bytes(state)


# ---------------------------------------------------------------------------
# Derivação de chave a partir de string/senha (PBKDF simples)
# ---------------------------------------------------------------------------

def derive_key(password: str) -> bytes:
    """
    Deriva uma chave de 16 bytes a partir de uma senha fornecida pelo usuário.
    Usa uma função de hash simples baseada em XOR e deslocamentos para fins didáticos.

    Em produção, use PBKDF2 ou Argon2.
    """
    password_bytes = password.encode("utf-8")
    key = bytearray(16)

    # Espalha os bytes da senha pelos 16 posições da chave com mistura
    for i, byte in enumerate(password_bytes):
        pos = i % 16
        key[pos] ^= byte
        key[(pos + 1) % 16] ^= (byte << 1) & 0xFF
        key[(pos + 7) % 16] ^= (byte >> 1)

    # Múltiplas rodadas de mistura para aumentar a difusão
    for _ in range(1024):
        for i in range(16):
            key[i] = SBOX[key[i] ^ key[(i + 1) % 16]]

    return bytes(key)


# ---------------------------------------------------------------------------
# Modo CBC (Cipher Block Chaining)
# ---------------------------------------------------------------------------

def cbc_encrypt(plaintext: bytes, key: bytes) -> tuple:
    """
    Cifra dados arbitrários usando AES-128 em modo CBC.

    No modo CBC:
      - Cada bloco de texto claro é XORado com o bloco cifrado anterior
        antes de ser cifrado.
      - O primeiro bloco é XORado com o IV (vetor de inicialização aleatório).
      - Isso garante que blocos idênticos de texto claro gerem texto cifrado
        diferente, eliminando padrões visuais.

    Retorna: (iv, ciphertext)
      - iv: vetor de inicialização de 16 bytes (necessário para decifrar)
      - ciphertext: dados cifrados
    """
    round_keys = key_expansion(key)
    iv = os.urandom(16)          # IV aleatório e diferente a cada cifragem

    ciphertext = bytearray()
    prev_block = iv              # o primeiro "bloco anterior" é o IV

    # Processa bloco a bloco (cada bloco tem exatamente 16 bytes)
    for i in range(0, len(plaintext), 16):
        block = plaintext[i:i + 16]

        # XOR do bloco atual com o bloco cifrado anterior (encadeamento)
        xored = bytes(p ^ c for p, c in zip(block, prev_block))

        # Cifração AES do bloco XORado
        encrypted_block = aes_encrypt_block(xored, round_keys)
        ciphertext.extend(encrypted_block)
        prev_block = encrypted_block

    return iv, bytes(ciphertext)


def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decifra dados usando AES-128 em modo CBC.

    Processo inverso da cifragem:
      1. Decifra o bloco cifrado com AES.
      2. XOR o resultado com o bloco cifrado anterior (ou IV para o 1º bloco).
      3. O resultado é o bloco de texto claro original.
    """
    round_keys = key_expansion(key)
    plaintext = bytearray()
    prev_block = iv

    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]

        # Decifragem AES do bloco
        decrypted_block = aes_decrypt_block(block, round_keys)

        # XOR com o bloco cifrado anterior para obter o texto claro
        plain_block = bytes(d ^ p for d, p in zip(decrypted_block, prev_block))
        plaintext.extend(plain_block)
        prev_block = block

    return bytes(plaintext)
