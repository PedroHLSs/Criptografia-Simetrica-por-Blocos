"""
encrypt.py — Módulo de cifragem de arquivos binários
======================================================
Responsável por:
  1. Ler qualquer arquivo binário (imagem, PDF, etc.).
  2. Aplicar padding PKCS#7 para garantir múltiplo de 16 bytes.
  3. Cifrar os dados usando AES-128 em modo CBC.
  4. Escrever o arquivo cifrado com o formato:
       [MAGIC 8 bytes][IV 16 bytes][dados cifrados]

Formato do arquivo cifrado (.enc):
  ┌────────────────┬─────────────────┬────────────────────────┐
  │  MAGIC (8B)    │   IV (16B)      │  Ciphertext (N×16 B)   │
  └────────────────┴─────────────────┴────────────────────────┘
  - MAGIC: identifica o arquivo como cifrado por este sistema.
  - IV:    Vetor de Inicialização aleatório único por arquivo.
  - Ciphertext: blocos AES-CBC, com padding PKCS#7 no último bloco.
"""

import os
from aes import derive_key, cbc_encrypt
from padding import add_padding

# Assinatura de 8 bytes que identifica arquivos cifrados por este programa
FILE_MAGIC = b"AES128CB"


def encrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Cifra um arquivo binário e salva o resultado.

    Processo completo:
      1. Lê o arquivo de entrada em modo binário.
      2. Deriva uma chave AES-128 de 16 bytes a partir da senha.
      3. Aplica padding PKCS#7 ao conteúdo.
      4. Gera um IV aleatório de 16 bytes.
      5. Cifra com AES-128-CBC.
      6. Salva: MAGIC + IV + ciphertext no arquivo de saída.

    Args:
        input_path:  Caminho completo do arquivo original.
        output_path: Caminho do arquivo cifrado a ser criado.
        password:    Senha fornecida pelo usuário.

    Returns:
        Dicionário com informações sobre a cifragem:
          - original_size: tamanho original em bytes
          - encrypted_size: tamanho do arquivo cifrado em bytes
          - iv_hex: IV usado (em hexadecimal, para fins informativos)
          - blocks: número de blocos AES processados
    """
    # — Leitura do arquivo original —
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Arquivo de entrada não encontrado: {input_path}")

    with open(input_path, "rb") as f:
        plaintext = f.read()

    original_size = len(plaintext)
    print(f"[*] Arquivo lido: {original_size} bytes ({original_size / 1024:.2f} KB)")

    # — Derivação de chave —
    key = derive_key(password)
    print(f"[*] Chave derivada: {key.hex()}")

    # — Padding PKCS#7 —
    padded = add_padding(plaintext)
    num_blocks = len(padded) // 16
    print(f"[*] Após padding: {len(padded)} bytes → {num_blocks} blocos de 16 bytes")

    # — Cifragem AES-128-CBC —
    print(f"[*] Cifrando {num_blocks} blocos com AES-128-CBC...")
    iv, ciphertext = cbc_encrypt(padded, key)
    print(f"[*] IV gerado: {iv.hex()}")
    print(f"[*] Cifragem concluída.")

    # — Escrita do arquivo cifrado —
    # Formato: MAGIC (8B) + IV (16B) + ciphertext
    with open(output_path, "wb") as f:
        f.write(FILE_MAGIC)
        f.write(iv)
        f.write(ciphertext)

    encrypted_size = os.path.getsize(output_path)
    print(f"[+] Arquivo cifrado salvo em '{output_path}' ({encrypted_size} bytes)")

    return {
        "original_size": original_size,
        "encrypted_size": encrypted_size,
        "iv_hex": iv.hex(),
        "blocks": num_blocks,
    }


def is_encrypted_file(path: str) -> bool:
    """
    Verifica se um arquivo foi cifrado por este sistema lendo o MAGIC header.

    Args:
        path: Caminho do arquivo a verificar.

    Returns:
        True se o arquivo tiver o cabeçalho correto, False caso contrário.
    """
    try:
        with open(path, "rb") as f:
            magic = f.read(len(FILE_MAGIC))
        return magic == FILE_MAGIC
    except OSError:
        return False
