"""
decrypt.py — Módulo de decifragem de arquivos binários
=======================================================
Responsável por:
  1. Ler o arquivo cifrado no formato produzido por encrypt.py.
  2. Extrair o IV (vetor de inicialização) do cabeçalho.
  3. Decifrar usando AES-128 em modo CBC.
  4. Remover o padding PKCS#7.
  5. Reconstruir o arquivo original idêntico ao original.

Formato esperado do arquivo cifrado (.enc):
  ┌────────────────┬─────────────────┬────────────────────────┐
  │  MAGIC (8B)    │   IV (16B)      │  Ciphertext (N×16 B)   │
  └────────────────┴─────────────────┴────────────────────────┘
"""

import os
from aes import derive_key, cbc_decrypt
from padding import remove_padding
from encrypt import FILE_MAGIC

# Tamanho do cabeçalho: MAGIC (8 bytes) + IV (16 bytes)
HEADER_SIZE = len(FILE_MAGIC) + 16


def decrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Decifra um arquivo previamente cifrado por encrypt_file().

    Processo completo:
      1. Lê o arquivo cifrado em modo binário.
      2. Valida o cabeçalho MAGIC.
      3. Extrai o IV (bytes 8–23).
      4. Deriva a mesma chave AES-128 a partir da senha.
      5. Decifra com AES-128-CBC.
      6. Remove o padding PKCS#7.
      7. Salva o arquivo original reconstruído.

    Args:
        input_path:  Caminho do arquivo cifrado (.enc).
        output_path: Caminho onde o arquivo decifrado será salvo.
        password:    Senha usada durante a cifragem.

    Returns:
        Dicionário com informações sobre a decifragem:
          - encrypted_size: tamanho do arquivo cifrado em bytes
          - decrypted_size: tamanho do arquivo original recuperado
          - iv_hex: IV extraído do cabeçalho
          - blocks: número de blocos AES processados

    Raises:
        FileNotFoundError: Se o arquivo cifrado não existir.
        ValueError: Se o cabeçalho for inválido ou o padding estiver corrompido.
    """
    # — Leitura do arquivo cifrado —
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Arquivo cifrado não encontrado: {input_path}")

    with open(input_path, "rb") as f:
        file_data = f.read()

    encrypted_size = len(file_data)
    print(f"[*] Arquivo cifrado lido: {encrypted_size} bytes")

    # — Validação do cabeçalho MAGIC —
    magic = file_data[:len(FILE_MAGIC)]
    if magic != FILE_MAGIC:
        raise ValueError(
            f"Arquivo inválido: cabeçalho '{magic}' não corresponde ao esperado '{FILE_MAGIC}'. "
            "O arquivo pode não ter sido cifrado por este programa."
        )
    print(f"[*] Cabeçalho MAGIC verificado: OK")

    # — Extração do IV —
    iv = file_data[len(FILE_MAGIC):HEADER_SIZE]
    print(f"[*] IV extraído: {iv.hex()}")

    # — Extração do ciphertext —
    ciphertext = file_data[HEADER_SIZE:]
    num_blocks = len(ciphertext) // 16
    print(f"[*] Ciphertext: {len(ciphertext)} bytes → {num_blocks} blocos")

    if len(ciphertext) == 0:
        raise ValueError("Arquivo cifrado está vazio (sem ciphertext).")

    if len(ciphertext) % 16 != 0:
        raise ValueError(
            f"Tamanho do ciphertext ({len(ciphertext)}) não é múltiplo de 16. "
            "Arquivo corrompido."
        )

    # — Derivação de chave (deve ser idêntica à usada na cifragem) —
    key = derive_key(password)
    print(f"[*] Chave derivada: {key.hex()}")

    # — Decifragem AES-128-CBC —
    print(f"[*] Decifrando {num_blocks} blocos com AES-128-CBC...")
    padded_plaintext = cbc_decrypt(ciphertext, key, iv)
    print(f"[*] Decifragem concluída.")

    # — Remoção do padding PKCS#7 —
    try:
        plaintext = remove_padding(padded_plaintext)
    except ValueError as e:
        raise ValueError(
            f"Falha ao remover padding PKCS#7: {e}\n"
            "Verifique se a senha informada está correta."
        ) from e

    decrypted_size = len(plaintext)
    print(f"[*] Após remoção do padding: {decrypted_size} bytes")

    # — Escrita do arquivo decifrado —
    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"[+] Arquivo decifrado salvo em '{output_path}' ({decrypted_size} bytes)")

    return {
        "encrypted_size": encrypted_size,
        "decrypted_size": decrypted_size,
        "iv_hex": iv.hex(),
        "blocks": num_blocks,
    }
