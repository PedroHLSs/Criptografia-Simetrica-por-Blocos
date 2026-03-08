"""
padding.py — Implementação do esquema de padding PKCS#7
========================================================
Cifras de bloco requerem que a mensagem tenha comprimento múltiplo do
tamanho do bloco (16 bytes no caso do AES). Como arquivos reais raramente
têm esse múltiplo exato, é necessário preencher (pad) o último bloco.

PKCS#7 (RFC 5652):
  - Se N bytes de padding são necessários (1 ≤ N ≤ 16), cada byte adicionado
    tem o valor N.
  - Se o dado já é múltiplo do tamanho de bloco, um bloco extra de padding
    de 16 bytes (todos com valor 0x10) é adicionado, garantindo que a
    remoção do padding seja sempre não-ambígua.

Exemplos:
  Dados de 13 bytes → 3 bytes de padding adicionados: [0x03, 0x03, 0x03]
  Dados de 16 bytes → 16 bytes de padding adicionados: [0x10 × 16]
  Dados de 17 bytes → 15 bytes de padding adicionados: [0x0F × 15]
"""

BLOCK_SIZE = 16   # AES usa blocos de 16 bytes


def add_padding(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """
    Adiciona padding PKCS#7 ao dado fornecido.

    Calcula quantos bytes são necessários para completar o último bloco,
    então acrescenta esse número (N) de bytes com valor N.

    Args:
        data:       Dados binários de qualquer tamanho.
        block_size: Tamanho do bloco em bytes (padrão: 16 para AES).

    Returns:
        Dados com padding; comprimento sempre múltiplo de block_size.
    """
    if block_size < 1 or block_size > 255:
        raise ValueError(f"block_size deve estar entre 1 e 255, recebido: {block_size}")

    # Número de bytes de padding necessários
    pad_len = block_size - (len(data) % block_size)

    # Cria os bytes de padding: cada byte tem valor igual a pad_len
    padding = bytes([pad_len] * pad_len)

    return data + padding


def remove_padding(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """
    Remove o padding PKCS#7 dos dados decifrados.

    Analisa o último byte do dado para determinar quantos bytes de padding
    foram adicionados, valida a integridadedo padding e os remove.

    Args:
        data:       Dados decifrados com padding PKCS#7.
        block_size: Tamanho do bloco em bytes (padrão: 16 para AES).

    Returns:
        Dados originais sem padding.

    Raises:
        ValueError: Se o padding for inválido (dados corrompidos ou
                    chave errada fornecida na decifragem).
    """
    if len(data) == 0:
        raise ValueError("Dados vazios: impossível remover padding.")

    if len(data) % block_size != 0:
        raise ValueError(
            f"Comprimento dos dados ({len(data)}) não é múltiplo do "
            f"tamanho de bloco ({block_size}). Dado corrompido ou chave incorreta."
        )

    # O último byte indica o comprimento do padding
    pad_len = data[-1]

    # Validações de integridade do padding
    if pad_len < 1 or pad_len > block_size:
        raise ValueError(
            f"Valor de padding inválido: {pad_len}. "
            "O arquivo pode estar corrompido ou a chave está incorreta."
        )

    # Verifica que todos os bytes de padding têm o valor correto
    padding_bytes = data[-pad_len:]
    if any(b != pad_len for b in padding_bytes):
        raise ValueError(
            "Padding PKCS#7 inconsistente: nem todos os bytes de padding "
            "têm o valor esperado. Chave ou arquivo incorretos."
        )

    return data[:-pad_len]


def validate_padding(data: bytes, block_size: int = BLOCK_SIZE) -> bool:
    """
    Verifica se os dados possuem padding PKCS#7 válido, sem lançar exceção.

    Útil para checar antes de tentar remover o padding.

    Returns:
        True se o padding for válido, False caso contrário.
    """
    try:
        remove_padding(data, block_size)
        return True
    except ValueError:
        return False
