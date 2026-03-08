"""
main.py — Interface de linha de comando (CLI) do criptografador AES-128
========================================================================
Ponto de entrada principal do projeto.

Uso:
    python main.py encrypt <arquivo_entrada> <arquivo_saida> [--password SENHA]
    python main.py decrypt <arquivo_entrada> <arquivo_saida> [--password SENHA]
    python main.py verify  <arquivo_original> <arquivo_decifrado>
    python main.py test

Exemplos:
    python main.py encrypt foto.jpg foto.jpg.enc --password "minha_senha_secreta"
    python main.py decrypt foto.jpg.enc foto_recuperada.jpg --password "minha_senha_secreta"
    python main.py verify foto.jpg foto_recuperada.jpg
"""

import argparse
import sys
import os
import hashlib
import time

from encrypt import encrypt_file, is_encrypted_file
from decrypt import decrypt_file


# ---------------------------------------------------------------------------
# Utilitários
# ---------------------------------------------------------------------------

def get_password_interactive(prompt: str = "Senha: ") -> str:
    """Solicita a senha interativamente, ocultando os caracteres digitados."""
    import getpass
    return getpass.getpass(prompt)


def file_sha256(path: str) -> str:
    """Calcula o hash SHA-256 de um arquivo para verificação de integridade."""
    sha = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def format_size(n_bytes: int) -> str:
    """Formata um valor em bytes de forma legível."""
    if n_bytes < 1024:
        return f"{n_bytes} B"
    elif n_bytes < 1024 ** 2:
        return f"{n_bytes / 1024:.2f} KB"
    else:
        return f"{n_bytes / 1024 ** 2:.2f} MB"


def print_separator(char: str = "─", width: int = 60) -> None:
    print(char * width)


# ---------------------------------------------------------------------------
# Comando: cifrar
# ---------------------------------------------------------------------------

def cmd_encrypt(args: argparse.Namespace) -> int:
    print_separator()
    print("  CIFRAGEM AES-128-CBC")
    print_separator()

    password = args.password or get_password_interactive("Digite a senha de cifragem: ")

    if not password:
        print("[ERRO] A senha não pode ser vazia.")
        return 1

    output = args.output or (args.input + ".enc")

    start = time.perf_counter()
    try:
        info = encrypt_file(args.input, output, password)
    except FileNotFoundError as e:
        print(f"[ERRO] {e}")
        return 1
    elapsed = time.perf_counter() - start

    print_separator()
    print(f"  Arquivo original : {args.input} ({format_size(info['original_size'])})")
    print(f"  Arquivo cifrado  : {output} ({format_size(info['encrypted_size'])})")
    print(f"  Blocos AES       : {info['blocks']}")
    print(f"  IV (hex)         : {info['iv_hex']}")
    print(f"  Tempo            : {elapsed:.3f} s")
    print_separator()
    print("[OK] Cifragem concluída com sucesso!")
    return 0


# ---------------------------------------------------------------------------
# Comando: decifrar
# ---------------------------------------------------------------------------

def cmd_decrypt(args: argparse.Namespace) -> int:
    print_separator()
    print("  DECIFRAGEM AES-128-CBC")
    print_separator()

    if not is_encrypted_file(args.input):
        print(f"[AVISO] O arquivo '{args.input}' não parece ter sido cifrado por este programa.")
        print("         Continuando mesmo assim...")

    password = args.password or get_password_interactive("Digite a senha de decifragem: ")

    if not password:
        print("[ERRO] A senha não pode ser vazia.")
        return 1

    output = args.output or args.input.removesuffix(".enc") + ".dec"

    start = time.perf_counter()
    try:
        info = decrypt_file(args.input, output, password)
    except (FileNotFoundError, ValueError) as e:
        print(f"[ERRO] {e}")
        return 1
    elapsed = time.perf_counter() - start

    print_separator()
    print(f"  Arquivo cifrado   : {args.input} ({format_size(info['encrypted_size'])})")
    print(f"  Arquivo decifrado : {output} ({format_size(info['decrypted_size'])})")
    print(f"  Blocos AES        : {info['blocks']}")
    print(f"  IV (hex)          : {info['iv_hex']}")
    print(f"  Tempo             : {elapsed:.3f} s")
    print_separator()
    print("[OK] Decifragem concluída com sucesso!")
    return 0


# ---------------------------------------------------------------------------
# Comando: verificar integridade
# ---------------------------------------------------------------------------

def cmd_verify(args: argparse.Namespace) -> int:
    print_separator()
    print("  VERIFICAÇÃO DE INTEGRIDADE (SHA-256)")
    print_separator()

    for path in [args.original, args.recovered]:
        if not os.path.isfile(path):
            print(f"[ERRO] Arquivo não encontrado: {path}")
            return 1

    print(f"[*] Calculando SHA-256 de '{args.original}'...")
    hash_original = file_sha256(args.original)

    print(f"[*] Calculando SHA-256 de '{args.recovered}'...")
    hash_recovered = file_sha256(args.recovered)

    print(f"\n  Original  SHA-256: {hash_original}")
    print(f"  Decifrado SHA-256: {hash_recovered}")
    print_separator()

    if hash_original == hash_recovered:
        print("[OK] Os arquivos são IDÊNTICOS! A decifragem preservou os dados perfeitamente.")
        return 0
    else:
        print("[FALHA] Os arquivos são DIFERENTES! Possível corrupção ou senha incorreta.")
        return 2


# ---------------------------------------------------------------------------
# Comando: auto-teste
# ---------------------------------------------------------------------------

def cmd_test(args: argparse.Namespace) -> int:
    """
    Executa um teste automatizado completo:
      1. Cria um arquivo de teste com dados aleatórios.
      2. Cifra o arquivo.
      3. Decifra o arquivo.
      4. Compara os hashes SHA-256.
    """
    import tempfile

    print_separator()
    print("  AUTO-TESTE DO SISTEMA AES-128-CBC")
    print_separator()

    test_password = "chave_de_teste_educacional_2024"

    # Testa com diferentes tamanhos para cobrir edge cases do padding
    test_sizes = [1, 15, 16, 17, 31, 32, 33, 100, 1000, 16384]

    all_passed = True

    for size in test_sizes:
        # Cria arquivo de teste com dados aleatórios
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tmp:
            tmp_path = tmp.name
            tmp.write(os.urandom(size))

        enc_path = tmp_path + ".enc"
        dec_path = tmp_path + ".dec"

        try:
            encrypt_file(tmp_path, enc_path, test_password)
            decrypt_file(enc_path, dec_path, test_password)

            h_orig = file_sha256(tmp_path)
            h_dec  = file_sha256(dec_path)

            if h_orig == h_dec:
                print(f"  [PASS] Tamanho {size:6d} bytes → hash idêntico")
            else:
                print(f"  [FAIL] Tamanho {size:6d} bytes → HASH DIFERENTE!")
                all_passed = False

        except Exception as e:
            print(f"  [ERRO] Tamanho {size:6d} bytes → {e}")
            all_passed = False

        finally:
            for p in [tmp_path, enc_path, dec_path]:
                if os.path.exists(p):
                    os.remove(p)

    print_separator()
    if all_passed:
        print("[OK] Todos os testes passaram! O sistema está funcionando corretamente.")
        return 0
    else:
        print("[FALHA] Um ou mais testes falharam.")
        return 1


# ---------------------------------------------------------------------------
# Parser de argumentos
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Criptografador de arquivos AES-128-CBC (implementação didática)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos de uso:
  python main.py encrypt foto.jpg foto.jpg.enc --password "senha_secreta"
  python main.py decrypt foto.jpg.enc foto_recuperada.jpg --password "senha_secreta"
  python main.py verify foto.jpg foto_recuperada.jpg
  python main.py test
        """,
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcomando: encrypt
    enc = subparsers.add_parser("encrypt", help="Cifra um arquivo")
    enc.add_argument("input",  help="Arquivo de entrada (qualquer tipo binário)")
    enc.add_argument("output", nargs="?", help="Arquivo de saída cifrado (padrão: <entrada>.enc)")
    enc.add_argument("--password", "-p", help="Senha de cifragem (se omitida, será solicitada)")

    # Subcomando: decrypt
    dec = subparsers.add_parser("decrypt", help="Decifra um arquivo")
    dec.add_argument("input",  help="Arquivo cifrado (.enc)")
    dec.add_argument("output", nargs="?", help="Arquivo de saída decifrado")
    dec.add_argument("--password", "-p", help="Senha de decifragem (se omitida, será solicitada)")

    # Subcomando: verify
    ver = subparsers.add_parser("verify", help="Verifica integridade por SHA-256")
    ver.add_argument("original",  help="Arquivo original")
    ver.add_argument("recovered", help="Arquivo recuperado após decifragem")

    # Subcomando: test
    subparsers.add_parser("test", help="Executa teste automatizado interno")

    return parser


# ---------------------------------------------------------------------------
# Ponto de entrada
# ---------------------------------------------------------------------------

def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "encrypt": cmd_encrypt,
        "decrypt": cmd_decrypt,
        "verify":  cmd_verify,
        "test":    cmd_test,
    }

    handler = dispatch.get(args.command)
    if handler is None:
        parser.print_help()
        return 1

    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
