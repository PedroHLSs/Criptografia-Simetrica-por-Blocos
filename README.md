# Block Cipher File Encryption — AES-128-CBC (Implementação Didática)

> Projeto educacional que implementa **manualmente** o algoritmo AES-128 em modo CBC para cifrar e decifrar arquivos binários arbitrários (imagens, PDFs, vídeos, etc.), sem usar nenhuma biblioteca de criptografia pronta.

---

## Índice

1. [Teoria: Cifras de Bloco](#1-teoria-cifras-de-bloco)
2. [O Algoritmo AES](#2-o-algoritmo-aes)
3. [Modo CBC (Cipher Block Chaining)](#3-modo-cbc-cipher-block-chaining)
4. [Padding PKCS#7](#4-padding-pkcs7)
5. [Estrutura do Projeto](#5-estrutura-do-projeto)
6. [Como Executar](#6-como-executar)
7. [Exemplos de Uso](#7-exemplos-de-uso)
8. [Formato do Arquivo Cifrado](#8-formato-do-arquivo-cifrado)
9. [Detalhes de Implementação](#9-detalhes-de-implementação)

---

## 1. Teoria: Cifras de Bloco

Uma **cifra de bloco** é um algoritmo de criptografia simétrica que transforma blocos de tamanho fixo de dados (texto claro) num bloco cifrado de mesmo tamanho, usando uma chave secreta.

### Características Fundamentais

| Propriedade   | Descrição |
|---------------|-----------|
| Tamanho do bloco | Fixo (128 bits no AES) |
| Tamanho da chave | Variável (128, 192 ou 256 bits) |
| Operação básica  | Transformação biunívoca (reversível) |
| Segurança        | Baseada em confusão + difusão (princípios de Shannon) |

### Confusão e Difusão

- **Confusão**: torna a relação entre o texto cifrado e a chave o mais complexa possível → implementada por **SubBytes** (S-Box).
- **Difusão**: cada bit do texto claro influencia muitos bits do texto cifrado → implementada por **ShiftRows** e **MixColumns**.

### Por que precisamos de modos de operação?

Uma cifra de bloco pura (modo ECB) sempre produz o mesmo texto cifrado para o mesmo bloco de entrada. Isso é perigoso — em imagens, é possível ver padrões visuais no arquivo cifrado. Modos como **CBC** resolvem esse problema.

---

## 2. O Algoritmo AES

O **AES** (Advanced Encryption Standard), também chamado **Rijndael**, foi selecionado pelo NIST em 2001 como padrão global. Esta implementação cobre o AES-128 (chave de 128 bits, 10 rodadas).

### Estrutura de Dados: Matriz de Estado

Os 16 bytes de um bloco são organizados em uma matriz **4 × 4 bytes**:

```
Estado = | s[0,0]  s[0,1]  s[0,2]  s[0,3] |
         | s[1,0]  s[1,1]  s[1,2]  s[1,3] |
         | s[2,0]  s[2,1]  s[2,2]  s[2,3] |
         | s[3,0]  s[3,1]  s[3,2]  s[3,3] |
```

Os bytes são lidos da entrada por colunas (byte 0 → s[0,0], byte 1 → s[1,0], ..., byte 4 → s[0,1], etc.).

### Rodadas do AES-128

```
Chave → AddRoundKey (rodada 0)
         │
         ▼
     ┌─────────────────────────────────────────┐
     │  Rodadas 1 a 9:                         │
     │    SubBytes → ShiftRows → MixColumns    │
     │    → AddRoundKey                        │
     └─────────────────────────────────────────┘
         │
         ▼
     Rodada Final (10):
       SubBytes → ShiftRows → AddRoundKey
         │
         ▼
     Texto Cifrado
```

### Operações Detalhadas

#### SubBytes (Substituição)

Cada byte do estado é substituído pelo valor correspondente na **S-Box**, uma tabela de 256 entradas derivada da inversão multiplicativa em GF(2⁸) seguida de uma transformação afim.

```
s[r,c] = SBOX[ s[r,c] ]
```

#### ShiftRows (Deslocamento de Linhas)

A linha `i` é deslocada ciclicamente `i` posições para a esquerda:

```
Antes:   | a  b  c  d |      Depois:  | a  b  c  d |
         | e  f  g  h |               | f  g  h  e |
         | i  j  k  l |               | k  l  i  j |
         | m  n  o  p |               | p  m  n  o |
```

#### MixColumns (Mistura de Colunas)

Cada coluna é tratada como um polinômio sobre **GF(2⁸)** e multiplicada pela matriz constante:

```
     [ 2  3  1  1 ]
M =  [ 1  2  3  1 ]
     [ 1  1  2  3 ]
     [ 3  1  1  2 ]
```

As multiplicações são feitas no campo de Galois GF(2⁸) com o polinômio irredutível `x⁸ + x⁴ + x³ + x + 1` (0x11B).

#### AddRoundKey (XOR com Subchave)

O estado é XORado com a subchave da rodada atual:

```
s[r,c] = s[r,c] XOR rk[r,c]
```

#### Key Schedule (Expansão de Chave)

A chave original de 16 bytes é expandida em 11 subchaves (44 palavras de 32 bits):

```
Para i >= Nk:
  temp = w[i-1]
  Se i % Nk == 0:
    temp = SubWord(RotWord(temp)) XOR Rcon[i/Nk]
  w[i] = w[i-Nk] XOR temp
```

Onde `RotWord` rotaciona ciclicamente e `SubWord` aplica a S-Box byte a byte.

---

## 3. Modo CBC (Cipher Block Chaining)

No modo **CBC**, o bloco de texto claro `Pᵢ` é XORado com o bloco cifrado anterior `Cᵢ₋₁` antes da cifragem. Para o primeiro bloco, usa-se um **IV** (Initialization Vector) aleatório.

### Cifragem CBC

```
C₀ = AES_encrypt(P₀ XOR IV,   key)
C₁ = AES_encrypt(P₁ XOR C₀,  key)
C₂ = AES_encrypt(P₂ XOR C₁,  key)
...
```

### Decifragem CBC

```
P₀ = AES_decrypt(C₀, key) XOR IV
P₁ = AES_decrypt(C₁, key) XOR C₀
P₂ = AES_decrypt(C₂, key) XOR C₁
...
```

### Vantagens do CBC

- Blocos idênticos de texto claro geram texto cifrado diferente.
- Uma imagem cifrada em ECB preserva padrões; em CBC, é indistinguível de ruído.
- O IV não precisa ser secreto, mas deve ser **único e aleatório** a cada cifragem.

---

## 4. Padding PKCS#7

Arquivos reais raramente têm tamanho múltiplo de 16 bytes. O **PKCS#7** (RFC 5652) resolve isso:

- Se o último bloco tem `n` bytes sobrando, adiciona-se `(16 - n)` bytes de padding, cada um com o valor `(16 - n)`.
- Se o arquivo já é múltiplo de 16, adiciona-se um bloco extra de 16 bytes todos iguais a `0x10 = 16`.

### Exemplos

| Tamanho original | Bytes necessários | Padding adicionado |
|-----------------|-------------------|--------------------|
| 13 bytes        | 3                 | `03 03 03` |
| 16 bytes        | 16                | `10 10 10 10 10 10 10 10 10 10 10 10 10 10 10 10` |
| 17 bytes        | 15                | `0F 0F 0F 0F 0F 0F 0F 0F 0F 0F 0F 0F 0F 0F 0F` |

### Remoção do Padding

Na decifragem, lê-se o último byte do arquivo decifrado. Seu valor indica quantos bytes de padding foram adicionados. Todos esses bytes são verificados e removidos.

---

## 5. Estrutura do Projeto

```
block-cipher-file-encryption/
├── aes.py       # Implementação completa do AES-128 (S-Box, ShiftRows,
│                # MixColumns, Key Schedule, modos ECB-bloco e CBC)
├── padding.py   # Padding PKCS#7: adição e remoção
├── encrypt.py   # Cifragem de arquivos: leitura → padding → AES-CBC → escrita
├── decrypt.py   # Decifragem: leitura → AES-CBC → remoção de padding → escrita
├── main.py      # CLI: comandos encrypt, decrypt, verify, test
└── README.md    # Esta documentação
```

### Dependências

- **Python 3.10+** (uso de `match`/`case` e walrus operator `:=`)
- **Nenhuma biblioteca de criptografia externa** — apenas a biblioteca padrão do Python.

---

## 6. Como Executar

### Pré-requisitos

```bash
python --version   # Verificar Python >= 3.10
```

### Clone do Repositório

```bash
git clone https://github.com/seu-usuario/block-cipher-file-encryption.git
cd block-cipher-file-encryption
```

### Comandos Disponíveis

```
python main.py encrypt <entrada> [saida] [--password SENHA]
python main.py decrypt <entrada> [saida] [--password SENHA]
python main.py verify  <original> <recuperado>
python main.py test
```

**Nota**: Se `--password` for omitido, a senha será solicitada de forma segura (sem eco no terminal).

---

## 7. Exemplos de Uso

### Cifrar uma imagem

```bash
python main.py encrypt foto.jpg foto.jpg.enc --password "minha_senha_secreta"
```

Saída esperada:
```
────────────────────────────────────────────────────────────
  CIFRAGEM AES-128-CBC
────────────────────────────────────────────────────────────
[*] Arquivo lido: 245760 bytes (240.00 KB)
[*] Chave derivada: a3f2...
[*] Após padding: 245760 bytes → 15360 blocos de 16 bytes
[*] Cifrando 15360 blocos com AES-128-CBC...
[*] IV gerado: 7f3a...
[*] Cifragem concluída.
[+] Arquivo cifrado salvo em 'foto.jpg.enc' (245784 bytes)
────────────────────────────────────────────────────────────
  Arquivo original : foto.jpg (240.00 KB)
  Arquivo cifrado  : foto.jpg.enc (240.02 KB)
  Blocos AES       : 15360
  IV (hex)         : 7f3a...
  Tempo            : 1.234 s
[OK] Cifragem concluída com sucesso!
```

### Decifrar a imagem

```bash
python main.py decrypt foto.jpg.enc foto_recuperada.jpg --password "minha_senha_secreta"
```

### Verificar integridade (comparação SHA-256)

```bash
python main.py verify foto.jpg foto_recuperada.jpg
```

Saída esperada:
```
[OK] Os arquivos são IDÊNTICOS! A decifragem preservou os dados perfeitamente.
```

### Executar o auto-teste interno

```bash
python main.py test
```

O teste cobre múltiplos tamanhos de arquivo (1 B, 15 B, 16 B, 17 B, 32 B, 1000 B, etc.) para garantir que o padding funciona corretamente em todos os casos limite.

---

## 8. Formato do Arquivo Cifrado

Todo arquivo `.enc` gerado por este programa tem a seguinte estrutura binária:

```
Offset  Tamanho  Conteúdo
──────  ───────  ─────────────────────────────────────────────────────
0       8 bytes  MAGIC: "AES128CB" — identifica o formato do arquivo
8       16 bytes IV (Initialization Vector) — único por arquivo cifrado
24      N×16 B   Ciphertext AES-CBC com padding PKCS#7
```

O IV é gerado com `os.urandom(16)` a cada cifragem, garantindo que o mesmo arquivo cifrado duas vezes produza resultados diferentes.

---

## 9. Detalhes de Implementação

### Derivação de Chave

A senha fornecida pelo usuário é convertida em uma chave de 16 bytes por meio de uma função de derivação simplificada baseada na S-Box do AES com 1024 iterações. Em produção, recomenda-se o uso de **PBKDF2-HMAC-SHA256** ou **Argon2**.

### Aritmética em GF(2⁸)

A multiplicação de bytes em MixColumns usa o **método peasant** (multiplicação russa) com redução pelo polinômio irredutível do AES:

```
p(x) = x⁸ + x⁴ + x³ + x + 1  →  0x11B
```

### Segurança

Esta implementação é **educacional**. Para uso em produção:

- Use uma biblioteca auditada como `cryptography` (Python) ou `OpenSSL`.
- Use PBKDF2/Argon2 para derivação de chave.
- Adicione autenticação de mensagem (HMAC ou modo AES-GCM).
- Proteja o IV e o arquivo contra tampering.

---

## Licença

MIT License — livre para uso educacional e acadêmico.
