# Desvios entre a implementação e o artigo

## Estado atual — formato 5

A implementação atual substitui o stub Rust por assembly x86-64 em `stub/asm/`.
As entradas 1–15 abaixo são o histórico das etapas anteriores; a seção 16 registra
a base que as substitui. Em particular, os formatos de payload
2/3, a auto-relocação, o RWX permanente e as verificações somente na inicialização
não descrevem mais o código atual. A seção 17 atualiza o tratamento das strings e
o escopo da resposta a violações. A seção 18 acrescenta a cifra da aplicação e a
remoção de metadados; a seção 19 registra os testes automatizados. O resumo
vigente está em [divergencias.md](divergencias.md). Detalhes do formato estão em
`stub/FORMATO.md`.

Este documento registra as decisões de implementação que **divergem** ou
**especificam além** do que consta em `artigo.tex`. Serve de base para atualizar
o artigo posteriormente. Cada entrada indica a referência no artigo, o que ele
especifica, o que foi implementado e a ação sugerida no texto.

Legenda de tipo:

- **Contradição** — a implementação diverge do que o artigo afirma.
- **Temporário** — divergência intencional desta fase, a reconciliar em etapa futura.
- **Especificação adicional** — detalhe não definido no artigo, fixado pela implementação.
- **Pré-existente** — divergência já presente no código antes desta etapa.

---

## 1. Licença embutida no binário (build por cliente) — Contradição

- **Artigo:** Seção IV-C, passo 3 (linha 154): o validador "solicita a chave de
  licença ao usuário" em tempo de execução. O fluxo de proteção (Seção IV-B) não
  inclui etapa de injeção de licença.
- **Implementado:** o subcomando `protect` embute um token de licença (gerado por
  `gen-license`) dentro do binário protegido, no mesmo bloco de dados da chave
  pública. Cada binário protegido é vinculado a uma licença fixa.
- **Justificativa:** decisão de produto. O modelo do artigo (licença fornecida
  pelo usuário) e o modelo implementado (licença embutida) são ambos válidos,
  porém distintos.
- **Ação no artigo:**
  - Adicionar, na Seção IV-B, uma etapa de "Injeção da Licença" ao fluxo de proteção.
  - Ajustar a Seção IV-C, passo 3, para que o validador leia a licença do bloco
    embutido em vez de solicitá-la ao usuário — ou descrever ambos os modelos e
    indicar qual é o padrão.
  - Rever a Seção V (verificação periódica, hardware binding) considerando que a
    licença já está no binário.

## 2. Chave pública armazenada de forma contígua (fragmentação adiada) — Temporário

- **Artigo:** Seção V-C (linhas 201–220): a chave pública é fragmentada em *n*
  blocos de tamanho variável, distribuídos em regiões distintas, com tabela de
  reconstrução protegida por ofuscação aritmética.
- **Implementado:** a chave pública é armazenada como um bloco único e contíguo
  no segmento injetado. Sem fragmentação e sem tabela de reconstrução.
- **Justificativa:** a fragmentação e a tabela de reconstrução são consumidas pelo
  validador e pelo pipeline de ofuscação, ainda não implementados. A injeção
  contígua é um subconjunto incremental; a fragmentação será adicionada junto
  dessas etapas.
- **Ação no artigo:** nenhuma alteração permanente. Esta divergência deve
  desaparecer quando a fragmentação for implementada; registra-se apenas que o
  estado atual do código é parcial.

## 3. Técnica de injeção: segmento PT_NOTE → PT_LOAD (não "nova seção") — Contradição terminológica + Especificação adicional

- **Artigo:** Seção IV-B, passo 3 (linha 140) e demais menções: refere-se à
  inserção de código/dados "como uma nova **seção**".
- **Implementado:** a injeção adiciona um **segmento** (program header), não uma
  seção. A técnica reaproveita um cabeçalho de programa `PT_NOTE` existente,
  convertendo-o em `PT_LOAD` somente-leitura que aponta para os dados anexados ao
  fim do arquivo (técnica clássica de Silvio Cesare). A tabela de seções não é
  modificada.
- **Justificativa:** o carregamento em memória é regido pelos **program headers**
  (segmentos), não pelos section headers, que são opcionais e usados por
  ferramentas de linkedição/depuração. Reaproveitar o PT_NOTE evita deslocar a
  tabela de program headers e preserva todos os offsets existentes do binário,
  reduzindo o risco de corrupção. É a abordagem consolidada para injeção em ELF.
- **Caveats (a mencionar no artigo):**
  - A técnica requer que o binário de entrada possua um segmento `PT_NOTE`
    (presente na maioria dos binários GCC/Clang, mas não garantido). Binários sem
    PT_NOTE não são suportados por esta técnica.
  - Ao reaproveitar o PT_NOTE, as notas originais (ex.: `.note.gnu.build-id`)
    deixam de ser cobertas por um program header, embora permaneçam no arquivo.
    Isso pode afetar ferramentas que dependem do build-id via segmento (ex.:
    correlação de símbolos em coredumps), sem afetar a execução.
- **Ação no artigo:** corrigir a terminologia de "seção" para "segmento" onde se
  refere à injeção carregável, e especificar o mecanismo PT_NOTE→PT_LOAD na Seção
  IV-B/IV-D.

## 4. Layout do bloco de dados injetado — Especificação adicional

- **Artigo:** não especifica o formato de armazenamento dos dados injetados.
- **Implementado:** bloco com cabeçalho e campos com prefixo de comprimento
  (little-endian), definido em `src/payload.rs`:

  ```
  magic         [u8; 8]  = "ELFHDATA"
  version       u16      = 2
  modulus_len   u32
  modulus       [modulus_len]   modulo da chave pública do desenvolvedor (big-endian)
  exponent_len  u32
  exponent      [exponent_len]  expoente da chave pública do desenvolvedor (big-endian)
  license_len   u32
  license       [license_len]   token de licença (Base64 ASCII, saída de gen-license)
  ```

  A chave pública RSA é decomposta em módulo e expoente (big-endian) na injeção,
  em vez de SPKI DER, para que o stub freestanding a consuma sem um parser DER.
  A licença é armazenada como o token Base64 produzido por `gen-license`, de modo
  que o validador possa decodificá-la exatamente como no Algoritmo 4 (linha 233).
- **Ação no artigo:** documentar este layout (ou o layout final, após
  fragmentação) na Seção V.

## 5. Metadados da licença divergentes do artigo — Pré-existente

- **Artigo:** Seção V (linha 179): `Metadados = ID_Produto || Versão ||
  Data_Expiração || Hardware_ID (opcional) || Flags`.
- **Implementado (`src/license.rs`):** `magic "ELFH" || version u16 || user_id u64
  || product_id u32 || issued_at i64 || expires_at i64`. Há um campo `user_id`
  inexistente no artigo, e faltam `Versão`, `Hardware_ID` e `Flags`.
- **Justificativa:** divergência anterior a esta etapa. Será reconciliada ao
  implementar o validador, quando gerador e verificador precisarão concordar
  exatamente no layout binário (a assinatura cobre esses bytes).
- **Ação no artigo:** alinhar a estrutura da Seção V ao layout final, ou ajustar o
  código ao artigo. Decisão pendente.

## 6. Esquema de assinatura RSA PKCS#1 v1.5 (artigo prefere Ed25519) — Pré-existente

- **Artigo:** Seção II-C (linha 97): apresenta RSA-PSS e Ed25519 como candidatos,
  com preferência por Ed25519 por tamanho e desempenho.
- **Implementado:** RSA PKCS#1 v1.5 sobre SHA-256 (`src/license.rs`). A chave
  injetada é RSA.
- **Justificativa:** divergência anterior a esta etapa; RSA já estava em uso no
  gerador de licenças.
- **Ação no artigo:** ou ajustar a Seção V para refletir a escolha por RSA PKCS#1
  v1.5, ou migrar a implementação para Ed25519 conforme a preferência declarada.

## 7. Loader/validador em Rust `no_std` (não assembly puro) — Especificação adicional

- **Artigo:** Seção VI-B-3 (linha 389): "todas as chamadas de sistema realizadas
  pelas rotinas de proteção são implementadas diretamente em assembly x86-64".
  A redação sugere rotinas escritas em assembly.
- **Implementado:** o loader/validador (`stub/`) é escrito em Rust `#![no_std]`,
  `#![no_main]`, sem libc, e compilado a um código de máquina posição-independente.
  As syscalls (`exit_group`, `time`) são emitidas via `asm!`/`syscall` direto,
  sem intermediário de biblioteca — satisfazendo o objetivo do artigo (imunidade
  a hooking via `LD_PRELOAD`). O trampolim de entrada (`_start`) é `global_asm!`.
  O ELFheim embute o ELF compilado do stub (`include_bytes!` via `build.rs`) e o
  injeta; ou seja, o "assembly estático" do loader é um artefato do próprio ELFheim.
- **Justificativa:** implementar RSA + SHA-256 em assembly à mão seria de alto
  custo e risco. Rust `no_std` produz código de máquina com syscalls diretas
  (fiel ao objetivo) e permite reutilizar aritmética de precisão múltipla testada
  (`crypto-bigint`), mantendo consistência com o restante do repositório (Rust).
- **Ação no artigo:** ajustar a redação da Seção VI para "código de máquina com
  syscalls diretas" em vez de "assembly", ou registrar que o assembly é gerado a
  partir de Rust `no_std`.

## 8. Auto-relocação do stub e segmento injetado RWX — Especificação adicional + desvio de W^X

- **Artigo:** não trata do mecanismo de carregamento do código injetado nem das
  permissões do segmento.
- **Implementado:** o stub compilado é PIE e contém relocations
  `R_X86_64_RELATIVE` (oriundas de `crypto-bigint`). O ELFheim achata a imagem do
  stub e a injeta em um único segmento; como o endereço de carga sob ASLR é
  desconhecido em tempo de proteção, o stub **auto-reloca** em runtime, percorrendo
  seus próprios `PT_DYNAMIC`/`.rela.dyn` e aplicando as relocations contra sua base
  real (obtida via endereço RIP-relative do array `PATCH`, menos seu offset
  conhecido). Como a auto-relocação escreve na imagem, o segmento injetado é
  marcado **R+W+X** (relaxa W^X).
- **Justificativa:** a auto-relocação é o que um `_start` de static-PIE faz; é a
  solução geral para carregar código PIE em base arbitrária. O RWX é a via mais
  simples nesta etapa.
- **Ação no artigo:** mencionar a injeção como segmento (ver desvio 3) e, se
  desejável endurecer, descrever a alternativa RW→`mprotect`→RX. Registrar o RWX
  como limitação a endereçar.

## 9. Algoritmo 5 (Loader) implementado parcialmente — Temporário

- **Artigo:** Algoritmo 5 (linhas 294–309): o loader recupera o segredo de runtime
  `x1`, lê `/proc/self/exe`, deriva a chave, **decifra** as rotinas de segurança
  (validador, anti-tamper, self-hash), invoca a verificação de integridade, invoca
  o validador de licença, ativa o monitor anti-tamper e salta ao entry original.
- **Implementado:** o loader assume o entry point, valida a licença e salta ao
  entry original. **Não** implementados nesta etapa: segredo de runtime `x1`,
  cifração/decifração das rotinas, verificação de integridade (self-hashing) e
  ativação do anti-tamper. As rotinas de segurança estão em claro no binário.
- **Justificativa:** esta etapa foi escopada ao loader + validação de licença. As
  demais camadas (Seções VI-A cifração, VI-B self-hash, anti-debug) são etapas
  seguintes.
- **Ação no artigo:** nenhuma permanente; divergência deve desaparecer ao
  implementar as camadas restantes.

## 10. Algoritmo 4 (Validação) implementado parcialmente — Temporário

- **Artigo:** Algoritmo 4 (linhas 228–258): verifica assinatura, `ID_Produto`,
  `Data_Expiração` e, se ativado, `Hardware_ID`. Seção V ainda prevê verificação
  periódica.
- **Implementado:** verifica a **assinatura** (RSA PKCS#1 v1.5 sobre SHA-256, com
  a chave pública do desenvolvedor) e a **expiração** (`time(2)` direto vs.
  `expires_at`). **Não** implementados: checagem de `product_id` (exigiria fixar o
  ID esperado — ver decisão pendente), hardware binding e verificação periódica.
- **Justificativa:** escopo desta etapa; `product_id` esperado não é entrada atual
  do comando `protect` (seria adição de CLI).
- **Ação no artigo:** alinhar quando as checagens restantes forem implementadas.

## 11. RSA fixo em 2048 bits no validador — Especificação adicional

- **Artigo:** não fixa tamanho de chave.
- **Implementado:** o stub usa `crypto-bigint::U2048`; o validador aceita apenas
  módulo de 256 bytes (RSA-2048). Chaves de outro tamanho fazem a validação
  falhar (encerramento silencioso).
- **Justificativa:** `crypto-bigint` exige tamanho fixo em tempo de compilação;
  2048 bits é o tamanho usado nos testes. Suporte a 4096 bits seria dispatch por
  tamanho do módulo.
- **Ação no artigo:** registrar o tamanho de chave suportado, ou generalizar.

## 12. Terminação silenciosa mínima — Temporário

- **Artigo:** Seção VI-D (linhas 428–434): terminação silenciosa via
  `SYS_exit_group`, com core dump zerado por `setrlimit`, envenenamento de estado
  com resposta latente e destruição do contexto criptográfico.
- **Implementado:** em qualquer falha de validação, o stub chama `exit_group` com
  um código fixo (42 durante o desenvolvimento, para distinguir do caminho de
  sucesso), sem mensagem. As demais medidas (setrlimit, resposta latente,
  destruição de contexto) não estão implementadas.
- **Justificativa:** as respostas elaboradas pertencem à etapa de anti-tamper. O
  código fixo 42 facilita os testes; o artigo não especifica o código.
- **Ação no artigo:** nenhuma permanente; ao implementar a Seção VI-D, ajustar o
  código de saída (por exemplo 0 ou aleatório) e adicionar as demais respostas.

## 13. Detecção de depuradores (Seção VI-C) parcial — Temporário

- **Artigo:** Seção VI-C (linhas 365–421): auto-ptrace, leitura periódica de
  `/proc/self/status` (`TracerPid`), syscalls diretas em assembly, detecção de
  breakpoints de software (`0xCC`) e medição de deriva temporal com `RDTSC`.
- **Implementado (`stub/src/antidebug.rs`, `stub/src/sys.rs`):**
  - **Auto-ptrace:** `ptrace(PTRACE_TRACEME, 0, 1, 0)` via syscall direta; retorno
    diferente de zero indica rastreador ativo e aciona terminação.
  - **`TracerPid`:** `/proc/self/status` é aberto e lido por syscalls diretas
    (`openat`/`read`/`close`); o caminho e a string `TracerPid:` são armazenados
    cifrados por XOR e reconstruídos na pilha apenas no uso.
  - **RDTSC:** um micro-bloco de trabalho fixo é cronometrado; o mínimo de 8
    amostras (para remover ruído de escalonamento) é comparado a um limiar. A
    execução passo a passo infla o custo por instrução e é detectada.
  - As checagens rodam no início do loader, antes da validação de licença; a
    resposta reutiliza a terminação silenciosa atual (`exit_group`, ver desvio 12).
- **Não implementado nesta sub-etapa:**
  - **Varredura de breakpoints `0xCC`:** exige que o protetor grave, em tempo de
    proteção e de forma ofuscada, os bytes esperados das regiões críticas —
    acoplamento com o lado protetor, adiado.
  - **Periodicidade:** as checagens são one-shot na inicialização; o stub executa
    uma vez e salta ao entry original. Monitoramento periódico exige thread/timer,
    adiado.
  - **Chave XOR das strings:** o artigo (Seção VII, linha 484) prevê chave
    "derivada do segredo de runtime". Como `x1` (VI-A) ainda não existe, usa-se uma
    chave fixa de compilação; será migrada ao implementar `x1`.
- **Ação no artigo:** nenhuma permanente; ao concluir a varredura de `0xCC`, a
  periodicidade e a derivação de chave via `x1`, esta divergência desaparece.
- **Atualização:** a varredura de `0xCC` foi implementada; ver desvio 14. A
  periodicidade e a derivação da chave XOR via `x1` permanecem adiadas.
- **Atualização (ordem das camadas anti-debug):** `PTRACE_TRACEME`, quando
  bem-sucedido (sem depurador), instala o processo-pai como tracer, tornando
  `TracerPid` não-zero de forma persistente (só o tracer detacha; nem `execve`
  limpa o vínculo). Por isso a leitura de `TracerPid` deve ocorrer **antes** do
  auto-ptrace; `detected()` foi reordenada para
  `tracer_pid_nonzero() || ptrace_self() || single_stepped()`. Sem o reordenamento,
  todo binário protegido encerrava silenciosamente no caminho feliz (o `TRACEME`
  bem-sucedido disparava a checagem de `TracerPid`). Pré-`TRACEME`, `TracerPid != 0`
  é o teste correto e cobre tanto o *attach* quanto o depurador-lançador
  (`fork`/`TRACEME`/`exec`). Consequência para a periodicidade (ainda adiada): após
  um `TRACEME` bem-sucedido, `TracerPid != 0` deixa de ser utilizável (o pai
  legítimo ocupa o slot) e torna-se redundante, pois o slot ocupado já impede novo
  `PTRACE_ATTACH`; o monitoramento periódico deverá apoiar-se em RDTSC/varredura
  `0xCC` ou em arquitetura fork-tracer.

## 14. Conclusão do anti-tamper (Seções VI-A, VI-B, VI-D) com fidelidade reduzida — Especificação adicional + Temporário

Esta etapa concluiu a Seção VI de forma pragmática e buildável. As decisões que
divergem ou especificam além do artigo estão listadas abaixo.

### 14.1 VI-A — Segredo de runtime `x1` e cifra (`src/loader.rs`, `stub/src/main.rs`)

- **Artigo (Seção VI-A):** o protetor gera `x1` (CSPRNG) e **cifra o código das
  rotinas de segurança**; o loader deriva `chave = SHA256(x1 || SHA256(/proc/self/exe[0..N]))`
  e decifra as rotinas antes de invocá-las.
- **Implementado:** `x1` é gerado por CSPRNG (`OsRng`) e embutido no `PATCH`. A
  chave é derivada exatamente como no artigo. Porém **cifra-se o bloco de dados
  injetado** (chaves + licença + chave do protetor + assinatura de integridade),
  não o código das rotinas. O keystream é `SHA256(chave || contador)`, aplicado por
  XOR, idêntico nos dois lados.
- **Justificativa:** cifrar o código conflita com a auto-relocação (as relocations
  seriam aplicadas sobre bytes cifrados) e exigiria separar um estágio de bootstrap
  em claro do restante, sem controle de layout do linker. Cifrar o bloco de dados
  entrega as mesmas propriedades de `x1`, chave derivada e verificação implícita de
  integridade (adulterar o binário altera `/proc/self/exe`, corrompe a chave e o
  payload decifra para lixo → licença inválida → terminação).
- **Ação no artigo:** ou ajustar a Seção VI-A para "cifra do bloco de dados de
  segurança", ou registrar o redesenho (bootstrap + rotinas cifradas) como trabalho
  futuro.

### 14.2 VI-B — Self-hashing (`stub/src/integrity.rs`, `src/loader.rs`)

- **Artigo (Seção VI-B):** `h1 = Sign(sk_drm, SHA256((B ⊕ x1) \ R_{h1}))` sobre o
  binário completo `B`, com exclusão circular da região do hash; verificação sobre
  as páginas executáveis em memória; chave interna **fixa** do protetor.
- **Implementado:** `h1 = Sign(sk_drm, SHA256(text ⊕ x1))` sobre a **região de código
  do stub** (segmento `PF_X && !PF_W`), lida da memória do processo em runtime. Como
  o código não recebe relocations, os bytes em memória igualam os do arquivo. `h1` é
  armazenado no payload (fora da região hasheada), logo a exclusão circular é
  dispensável; ainda assim, as posições do `PATCH` são **excluídas** do hash e da
  contagem (caso o linker as coloque na região de código). O par de chaves do
  protetor é **efêmero por proteção** (gerado e descartado; a privada nunca vai a
  disco), em vez de uma chave interna fixa.
- **Justificativa:** hashear o binário inteiro em memória falharia a igualdade
  byte-a-byte por causa das relocations aplicadas em runtime. Restringir à região de
  código sem relocations resolve isso. A chave efêmera é mais simples e não embute
  segredo, mantendo a propriedade de que o atacante não pode reassinar.
- **Ação no artigo:** registrar o escopo (região de código, hash fora da região) e a
  opção por chave efêmera, ou generalizar o texto.

### 14.3 VI-C — Varredura de breakpoints `0xCC` (`stub/src/integrity.rs`, `src/loader.rs`)

- **Implementado:** o protetor conta os bytes `0xCC` na região de código (excluindo
  o `PATCH`) e embute a contagem esperada; o stub reconta em runtime e compara.
  Qualquer breakpoint de software adiciona um `0xCC` e é detectado.
- **Observação:** difere da redação do artigo ("posições e valores esperados"),
  usando contagem agregada — mais simples e suficiente para detectar `INT 3`.

### 14.4 VI-D — Respostas a violação (`stub/src/response.rs`)

- **Artigo (Seção VI-D):** terminação silenciosa via `SYS_exit_group` com core dump
  zerado por `setrlimit`; envenenamento de estado com resposta latente; destruição
  do contexto criptográfico.
- **Implementado:** `response::terminate()` executa `setrlimit(RLIMIT_CORE, 0)`,
  zera os registradores de propósito geral (destruição de contexto) e chama
  `exit_group(0)`. O código de saída passou de 42 (desvio 12) para **0** (furtivo).
- **Não implementado:** **resposta latente** (envenenamento com falha diferida)
  exige hooks durante a execução do app; o loader é one-shot e salta para o
  programa. A limpeza da **pilha** foi omitida (risco de corromper o próprio fluxo).
- **Ação no artigo:** registrar a resposta latente e a limpeza de pilha como
  trabalho futuro dependente de integração em runtime.

### 14.5 Formato do payload atualizado — Especificação adicional

- O bloco de dados (`src/payload.rs`) passou à versão 3, com seis campos
  length-prefixed: módulo/expoente do desenvolvedor, licença, módulo/expoente do
  protetor e assinatura `h1`. O bloco é cifrado em repouso (ver 14.1). Isto substitui
  o layout do desvio 4.

## 15. Pipeline de ofuscação (Seção VII) — Especificação adicional + Contradição (nível de aplicação)

- **Artigo (Seção VII):** descreve ofuscação em nível de binário (à la
  Obfuscator-LLVM), "aplicada diretamente sobre os binários injetados, sem acesso
  ao código-fonte" (VII-B, linha 455), com seis técnicas: predicados opacos,
  achatamento de fluxo de controle, código morto, ofuscação de símbolos,
  substituição de constantes por expressões aritméticas e cifração de strings.
- **Implementado:** ofuscação em **tempo de compilação** do stub (coerente com o
  desvio 7: as rotinas injetadas *são* o stub Rust `no_std`, cujo código-fonte
  controlamos), complementada por **uma passada em nível de binário** em tempo de
  proteção (scrub de strings). O elemento central é `core::hint::black_box`, uma
  barreira de otimização que impede o `opt-level=z`+LTO de dobrar predicados opacos
  ou eliminar código morto.
  - **VII-B predicados opacos** (`stub/src/obf.rs`): `opaque_true`/`opaque_false`
    usam a identidade `x*(x+1)` par para todo inteiro, com `black_box`; guardam
    ramos e decoys.
  - **VII-B achatamento de fluxo** (`stub/src/main.rs`): `stub_validate` foi
    reescrita como máquina de estados dirigida por um dispatcher opaco (estados
    `0xA1,0x3C,0x77,0x12,0x5B,0x2E,0xFF` passados por `obf::next`=`black_box`),
    confirmada por desmontagem (`cmp` contra cada constante de estado; ~896
    instruções). Comportamento idêntico ao sequencial.
  - **VII-C código morto** (`stub/src/obf.rs`): `decoy_magic`/`decoy_sum`
    (falsa checagem de magic e falso checksum) invocados sob `opaque_false`; o
    compilador os mantém, mas nunca executam.
  - **VII-D símbolos:** satisfeito **por construção** — `flatten_stub` copia apenas
    segmentos `PT_LOAD`; a `.symtab`/`.strtab` do stub não é injetada, logo nenhum
    nome de função das rotinas chega ao binário protegido (verificado: a região
    injetada não contém símbolos Rust). Não há passe de renomeação ativo.
  - **VII-E constantes** (`stub/src/antidebug.rs`): `obf::hide` (identidade via
    `black_box`) aplicado ao limiar de RDTSC (o "limiar de detecção temporal" que o
    artigo cita). Aplicação a `product_id` e campos da licença fica pendente das
    features correspondentes (desvios 5, 10).
  - **VII-F strings:** `obfstr` (XOR em tempo de compilação) para os caminhos
    (`/proc/self/exe`, `/proc/self/status`, `TracerPid`) e para o magic do payload
    (`ELFHDATA`); mais um **scrub em tempo de proteção** (`src/loader.rs::scrub_strings`)
    que embaralha as *panic strings* mortas que o compilador embute na rodata
    injetada (caminhos de crates, mensagens de aritmética, nomes de arquivo-fonte).
    Estas são dados mortos (o `#[panic_handler]` do stub as ignora) e ficam fora da
    região self-hashed e do head de derivação de chave; o scrub só toca runs
    imprimíveis ≥6 que contenham um giveaway conhecido **ou** que sejam prosa
    (espaço + ≥8), nunca o código, a região gravável (relocations) ou o `PATCH`.
    Reduziu os vazamentos de 17 para 0. Esta é a única passada genuinamente em
    nível de binário — e a mais fiel à redação do artigo.
  - **VII-G encadeamento:** nomes (por construção) → strings (`obfstr` + scrub) →
    constantes (`hide`) → achatamento + predicados opacos (dispatcher) → código
    morto (decoys).
- **Justificativa do nível de aplicação:** reescrever o binário x86-64 injetado
  (disassembler + CFG + reencode + fixup de relocations, `PATCH`, self-hash) é
  inviável e frágil, e conflita com a auto-relocação (desvio 8) e o self-hash
  (desvio 14.2). Ofuscar o stub em tempo de compilação entrega as seis técnicas de
  forma buildável e verificável, mantendo a consistência Rust do repositório.
- **Limitações registradas:**
  - A chave XOR do `obfstr` permanece fixa de compilação (ver desvio 13): `x1` é
    valor de tempo de proteção, desconhecido na compilação do stub; migrar exigiria
    mover essas strings para o payload cifrado com `x1`.
  - O scrub depende de heurística (needles + prosa); é robusto para o build atual e
    tolera drift de dependências, mas não é uma prova de ausência de vazamento.
- **Verificação:** matriz comportamental (licença válida alcança o app; adulteração,
  licença de outra chave e execução sob depurador → terminação silenciosa),
  varredura de strings (0 giveaways) e desmontagem (dispatcher + decoys presentes).
- **Ação no artigo:** registrar que a ofuscação é aplicada em tempo de compilação
  sobre o stub (exceto o scrub de strings, em nível de binário), ou generalizar a
  Seção VII para admitir ambos os níveis.

## 16. Correções de integridade e monitoramento — formato 4

### 16.1 Bootstrap e linguagem

O protetor continua em Rust. Todas as rotinas injetadas agora são escritas em
assembly x86-64, montadas por GNU `as` e ligadas por GNU `ld`. O build deixou de
compilar o crate Rust independente de `stub/`. Não há GOT, TLS, libc ou relocação
pendente no código injetado. Isso elimina o acesso a `PATCH` antes da relocação
que causava SIGSEGV no build anterior.

### 16.2 Cifra e autenticação antes da execução

O bootstrap deriva `K = SHA256(x1 || SHA256(arquivo[0..offset_injetado]))`, com
`x1` de 256 bits gerado por `OsRng`. O prefixo inclui todo o arquivo original,
cabeçalhos finalizados e alinhamento, em vez de apenas 4096 bytes. O segundo
estágio inteiro e seus dados são cifrados com o fluxo `SHA256(K || contador_u64_le)`.

Uma cópia anônima RW recebe a imagem e é decifrada. Antes de torná-la RX e
executá-la, o bootstrap reconstrói a chave do protetor, confere seu SHA-256 contra
a referência no bootstrap e valida a assinatura do arquivo completo. A chave do
protetor, a chave do desenvolvedor, a licença, os descritores e o código cifrado
ficam autenticados. Substituir somente o payload ou suas chaves não basta.

Permanecem em claro somente o bootstrap, a resposta de falha e os mecanismos
necessários para decifrar e autenticar o segundo estágio: SHA-256, fluxo XOR,
reconstrução da chave e verificação RSA. Cifrar também esses mecanismos exigiria
outro mecanismo equivalente em claro para iniciar a execução. O validador de
licença, o monitor, suas verificações de integridade e anti-debug e as iscas estão
no segundo estágio cifrado. A proteção continua sendo software local: modificar
também a referência de confiança e o próprio bootstrap não é uma ameaça resolvida
por assinatura de payload.

### 16.3 Integridade de disco e memória

Há duas assinaturas RSA-2048 PKCS#1 v1.5/SHA-256, geradas pela chave efêmera do
protetor. Ambas tratam os 512 bytes reservados às assinaturas como zeros:

- Disco: `Sign(sk_drm, SHA256(x1 || arquivo_completo_normalizado))`.
- Memória: `Sign(sk_drm, SHA256(x1 || segmentos_PF_X_originais || imagem_decifrada_normalizada))`.

O hash de memória cobre todos os bytes dos segmentos executáveis originais e a
imagem injetada completa, incluindo dados imutáveis e bootstrap. Os bytes da
imagem cifrada no mapeamento original também são comparados ao arquivo. Dados
mutáveis do aplicativo, bibliotecas compartilhadas e código JIT não integram o
hash de memória. A associação a `x1` usa prefixo autenticado; o artigo descreve
XOR. A exclusão circular é efetiva e igual nos dois lados.

A contagem agregada de `0xCC` foi substituída pela verificação criptográfica de
todos os bytes executáveis: alterações em posições específicas e inserções de
breakpoints são detectadas mesmo que a contagem total de `0xCC` seja preservada.

### 16.4 Periodicidade

Antes de liberar o entry original, o loader valida a imagem e aguarda uma primeira
verificação da thread de monitoramento. Essa thread tem pilha própria de 128 KiB,
página de guarda e bloqueio de sinais ordinários. Usa `clone` diretamente, sem TLS
ou participação da libc, e compartilha a memória e o grupo de threads da aplicação.

A cada pausa sorteada entre 1 e 3 segundos, repete todas as etapas: inspeção de
`TracerPid` das tarefas em `/proc/self/task`, medição RDTSC, política de dump,
reconstrução e validação das chaves, assinatura do arquivo, integridade da memória,
assinatura da licença e expiração. O intervalo efetivo inclui o custo da varredura
e o escalonamento do sistema. Não é uma garantia de detecção instantânea.

`PTRACE_TRACEME` permanente foi removido: ele instalava o pai como tracer e
inviabilizava a leitura periódica simples de `TracerPid`. O bootstrap configura
`PR_SET_DUMPABLE=0`, e o monitor verifica essa política e todas as tarefas. Erros
de inspeção encerram a execução, exceto o desaparecimento esperado de uma tarefa
durante a enumeração. RDTSC continua medindo um bloco curto, com limiar fixo e
serialização por `LFENCE`; não há calibração empírica por aplicativo.

A thread encerra junto ao grupo do processo. O mecanismo não reinstala o monitor
em filhos criados por `fork`/`vfork`, nem acompanha um `execve` de outro programa.
A garantia periódica é para o processo protegido original. Uma política para
processos descendentes exige integração adicional.

### 16.5 Fragmentação e dados temporários

As duas chaves são divididas em fragmentos variáveis de até 32 bytes, embaralhados
e separados por dados aleatórios. Tabelas codificadas com XOR e rotações indicam
posição, tamanho e destino; os fragmentos também recebem XOR derivado de `x1`.
Tabelas e fragmentos ficam no estágio cifrado e autenticado. A reconstrução valida
limites, sobreposições e cobertura dos 264 bytes de cada chave.

A região decifrada é RX; o código não cria mapeamento RWX. O limite de core é
zerado antes das verificações. A resposta a violações foi simplificada para
terminação silenciosa, sem apagamento de contexto criptográfico ou resposta
latente. A limpeza dos buffers de strings permanece restrita ao seu uso, conforme
a atualização da seção 17.

O dispatcher, os predicados opacos e a isca são assembly explícito. As transições
são codificadas com `x1`; não dependem mais de `black_box` sobreviver à otimização.
Os caminhos e o nome do campo de status recebem XOR com `x1`, além da cifra do
segundo estágio quando aplicável, e são consumidos apenas no momento do uso.

### 16.6 Validação e limites

O protetor rejeita cabeçalhos truncados, arquiteturas diferentes de x86-64,
tipos não executáveis, offsets/segmentos inválidos, regiões executáveis graváveis
e text relocations. Exige um `PT_NOTE` posterior ao último `PT_LOAD` para manter a
ordem dos segmentos. Licenças malformadas, assinaturas de outra chave e chaves
fora de RSA-2048/expoente público ímpar de até 32 bits são rejeitadas no `protect`.

O formato da licença permanece o anterior; o runtime agora confere magic e versão,
emissão/expiração e regressão do relógio entre verificações. Não foram acrescentados
ID de produto esperado, versões do produto, hardware binding ou flags. A licença
continua embutida por cliente. Binários protegidos antigos precisam ser gerados
novamente a partir dos originais.

### 16.7 Verificação desta implementação

Foram executados `cargo check`, `cargo build`, `cargo build --release`,
`cargo clippy -- -D warnings`, `cargo fmt --check` e ensaios locais com fixtures
Rust, fora dos fontes do projeto.
SHA-256 (incluindo entradas fracionadas e limites de bloco) e verificação RSA foram
comparados com OpenSSL. Executáveis PIE, ET_EXEC e static-PIE completaram o caminho
normal. Adulterações em disco foram rejeitadas antes do aplicativo; em memória,
mudanças no código original, breakpoint `0xCC`, stub, licença, fragmentos de ambas
as chaves e parâmetros foram detectadas após o aplicativo iniciar. Uma licença
curta expirou durante a execução. Reativar dumps após a inicialização também foi
detectado; a criação e finalização frequente de threads completou sem falso positivo.
Também foi rejeitada uma imagem com ambas as chaves e a licença substituídas e
reassinadas por uma chave diferente, preservando a referência de confiança do
bootstrap. Offsets de estágio e de tabela de fragmentos adulterados, incluindo
valores próximos de `u64::MAX`, foram rejeitados silenciosamente antes do aplicativo.

A validação desta versão sob GDB permanece pendente: a solicitação de execução
com `ptrace` fora do sandbox foi interrompida. Os ensaios descritos acima não
constituem avaliação de resistência a remoção completa do DRM ou benchmark
representativo.

## 17. Strings durante o uso e escopo da resposta

As strings `/proc/self/task`, `status` e `TracerPid:` ocupam os primeiros 40 bytes
do estágio cifrado, nos offsets relativos 0, 16 e 24. O protetor aplica XOR com
`x1[i]` a cada byte de cada string, incluindo o preenchimento com zeros. Essa
camada permanece depois da decifração do estágio inteiro. O caminho
`/proc/self/exe` mantém o mesmo tratamento no offset 704 do cabeçalho.

O runtime copia os caminhos para a pilha imediatamente antes de `openat` e limpa
esses buffers assim que a syscall retorna, inclusive em erro. O nome `TracerPid:`
é decifrado e comparado byte a byte durante a busca, sem reconstruir uma string
completa em outro buffer. Os dados lidos de cada arquivo de status são limpos
depois da análise ou no encerramento da rotina em caso de erro. As strings
permanecem cifradas na imagem RX, que não é modificada para consumi-las.

Por decisão de escopo, envenenamento de estado, resposta latente, destruição do
contexto criptográfico e alterações destrutivas do executável foram descartados.
As referências a esses itens como pendências nas seções históricas não se aplicam
mais. Foram retirados o apagamento geral de registradores na terminação e as
passadas de limpeza dos contextos criptográficos e frames de trabalho. Permanecem
as inicializações exigidas pelos algoritmos, a normalização do hash e a limpeza
dos buffers de strings. A resposta consiste em `exit_group(0)`, preservando a
política de core dump e a detecção de depuradores.

Essa decisão considera que rotinas de autodestruição acrescentam padrões que
podem identificar a proteção, e que uma cópia do executável permite reiniciar a
análise. Não há promessa de apagamento forense da memória. Os algoritmos de
self-hashing do artigo ainda precisam ser alinhados à convenção documentada na
seção 16.3; esta atualização não altera o cálculo das assinaturas.

Validação desta atualização: `cargo build --offline`, `cargo fmt --check` e
ensaios temporários com executável Rust. As strings permaneceram cifradas na
cópia do runtime em memória durante múltiplos ciclos do monitor; adulterar uma
string nessa cópia encerrou o processo, assim como invalidar a assinatura no
arquivo. O Clippy estrito apontou `chunks_exact_to_as_chunks` em `src/elf.rs`, que
não foi alterado; desconsiderando apenas esse aviso, a verificação passou.

## 18. Cifra e remoção de metadados da aplicação — formato 5

O `protect` agora cifra também o código original da aplicação e suas seções
`.rodata`/`.srodata` e respectivas subseções, quando identificáveis. A seleção
preserva cabeçalhos e metadados necessários ao carregador e rejeita relocations
nas regiões cifradas, aliases e conflitos de permissões de página. A cifra usa
somente bytes existentes no arquivo, sem escrever sobre a extensão de BSS.

Cada região deriva uma chave independente com
`SHA256(x1 || vaddr_u64_le || filesz_u64_le || "ELFHAPP5")`, usando o fluxo SHA-256
com contador já empregado no runtime. A aplicação recebe sua cifra antes da
derivação da chave do estágio injetado. A assinatura de disco cobre as duas
regiões cifradas; a assinatura de memória cobre o código e os dados imutáveis
restaurados, além da imagem do runtime normalizada.

O bootstrap autentica o arquivo antes de executar o segundo estágio. Esse estágio
valida a licença antes de restaurar a aplicação, usando o load bias em PIE e
alternando páginas RW → R/RX. A restauração é assembly x86-64, sem libc, TLS ou
permissões RWX. Depois dela permanecem a verificação completa inicial, a primeira
verificação do monitor e a fiscalização periódica antes documentadas.

As seções não alocadas são apagadas no arquivo de saída, incluindo símbolos
estáticos, suas strings, informações de depuração e nomes das seções. A tabela
de section headers é removida, e o marcador fixo da imagem vira um identificador
aleatório por proteção. Símbolos dinâmicos, suas strings e tabelas auxiliares
continuam necessários para a ABI e são preservados. Tabelas de unwind, TLS e
dados mutáveis também não são removidos. Sem section headers de entrada, a cifra
continua cobrindo o código, mas não identifica `.rodata` por nome.

Preinitializers e resolvers IFUNC da aplicação executados pelo dynamic linker
antes de `e_entry` são rejeitados. Bibliotecas que chamem código da aplicação
nesse intervalo não são suportadas. A proteção não promete ocultar todas as
fronteiras do ELFheim: bootstrap e program headers permanecem analisáveis, e o
material de derivação está no arquivo. Os detalhes estão em `stub/FORMATO.md`
e `docs/PROTECAO-APLICACAO.md`. Executáveis antigos devem ser protegidos novamente
a partir de seus originais.

## 19. Suíte de regressão reproduzível do formato 5

Os ensaios temporários da seção 18 foram complementados por
`tests/application_protection.rs`, com fixture Rust em
`tests/fixtures/application.rs`. A suíte chama o CLI real, gera suas próprias
chaves/licença e verifica cifra e remoção de metadados, execução preservada,
adulteração em disco e memória, restrições pré-entry e rejeição de metadados
inválidos sem panic. As variantes incluem PIE, ET_EXEC, static-PIE, RELR e
exportação de funções e variáveis resolvidas com `dlsym`.

O teste saudável inclui construtor, thread, unwinding e inspeção das permissões
de código/dados restaurados; o PIE permanece ativo por quatro segundos para
atravessar ciclos do monitor. Os testes de adulteração distinguem encerramento
silencioso de crash e de uma execução que simplesmente não tenha iniciado.

Executar com `cargo test --offline --test application_protection -- --test-threads=1`.
A matriz, os requisitos e os limites estão em `divergencias.md`. As afirmações
históricas de que não há suíte de testes referem-se aos ensaios anteriores,
não ao estado atual. A inspeção das permissões é posterior à restauração e
não constitui rastreamento de todas as syscalls intermediárias de `mprotect`.

Resultado desta atualização: os cinco testes passaram, sem falhas nem testes
ignorados. `cargo fmt --check`, formatação da fixture, Clippy estrito com
`--all-targets` e build release também passaram.
