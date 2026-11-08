# ELFheim — roteiro do vídeo

Vídeo sem narração; explicações escritas em português. 1280 × 720, 24 fps.

## 00:00:00 — Como o ELFheim protege um ELF

Vamos acompanhar a construção do arquivo protegido, desde as chaves até a injeção das rotinas assembly.

Escopo: preparação e proteção. O vídeo termina antes da execução do arquivo final.

## 00:00:12 — Primeiro: criar o par do desenvolvedor

O ELFheim não possui um comando gen-key. O par é gerado externamente; a chave privada permanece com o emissor.

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out privada.pem
openssl pkey -in privada.pem -pubout -out publica.pem

## 00:00:24 — Transformar dados em uma licença

gen-license reúne usuário, produto e datas. O formato começa com ELFH e versão 1. A validade padrão é de 30 dias.

./elfheim gen-license --private-key privada.pem --user-id 123
  --product-id 7 --valid-days 30 --output license.txt

## 00:00:36 — Assinar e exportar o token

A chave privada assina os metadados com RSA PKCS#1 v1.5 e SHA-256. Base64 apenas transforma o resultado em texto.

Alterar usuário, produto ou datas invalida a assinatura. A chave privada não vai para o token.

## 00:00:48 — As três entradas da proteção

protect recebe o aplicativo, a chave pública e a licença. Ele prepara uma nova saída com a licença incorporada.

./elfheim protect --input aplicativo --public-key publica.pem
  --license license.txt --output aplicativo-protegido

## 00:01:00 — Conferir se o ELF é compatível

inspect valida a estrutura e rejeita alterações de código por relocação. placement calcula onde anexar a imagem de proteção.

O novo segmento é posicionado com alinhamento de página. O aplicativo ainda não está sendo executado.

## 00:01:12 — Validar a licença recebida

O protetor confere tamanho, magic, versão, assinatura e coerência das datas. Uma falha interrompe a construção.

Nesta fase não se compara a validade com o horário atual. user_id e product_id não são confrontados com valores esperados.

## 00:01:24 — As rotinas já vêm compiladas no CLI

Antes de usar protect, o build do ELFheim monta as rotinas. protect copia esses bytes para montar a imagem a ser injetada.

Não se compila assembly a cada proteção. A imagem binária bruta não leva uma tabela com os nomes das rotinas.

## 00:01:36 — Dois grupos dentro do pacote

O bootstrap inclui a autenticação inicial. O segundo estágio reúne as verificações periódicas. Aqui apenas empacotamos essas rotinas.

Os bytes do bootstrap precisam permanecer em claro. O segundo estágio e os dados posteriores receberão a cifra externa.

## 00:01:48 — Criar material exclusivo desta saída

protect gera x1 e um par RSA temporário. Esse par é diferente do par do desenvolvedor que emitiu a licença.

A chave privada de integridade só é usada na construção e não é serializada. x1 fica no cabeçalho, em claro.

## 00:02:00 — Acrescentar licença e descritores

O protetor registra os segmentos de código originais e anexa a licença. O cabeçalho guardará os offsets desses dados.

A tabela descreve quais regiões terão sua integridade conferida. Ela não copia nem cifra o código original.

## 00:02:12 — Fragmentar as duas chaves públicas

Cada chave é dividida, embaralhada e mascarada com x1. As tabelas permitem sua reconstrução pelas rotinas incorporadas.

Os fragmentos ficam na imagem acrescentada. Essa ofuscação dificulta a localização, mas não transforma chaves públicas em segredos.

## 00:02:24 — Completar o cabeçalho e mascarar strings

O cabeçalho recebe x1 e os parâmetros. O protetor grava o hash da chave de integridade e mascara quatro strings usadas pelo runtime.

O dispatcher e a rotina-isca já estão no assembly. protect não reescreve o fluxo das funções do aplicativo.

## 00:02:36 — Acrescentar a imagem ao executável

A imagem é anexada ao final do ELF. Um program header passa a descrevê-la como carregável e o entry point é redirecionado.

O endereço de entrada original é preservado no cabeçalho ELFheim. Os cabeçalhos do arquivo já ficam no layout final.

## 00:02:48 — Assinar a memória esperada

Antes de cifrar, o protetor calcula a representação esperada da memória. Não inicia o aplicativo: usa os bytes e o layout do arquivo.

O hash recebe x1 como prefixo. Os espaços das duas assinaturas são tratados como zeros para evitar circularidade.

## 00:03:00 — Cifrar o segundo estágio e seus dados

crypt cifra do início do segundo estágio até o fim da imagem. Inclui monitor, validador, licença e fragmentos das chaves.

O aplicativo original e o bootstrap permanecem em claro. Os elementos para derivar K estão no próprio arquivo.

## 00:03:12 — Assinar o arquivo já cifrado

A assinatura de disco é calculada depois da cifra. Em seguida, as assinaturas de disco e de memória são gravadas em seus espaços.

Memória: referência anterior à cifra externa. Disco: referência posterior à cifra externa.

## 00:03:24 — O que fica no arquivo distribuído

O CLI grava a saída com permissão 0755. A chave privada do desenvolvedor e a chave privada temporária não fazem parte do arquivo.

Resultado: aplicativo-protegido. A construção terminou; nenhuma execução desse binário é mostrada neste vídeo.

## 00:03:36 — Chaves → licença → proteção → arquivo

A licença comprova a emissão. As assinaturas registram integridade. A ofuscação dificulta a análise das rotinas acrescentadas.

Baseado no código atual: src/main.rs, license.rs, loader.rs, payload.rs, elf.rs e stub/asm. Formato ELFHRUN4.
