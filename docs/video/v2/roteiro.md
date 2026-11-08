# ELFheim: construção do arquivo protegido

## Um arquivo, novas camadas

Este é o aplicativo original. O ELFheim acrescenta um pacote de proteção ao arquivo. Vamos construir esse pacote, das chaves às rotinas injetadas. Sem executar o resultado.

## Duas chaves. Papéis diferentes.

Primeiro, geramos um par de chaves RSA de dois mil e quarenta e oito bits usando OpenSSL. Neste projeto não existe um comando gen-key. A chave privada fica com o emissor. A pública acompanha a proteção.

## Uma licença nasce dos dados

O comando gen-license organiza usuário, produto e datas em trinta e quatro bytes, com uma identificação e uma versão. A chave privada assina esses dados. A assinatura tem duzentos e cinquenta e seis bytes. Juntamos as duas partes e convertemos para Base64. Isso é uma representação em texto, não uma cifra.

## A porta de entrada: protect

Agora entram três coisas: o aplicativo, a licença e a chave pública do emissor. O protetor confere a estrutura do ELF, a assinatura da licença e a coerência das datas. Se alguma checagem falhar, ele para. Nesta etapa, ele não compara a validade com o relógio atual.

## De assembly para bytes

As rotinas de segurança são escritas em assembly de sessenta e quatro bits. Elas são montadas durante a compilação do ELFheim. O CLI já carrega esse pacote de bytes, chamado stub. Protect copia o pacote. Não precisa compilar as rotinas novamente.

## Abrindo o pacote

Na frente fica o bootstrap: a entrada, a autenticação inicial e as rotinas criptográficas. Depois vem o segundo estágio, com validador, monitoramento, anti-tamper e detecção de depuradores. Estamos apenas incorporando essas rotinas ao arquivo. Ainda não há uma thread de monitoramento em execução.

## Cada saída ganha material próprio

O protetor sorteia trinta e dois bytes, chamados xis um, e cria outro par RSA, exclusivo para integridade. Não confunda esse par com o do emissor da licença. A privada temporária assina a integridade e não é gravada no executável. A licença e os descritores das regiões de código são anexados ao pacote.

## Chaves públicas em pedaços

As duas chaves públicas são fragmentadas, embaralhadas e mascaradas com xis um. Tabelas codificadas registram como remontá-las. O cabeçalho recebe offsets e o hash da chave pública de integridade. Algumas strings também são mascaradas. Isso dificulta a leitura, mas não cria um segredo fora do arquivo.

## A injeção acontece aqui

A imagem pronta é anexada ao final do ELF, respeitando o alinhamento de página. Um program header muda de PT_NOTE para PT_LOAD, descrevendo o novo segmento como legível e executável. O endereço de entrada passa a apontar para o bootstrap. O endereço antigo é guardado. O código original não é reescrito.

## Primeiro: referência de memória

Antes da cifra externa, o protetor calcula o hash da representação esperada na memória. Entram xis um, as regiões executáveis originais e a imagem acrescentada. A chave temporária assina esse hash. Os espaços das duas assinaturas contam como zeros. Assim, uma assinatura não precisa incluir a si mesma.

## Depois: a cifra externa

Xis um e o hash do prefixo do arquivo derivam a chave da cifra. Uma sequência gerada com SHA duzentos e cinquenta e seis é combinada por XOR com o segundo estágio e os dados anexados. Veja o limite: o aplicativo original e o bootstrap continuam em claro. O material para derivar a chave também está no arquivo.

## Por último: referência de disco

Agora o protetor calcula o hash do arquivo já cifrado, novamente com os espaços das assinaturas zerados. Ele assina essa referência de disco e grava as duas assinaturas nos espaços reservados. São duas referências: memória antes da cifra externa, e disco depois dela.

## Arquivo pronto para distribuir

O resultado é gravado como um novo executável: código original, bootstrap e uma região cifrada com as rotinas e os dados. Nenhuma das chaves privadas vai junto. A licença registra a emissão; as assinaturas registram integridade; a ofuscação dificulta a análise. A construção termina aqui. Não executamos o aplicativo protegido.