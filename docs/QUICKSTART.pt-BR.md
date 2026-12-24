# StackVigia: guia rápido (pt-BR)

O StackVigia é uma CLI em Python que analisa arquivos de configuração Terraform (`.tf`) e Kubernetes (`.yaml`, `.yml`) em busca de declarações inseguras, como SSH aberto para a internet, bucket S3 com ACL pública ou contêiner privilegiado. A análise é estática: o StackVigia só lê os arquivos, não executa Terraform nem kubectl e não acessa a rede, a nuvem ou um cluster.

A documentação completa está em inglês, no [README](../README.md). Este guia cobre apenas o essencial.

## Instalação

O projeto **não** publica o StackVigia no PyPI. Não use `pip install stackvigia`: esse comando pode falhar ou, se existir no PyPI um pacote de terceiros com esse nome, instalar algo que não tem relação com este projeto. Instale a partir de uma cópia deste repositório (ou de um sdist descompactado), com Python 3.11 ou mais recente:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --editable ".[dev]"
stackvigia --help
```

## Primeiro uso

Os arquivos em [`examples/`](../examples/README.md) são entradas sintéticas para o scanner. Não servem para implantar nada: nunca rode `terraform apply` nem `kubectl apply` com eles.

```sh
stackvigia scan examples/clean                       # código 0: nenhum achado confirmado
stackvigia scan examples/findings                    # código 1: seis achados, um por regra
stackvigia scan examples/findings --fail-on critical # código 0: os mesmos seis achados, todos abaixo do limite
saida="$(mktemp -d)"
stackvigia scan examples/findings --format sarif > "$saida/stackvigia.sarif"   # código 1
```

O relatório SARIF fica em uma pasta temporária nova, criada pelo `mktemp -d`; apague-a com `rm -r "$saida"` quando terminar.

Os códigos de saída diferentes de zero acima são o resultado esperado, não falhas do comando. Em scripts, confira o código explicitamente; o [roteiro de demonstração](DEMO.md) usa uma função `expect` para isso.

No formato texto, a lista de arquivos vai para o stdout e os achados vão para o stderr. Com `--format json` ou `--format sarif`, o stdout contém só o relatório.

## Códigos de saída

| Código | Significado |
| --- | --- |
| `0` | Varredura completa, sem achado confirmado no nível de `--fail-on` ou acima. Achados abaixo desse limite continuam sendo listados |
| `1` | Pelo menos um achado no nível de `--fail-on` ou acima (padrão: `low`) |
| `2` | Erro de uso, como uma opção inválida |
| `3` | Erro fatal de entrada, como um caminho inexistente |
| `4` | Varredura parcial: algum arquivo não pôde ser lido ou interpretado; tem prioridade sobre o `1` |

O `--fail-on` (`low`, `medium`, `high`, `critical` ou `none`) muda apenas o código de saída. Todos os achados continuam aparecendo na saída e nos relatórios.

## O que o resultado significa

- Código `0` quer dizer que nenhum achado confirmado atingiu o limite escolhido em `--fail-on` (por padrão `low`, ou seja, qualquer achado). Com um limite mais alto, como `high` ou `critical`, ou com `none`, a varredura pode terminar com `0` e ainda assim listar achados abaixo do limite.
- Mesmo sem nenhum achado, o resultado vale só para a **configuração declarada** e para as seis regras existentes. Não é prova de que a infraestrutura é segura.
- Valores que dependem de variáveis ou expressões do Terraform não são avaliados. Eles aparecem como verificações não avaliadas, que são apenas informativas.
- Os relatórios não incluem trechos de código nem valores brutos, mas trazem caminhos de arquivos e nomes de recursos, que podem ser sensíveis.

## Licença

O código e a documentação do próprio projeto estão sob a [licença MIT](../LICENSE). Ela **não** cobre o esquema SARIF da OASIS em `tests/schemas/`, que é material de terceiros; veja o [NOTICE](../tests/schemas/NOTICE.md).

## Próximos passos

- [Roteiro de demonstração](DEMO.md) com os comandos e a saída real (em inglês)
- [Referência das regras](RULES.md), com o escopo e as limitações de cada uma (em inglês)
